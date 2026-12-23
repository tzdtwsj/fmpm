package tx

import (
	"archive/tar"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/flmpst/fmpm/internal/config"
	"github.com/flmpst/fmpm/internal/db"
	"github.com/flmpst/fmpm/internal/flp"
	"github.com/flmpst/fmpm/internal/i18n"
	"github.com/flmpst/fmpm/internal/pkgfs"
	"github.com/flmpst/fmpm/internal/triggers"
	"github.com/flmpst/libsolver"
)

type InstallOptions struct {
	Overwrite  bool
	DBOnly     bool
	Manual     bool
	Repository string
	Progress   func(step, total int, label string)
	// SkipLock is set by callers that already hold the package write lock for
	// the whole command. Nested transaction-level locking would deadlock.
	SkipLock bool
}

func reportProgress(p func(int, int, string), step, total int, label string) {
	if p != nil {
		p(step, total, label)
	}
}

// FileAudit is one file-level history record.
type FileAudit = pkgfs.FileAudit

type JournalEntry struct {
	FinalPath  string `json:"final_path"`
	StagedPath string `json:"staged_path,omitempty"`
	BackupPath string `json:"backup_path,omitempty"`
	RemoveOnly bool   `json:"remove_only,omitempty"`
}

type Journal struct {
	TxID        string         `json:"tx_id"`
	StartedAt   int64          `json:"started_at"`
	DBCommitted bool           `json:"db_committed"`
	Entries     []JournalEntry `json:"entries"`
}

type Engine struct {
	Cfg *config.Config
	DB  *db.DB
}

func NewEngine(cfg *config.Config, database *db.DB) *Engine {
	return &Engine{Cfg: cfg, DB: database}
}

// InstallLocalArchives executes a 6-phase atomic transaction for one or more .flp archives.
func (e *Engine) InstallLocalArchives(paths []string, opts InstallOptions) (notices []string, err error) {
	unblock := blockInterrupts()
	defer unblock()
	if !opts.SkipLock {
		lock, err := AcquireLock(e.Cfg.LockPath())
		if err != nil {
			return nil, err
		}
		defer lock.Release()
	}

	// Phase 1 & 2: Read & Verify all packages before touching rootfs
	infos := make([]*flp.PackageInfo, 0, len(paths))
	for _, p := range paths {
		info, err := flp.ReadPackageInfo(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		infos = append(infos, info)
	}
	reportProgress(opts.Progress, 1, 5, "读取与校验")
	reportProgress(opts.Progress, 2, 5, "检查冲突")

	if err := e.verifyConflicts(infos, opts.Overwrite); err != nil {
		return nil, err
	}
	if !opts.DBOnly {
		if err := e.runInstallPreHooks(infos); err != nil {
			return nil, err
		}
	}

	txID := fmt.Sprintf("tx-%x", time.Now().UnixNano())
	journal := &Journal{
		TxID:      txID,
		StartedAt: time.Now().Unix(),
	}

	// Fast path: --db-only (for MLFS bootstrap adoption)
	if opts.DBOnly {
		items, err := e.commitDBOnly(infos, opts)
		if err != nil {
			return nil, err
		}
		reportProgress(opts.Progress, 3, 5, "写入软件包数据库")
		for _, info := range infos {
			if err := pkgfs.WritePackageInfo(e.Cfg, info.Meta.Name, info.Meta.Arch, info.Files, info.Meta.Backup, info.Hooks); err != nil {
				return nil, fmt.Errorf("write package info: %w", err)
			}
		}
		reportProgress(opts.Progress, 4, 5, "写入包信息文件")
		_, _ = pkgfs.AppendTransaction(e.Cfg, "db-only", items, nil)
		reportProgress(opts.Progress, 5, 5, "完成")
		return nil, nil
	}

	reportProgress(opts.Progress, 3, 5, "释放文件")

	// Phase 3: Same-directory staging (.fmpm-new.<txid>) per package — zero EXDEV, zero cross-package contamination
	var touchedPaths []string
	var staleFiles []FileAudit
	var configNotes []string
	var postHooks []struct{ pkg, hook, script string }
	var audits []FileAudit

	oldPkgs := make([]*db.InstalledPackage, len(infos))
	oldFilesMaps := make([]map[string]db.FileRecord, len(infos))
	var oldPaths []string
	for idx, info := range infos {
		oldPkg, err := e.DB.GetPackage(info.Meta.Name, info.Meta.Arch)
		if err != nil {
			e.cleanupStaged(journal)
			return nil, err
		}
		oldPkgs[idx] = oldPkg
		oldFilesMap := make(map[string]db.FileRecord)
		if oldPkg != nil {
			oldFiles, _ := pkgfs.ReadPackageFiles(e.Cfg, info.Meta.Name, info.Meta.Arch)
			for _, f := range oldFiles {
				oldFilesMap[f.Path] = f
				oldPaths = append(oldPaths, f.Path)
			}
		}
		oldFilesMaps[idx] = oldFilesMap
	}
	ownersLookup, err := pkgfs.FindFileOwnersBatch(e.Cfg, oldPaths)
	if err != nil {
		e.cleanupStaged(journal)
		return nil, err
	}

	for idx, info := range infos {
		oldPkg := oldPkgs[idx]
		postHook := "post_install"
		if oldPkg != nil && oldPkg.Status == "installed" {
			postHook = "post_upgrade"
		}
		if script := info.Hooks[postHook]; strings.TrimSpace(script) != "" {
			postHooks = append(postHooks, struct{ pkg, hook, script string }{info.Meta.Name + ":" + info.Meta.Arch, postHook, script})
		}
		oldFilesMap := oldFilesMaps[idx]
		var oldMeta flp.Meta
		oldBackup := make(map[string]bool)
		if oldPkg != nil {
			_ = json.Unmarshal([]byte(oldPkg.MetaJSON), &oldMeta)
			if protected, err := pkgfs.ReadConffiles(e.Cfg, info.Meta.Name, info.Meta.Arch); err == nil {
				for _, b := range protected {
					oldBackup[b] = true
				}
			}
		}

		newFileSet := make(map[string]bool)
		backupSet := make(map[string]bool)
		for _, b := range info.Meta.Backup {
			backupSet[b] = true
		}

		entries, notes, err := e.stageArchive(paths[idx], info, txID, oldFilesMap, backupSet)
		if err != nil {
			e.cleanupStaged(journal)
			return nil, fmt.Errorf("stage %s: %w", info.Meta.Name, err)
		}
		for _, ent := range entries {
			dup := false
			for _, existing := range journal.Entries {
				if existing.FinalPath == ent.FinalPath {
					dup = true
					break
				}
			}
			if !dup {
				journal.Entries = append(journal.Entries, ent)
			}
		}
		configNotes = append(configNotes, notes...)

		for _, mf := range info.Files {
			newFileSet[mf.Path] = true
			touchedPaths = append(touchedPaths, mf.Path)
		}
		for _, mf := range info.Files {
			if mf.Type == "dir" {
				continue
			}
			audits = append(audits, FileAudit{
				PkgName: info.Meta.Name, PkgArch: info.Meta.Arch,
				Path: mf.Path, Action: "released", State: "installed", SHA256: mf.SHA256,
			})
		}
		for oldPath, oldRec := range oldFilesMap {
			if newFileSet[oldPath] {
				continue
			}
			// Files protected by the previous version stay on disk even if the
			// new version no longer ships them.
			if oldBackup[oldPath] {
				audits = append(audits, FileAudit{
					PkgName: info.Meta.Name, PkgArch: info.Meta.Arch,
					Path: oldPath, Action: "kept", State: "config-files", SHA256: oldRec.SHA256,
				})
				continue
			}
			// v1 keeps user-modified files during upgrades.
			if oldMeta.MetaVersion == 1 && oldRec.Type == "reg" && oldRec.SHA256 != "" {
				full := filepath.Join(e.Cfg.RootDir, strings.TrimPrefix(oldPath, "/"))
				if diskSHA, err := flp.HashFile(full); err == nil && diskSHA != oldRec.SHA256 {
					fmt.Fprintf(os.Stderr, "warning: %s was modified, keeping it during upgrade\n", oldPath)
					audits = append(audits, FileAudit{
						PkgName: info.Meta.Name, PkgArch: info.Meta.Arch,
						Path: oldPath, Action: "kept", State: "kept", SHA256: oldRec.SHA256,
					})
					continue
				}
			}
			// Only schedule removal if no other package still owns this shared file
			owners := ownersLookup.Owners(oldPath)
			if len(owners) <= 1 {
				staleFiles = append(staleFiles, FileAudit{
					PkgName: info.Meta.Name, PkgArch: info.Meta.Arch,
					Path: oldPath, Action: "removed", State: "removed", SHA256: oldRec.SHA256,
				})
			}
		}
	}

	var staleRemovalPaths []string
	for _, sp := range staleFiles {
		staleRemovalPaths = append(staleRemovalPaths, sp.Path)
		audits = append(audits, sp)
		journal.Entries = append(journal.Entries, JournalEntry{
			FinalPath:  filepath.Join(e.Cfg.RootDir, strings.TrimPrefix(sp.Path, "/")),
			RemoveOnly: true,
		})
	}

	reportProgress(opts.Progress, 4, 5, "提交事务")

	// Phase 4: Commit (write journal -> atomic rename -> single SQLite transaction)
	if err := e.writeJournal(journal); err != nil {
		e.cleanupStaged(journal)
		return nil, err
	}

	// Declarative systemd pre-disable for any removed unit files
	if !e.Cfg.IsCustomRoot() {
		e.disableRemovedUnits(staleRemovalPaths)
	}

	// Atomic same-directory rename: move existing -> .fmpm-old.<txid>, move .fmpm-new.<txid> -> final
	for i := range journal.Entries {
		ent := &journal.Entries[i]
		if ent.RemoveOnly {
			if _, err := os.Lstat(ent.FinalPath); err == nil {
				bak := ent.FinalPath + ".fmpm-old." + txID
				if err := os.Rename(ent.FinalPath, bak); err == nil {
					ent.BackupPath = bak
				}
			}
			continue
		}
		if _, err := os.Lstat(ent.FinalPath); err == nil {
			bak := ent.FinalPath + ".fmpm-old." + txID
			if err := os.Rename(ent.FinalPath, bak); err != nil {
				e.rollbackJournal(journal)
				return nil, fmt.Errorf("backup %s: %w", ent.FinalPath, err)
			}
			ent.BackupPath = bak
		}
		if err := os.Rename(ent.StagedPath, ent.FinalPath); err != nil {
			e.rollbackJournal(journal)
			return nil, fmt.Errorf("commit %s: %w", ent.FinalPath, err)
		}
	}

	// Match triggers to queue inside the same DB transaction
	allTriggers, _ := triggers.LoadAll(e.Cfg.TriggersDir())
	matchedTriggers := triggers.Match(allTriggers, touchedPaths, "install")

	mode := "online"
	if e.Cfg.IsCustomRoot() {
		mode = "root"
	}
	items, err := e.commitDB(infos, opts)
	if err != nil {
		e.rollbackJournal(journal)
		return nil, fmt.Errorf("db commit: %w", err)
	}
	for _, info := range infos {
		if err := pkgfs.WritePackageInfo(e.Cfg, info.Meta.Name, info.Meta.Arch, info.Files, info.Meta.Backup, info.Hooks); err != nil {
			e.rollbackJournal(journal)
			return nil, fmt.Errorf("write package info: %w", err)
		}
	}
	if _, err := pkgfs.AppendTransaction(e.Cfg, mode, items, audits); err != nil {
		e.rollbackJournal(journal)
		return nil, fmt.Errorf("write transaction history: %w", err)
	}
	journal.DBCommitted = true
	_ = e.writeJournal(journal)

	// Phase 5: Post-Commit (cleanup .fmpm-old backups, run triggers, post_commit escape hatch)
	for _, ent := range journal.Entries {
		if ent.BackupPath != "" {
			_ = os.Remove(ent.BackupPath)
		}
	}
	triggerPaths := append(append([]string(nil), touchedPaths...), staleRemovalPaths...)
	e.runPathTriggers(triggerPaths)
	for _, t := range matchedTriggers {
		_ = pkgfs.AddPendingTrigger(e.Cfg, t.Name)
		skipped, tErr := triggers.Run(t, e.Cfg.RootDir, e.Cfg.IsCustomRoot())
		if tErr != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", tErr)
		} else if !skipped {
			_ = pkgfs.ClearPendingTrigger(e.Cfg, t.Name)
		}
	}
	for _, ph := range postHooks {
		if err := runHookScript(e.Cfg, ph.pkg, ph.hook, ph.script); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		}
	}
	// Phase 6: Clean
	_ = os.Remove(e.Cfg.JournalPath())
	reportProgress(opts.Progress, 5, 5, "完成")
	notices = append(configNotes, notices...)
	return notices, nil
}

// Recover inspects an incomplete journal.json after a crash and either rolls back or completes cleanup.
func (e *Engine) Recover() (string, error) {
	lock, err := AcquireLock(e.Cfg.LockPath())
	if err != nil {
		return "", err
	}
	defer lock.Release()

	raw, err := os.ReadFile(e.Cfg.JournalPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "clean: no interrupted transaction journal found", nil
		}
		return "", err
	}
	var j Journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return "", fmt.Errorf("parse journal: %w", err)
	}

	if j.DBCommitted {
		for _, ent := range j.Entries {
			if ent.BackupPath != "" {
				_ = os.Remove(ent.BackupPath)
			}
		}
		_ = os.Remove(e.Cfg.JournalPath())
		return fmt.Sprintf("recovered forward: cleaned backups for committed %s", j.TxID), nil
	}

	e.rollbackJournal(&j)
	_ = os.Remove(e.Cfg.JournalPath())
	return fmt.Sprintf("rolled back uncommitted %s cleanly", j.TxID), nil
}

func (e *Engine) verifyConflicts(infos []*flp.PackageInfo, overwrite bool) error {
	var paths []string
	for _, info := range infos {
		for _, f := range info.Files {
			if f.Type != "dir" {
				paths = append(paths, f.Path)
			}
		}
	}
	ownerLookup, err := pkgfs.FindFileOwnersBatch(e.Cfg, paths)
	if err != nil {
		return err
	}

	seen := make(map[string]string)
	for _, info := range infos {
		for _, f := range info.Files {
			if f.Type == "dir" {
				continue
			}
			pkgKey := info.Meta.Name + ":" + info.Meta.Arch
			if prev, ok := seen[f.Path]; ok {
				return fmt.Errorf("intra-transaction file conflict on %s between %s and %s", f.Path, prev, pkgKey)
			}
			seen[f.Path] = pkgKey

			owners := ownerLookup.Owners(f.Path)
			for _, o := range owners {
				if o.PkgName == info.Meta.Name && o.PkgArch == info.Meta.Arch {
					continue // upgrading self
				}
				return fmt.Errorf("file conflict: %s is already owned by %s:%s", f.Path, o.PkgName, o.PkgArch)
			}

			if !overwrite && len(owners) == 0 {
				full := filepath.Join(e.Cfg.RootDir, strings.TrimPrefix(f.Path, "/"))
				if _, err := os.Lstat(full); err == nil {
					return fmt.Errorf("untracked file exists on disk: %s (pass --overwrite to replace)", f.Path)
				}
			}
		}
	}
	return nil
}

func (e *Engine) stageArchive(archivePath string, info *flp.PackageInfo, txID string, oldFiles map[string]db.FileRecord, backupSet map[string]bool) ([]JournalEntry, []string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	dec, err := flp.OpenDecompressor(f)
	if err != nil {
		return nil, nil, err
	}
	defer dec.Close()

	tr := tar.NewReader(dec)
	if info.FormatVersion == 2 {
		return e.stageRootfsTar(tr, info, txID, oldFiles, backupSet)
	}
	target := info.PayloadEntry
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, nil, fmt.Errorf("v1 package has no data.tar entry")
		}
		if err != nil {
			return nil, nil, err
		}
		name := flp.NormalizeEntryName(hdr.Name)
		if target != "" {
			if name != target {
				continue
			}
		} else if !flp.IsDataTarEntry(name) {
			continue
		}
		payload, err := flp.OpenDecompressor(tr)
		if err != nil {
			return nil, nil, fmt.Errorf("open %s: %w", name, err)
		}
		defer payload.Close()
		return e.stageRootfsTar(tar.NewReader(payload), info, txID, oldFiles, backupSet)
	}
}

// deferredHardlink is a hard link whose tar target may be staged later in the
// same archive. Resolving it after all regular entries are staged also avoids
// linking to the old version of a file that is being replaced in this
// transaction.
type deferredHardlink struct {
	finalAbs    string
	finalPath   string
	stagedPath  string
	targetAbs   string
	targetFinal string
}

// stageRootfsTar stages every rootfs entry from tr next to its final path.
func (e *Engine) stageRootfsTar(tr *tar.Reader, info *flp.PackageInfo, txID string, oldFiles map[string]db.FileRecord, backupSet map[string]bool) ([]JournalEntry, []string, error) {
	var entries []JournalEntry
	var notes []string
	stagedPaths := make(map[string]string, len(info.Files))
	var hardlinks []deferredHardlink

	// Build manifest lookup for SHA256 on backup files
	manifestSHA := make(map[string]string, len(info.Files))
	for _, mf := range info.Files {
		manifestSHA[mf.Path] = mf.SHA256
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name := flp.NormalizeEntryName(hdr.Name)
		if name == "" || name == "." || (info.FormatVersion == 2 && flp.IsV2ReservedEntry(name)) {
			continue
		}

		cleanRel := filepath.Clean(name)
		if cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			return nil, nil, fmt.Errorf("illegal path in archive: %s", hdr.Name)
		}
		absLogical := "/" + filepath.ToSlash(cleanRel)
		finalPath := filepath.Join(e.Cfg.RootDir, cleanRel)

		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(finalPath, os.FileMode(hdr.Mode)&0777); err != nil {
				return nil, nil, err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(finalPath), 0755); err != nil {
			return nil, nil, err
		}

		// Three-way config merge for backup files during upgrade
		if backupSet[absLogical] && hdr.Typeflag == tar.TypeReg {
			if oldRec, hadOld := oldFiles[absLogical]; hadOld {
				if diskSHA, err := flp.HashFile(finalPath); err == nil {
					newSHA := manifestSHA[absLogical]
					userModified := diskSHA != oldRec.SHA256
					pkgModified := newSHA != oldRec.SHA256
					if userModified && !pkgModified {
						// Keep user's config untouched
						continue
					}
					if userModified && pkgModified {
						// Preserve user's config, write new config as <path>.fmnew
						fmnewPath := finalPath + ".fmnew"
						staged := filepath.Join(filepath.Dir(fmnewPath), "."+filepath.Base(fmnewPath)+".fmpm-new."+txID)
						if err := writeRegFile(staged, tr, hdr); err != nil {
							return nil, nil, err
						}
						entries = append(entries, JournalEntry{FinalPath: fmnewPath, StagedPath: staged})
						notes = append(notes, i18n.T("tx.config_fmnew", absLogical, absLogical+".fmnew"))
						continue
					}
				}
			}
		}

		stagedPath := filepath.Join(filepath.Dir(finalPath), "."+filepath.Base(finalPath)+".fmpm-new."+txID)
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if err := writeRegFile(stagedPath, tr, hdr); err != nil {
				return nil, nil, err
			}
			stagedPaths[absLogical] = stagedPath
		case tar.TypeSymlink:
			_ = os.Remove(stagedPath)
			if err := os.Symlink(hdr.Linkname, stagedPath); err != nil {
				return nil, nil, err
			}
			stagedPaths[absLogical] = stagedPath
		case tar.TypeLink:
			linkRel := filepath.Clean(flp.NormalizeEntryName(hdr.Linkname))
			if linkRel == ".." || strings.HasPrefix(linkRel, "../") {
				return nil, nil, fmt.Errorf("illegal hard link target in archive: %s", hdr.Linkname)
			}
			hardlinks = append(hardlinks, deferredHardlink{
				finalAbs:    absLogical,
				finalPath:   finalPath,
				stagedPath:  stagedPath,
				targetAbs:   "/" + filepath.ToSlash(linkRel),
				targetFinal: filepath.Join(e.Cfg.RootDir, linkRel),
			})
			continue
		default:
			continue
		}

		entries = append(entries, JournalEntry{
			FinalPath:  finalPath,
			StagedPath: stagedPath,
		})
	}

	pending := hardlinks
	for len(pending) > 0 {
		pendingTargets := make(map[string]bool, len(pending))
		for _, h := range pending {
			pendingTargets[h.finalAbs] = true
		}
		var next []deferredHardlink
		var resolved []deferredHardlink
		for _, h := range pending {
			src, ok := stagedPaths[h.targetAbs]
			if !ok {
				if pendingTargets[h.targetAbs] {
					next = append(next, h)
					continue
				}
				if _, err := os.Lstat(h.targetFinal); err == nil {
					src = h.targetFinal
					ok = true
				}
			}
			if !ok {
				next = append(next, h)
				continue
			}
			_ = os.Remove(h.stagedPath)
			if err := os.Link(src, h.stagedPath); err != nil {
				return nil, nil, err
			}
			stagedPaths[h.finalAbs] = h.stagedPath
			resolved = append(resolved, h)
		}
		for _, h := range resolved {
			entries = append(entries, JournalEntry{
				FinalPath:  h.finalPath,
				StagedPath: h.stagedPath,
			})
		}
		if len(next) == len(pending) {
			return nil, nil, fmt.Errorf("hard link target not found: %s", pending[0].targetAbs)
		}
		pending = next
	}
	return entries, notes, nil
}

func writeRegFile(dest string, r io.Reader, hdr *tar.Header) error {
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0777)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, r); err != nil {
		out.Close()
		_ = os.Remove(dest)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(dest)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dest)
		return err
	}
	// Restore special mode bits (setuid/setgid/sticky) and ownership when running as root
	mode := os.FileMode(hdr.Mode & 0777)
	if hdr.Mode&04000 != 0 {
		mode |= os.ModeSetuid
	}
	if hdr.Mode&02000 != 0 {
		mode |= os.ModeSetgid
	}
	if hdr.Mode&01000 != 0 {
		mode |= os.ModeSticky
	}
	_ = os.Chmod(dest, mode)
	if os.Geteuid() == 0 {
		_ = syscall.Chown(dest, hdr.Uid, hdr.Gid)
	}
	return nil
}

func (e *Engine) commitDB(infos []*flp.PackageInfo, opts InstallOptions) ([]pkgfs.TransactionItem, error) {
	var items []pkgfs.TransactionItem
	err := e.DB.Tx(func(tx *sql.Tx) error {
		reason := db.ReasonDependency
		if opts.Manual {
			reason = db.ReasonManual
		}
		now := time.Now().Unix()
		for _, info := range infos {
			m := info.Meta
			var oldVer, oldStatus sql.NullString
			_ = tx.QueryRow(`SELECT version, status FROM packages WHERE name = ? AND arch = ?`, m.Name, m.Arch).Scan(&oldVer, &oldStatus)
			action := libsolver.ActionInstall
			if oldStatus.Valid && oldStatus.String == "installed" {
				action = libsolver.ActionUpgrade
			}
			_, err := tx.Exec(`
				INSERT INTO packages(name, arch, version, status, install_reason, install_size, install_time, repository, meta_json)
				VALUES(?, ?, ?, 'installed', ?, ?, ?, ?, ?)
				ON CONFLICT(name, arch) DO UPDATE SET
					version=excluded.version, status='installed', install_reason=excluded.install_reason,
					install_size=excluded.install_size, install_time=excluded.install_time,
					repository=excluded.repository, meta_json=excluded.meta_json
			`, m.Name, m.Arch, m.Version, reason, m.InstallSize, now, opts.Repository, info.RawMeta)
			if err != nil {
				return err
			}
			items = append(items, pkgfs.TransactionItem{
				PkgName: m.Name, PkgArch: m.Arch, OldVersion: oldVer.String,
				NewVersion: m.Version, Action: action,
			})
		}
		return nil
	})
	return items, err
}

func (e *Engine) commitDBOnly(infos []*flp.PackageInfo, opts InstallOptions) ([]pkgfs.TransactionItem, error) {
	return e.commitDB(infos, opts)
}

func (e *Engine) writeJournal(j *Journal) error {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(e.Cfg.JournalPath()), 0755); err != nil {
		return err
	}
	tmp := e.Cfg.JournalPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, e.Cfg.JournalPath())
}

func (e *Engine) cleanupStaged(j *Journal) {
	for _, ent := range j.Entries {
		if ent.StagedPath != "" {
			_ = os.Remove(ent.StagedPath)
		}
	}
}

func (e *Engine) rollbackJournal(j *Journal) {
	for i := len(j.Entries) - 1; i >= 0; i-- {
		ent := j.Entries[i]
		if ent.BackupPath != "" {
			_ = os.Rename(ent.BackupPath, ent.FinalPath)
		} else if !ent.RemoveOnly && ent.FinalPath != "" {
			_ = os.Remove(ent.FinalPath)
		}
		if ent.StagedPath != "" {
			_ = os.Remove(ent.StagedPath)
		}
	}
}

func (e *Engine) disableRemovedUnits(paths []string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/usr/lib/systemd/system/") &&
			(strings.HasSuffix(p, ".service") || strings.HasSuffix(p, ".socket") || strings.HasSuffix(p, ".timer")) {
			unit := filepath.Base(p)
			_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		}
	}
}
