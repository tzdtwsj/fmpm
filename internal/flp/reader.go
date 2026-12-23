package flp

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const (
	// V1MetaEntryPath is the metadata file at the root of a v1 .flp archive.
	V1MetaEntryPath = "package.json"
	// PreventFileEntry is the v1 keep-file list at the root of the archive.
	PreventFileEntry = "prevent_file"
	// DataTarPrefix is the v1 payload archive name; compressed payloads append
	// one of V1DataTarSuffixes.
	DataTarPrefix = "data.tar"
	// V1TriggerHookName is the fixed trigger script stored next to package.json.
	// It receives the fired trigger names as arguments.
	V1TriggerHookName = "trigger"

	// V2 metadata and manifest entries placed strictly at the head of a v2 .flp archive.
	V2MetaEntryPath       = ".FLP/meta.json"
	V2FilesEntryPath      = ".FLP/files.tsv"
	V2PostCommitEntryPath = ".FLP/post_commit"
)

// V1DataTarSuffixes is the v1 payload compression priority order. The first
// matching entry is used exclusively; lower-priority entries are ignored.
var V1DataTarSuffixes = []string{"zst", "xz", "bz2", "gz"}

// V1HookNames lists the scripts supported by the v1 .flp format.
var V1HookNames = []string{
	"pre_install",
	"post_install",
	"pre_remove",
	"post_remove",
	"pre_purge",
	"post_purge",
	"pre_upgrade",
	"post_upgrade",
	V1TriggerHookName,
}

var (
	magicZstd = []byte{0x28, 0xb5, 0x2f, 0xfd}
	magicGzip = []byte{0x1f, 0x8b}
	magicXZ   = []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}
	magicBzip = []byte{'B', 'Z', 'h'}
)

type OptDepend struct {
	Pkg    string `json:"pkg"`
	Reason string `json:"reason"`
}

type Meta struct {
	MetaVersion int         `json:"meta_version"`
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Release     int         `json:"release,omitempty"`
	Arch        string      `json:"arch"`
	Description string      `json:"description,omitempty"`
	Homepage    string      `json:"homepage,omitempty"`
	License     string      `json:"license,omitempty"`
	Licenses    []string    `json:"licenses,omitempty"`
	Tags        []string    `json:"tags,omitempty"`
	Builder     string      `json:"builder,omitempty"`
	BuildTime   int64       `json:"build_time,omitempty"`
	Essential   bool        `json:"essential,omitempty"`
	MultiArch   string      `json:"multi_arch,omitempty"`
	Impact      string      `json:"impact,omitempty"`
	Depends     []string    `json:"depends"`
	OptDepends  []OptDepend `json:"optdepends,omitempty"`
	Provides    []string    `json:"provides,omitempty"`
	Conflicts   []string    `json:"conflicts"`
	Replaces    []string    `json:"replaces,omitempty"`
	Backup      []string    `json:"backup"`
	Notices     []string    `json:"notices,omitempty"`
	Triggers    []string    `json:"triggers"`
	InstallSize int64       `json:"install_size"`
}

// V2Meta is the canonical .FLP/meta.json schema (meta_version = 2) used by v2 .flp
// archives and fmpm-repo v2 by-hash indexes.
type V2Meta struct {
	MetaVersion int         `json:"meta_version"`
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Release     int         `json:"release"`
	Arch        string      `json:"arch"`
	Description string      `json:"description,omitempty"`
	Homepage    string      `json:"homepage,omitempty"`
	Licenses    []string    `json:"licenses"`
	Tags        []string    `json:"tags"`
	Builder     string      `json:"builder,omitempty"`
	BuildTime   int64       `json:"build_time"`
	InstallSize int64       `json:"install_size"`
	Essential   bool        `json:"essential"`
	MultiArch   string      `json:"multi_arch"`
	Impact      string      `json:"impact"`
	Depends     []string    `json:"depends"`
	OptDepends  []OptDepend `json:"optdepends,omitempty"`
	Provides    []string    `json:"provides"`
	Conflicts   []string    `json:"conflicts"`
	Replaces    []string    `json:"replaces"`
	Backup      []string    `json:"backup"`
	Notices     []string    `json:"notices,omitempty"`
}

// ToMeta converts a v2 .FLP/meta.json struct into the unified internal Meta.
func (v *V2Meta) ToMeta() Meta {
	rel := v.Release
	if rel <= 0 {
		rel = 1
	}
	ma := v.MultiArch
	if ma == "" {
		ma = "none"
	}
	impact := v.Impact
	if impact == "" {
		impact = "none"
	}
	nonNil := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	licenses := nonNil(v.Licenses)
	return Meta{
		MetaVersion: 2,
		Name:        v.Name,
		Version:     v.Version,
		Release:     rel,
		Arch:        v.Arch,
		Description: v.Description,
		Homepage:    v.Homepage,
		License:     strings.Join(licenses, ", "),
		Licenses:    licenses,
		Tags:        nonNil(v.Tags),
		Builder:     v.Builder,
		BuildTime:   v.BuildTime,
		Essential:   v.Essential,
		MultiArch:   ma,
		Impact:      impact,
		Depends:     nonNil(v.Depends),
		OptDepends:  v.OptDepends,
		Provides:    nonNil(v.Provides),
		Conflicts:   nonNil(v.Conflicts),
		Replaces:    nonNil(v.Replaces),
		Backup:      nonNil(v.Backup),
		Notices:     v.Notices,
		Triggers:    []string{},
		InstallSize: v.InstallSize,
	}
}

// V1Meta is the on-disk package.json format used by v1 .flp archives and
// Packages.xz repository indexes.
type V1Meta struct {
	MetaVersion  int               `json:"meta_version"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Architecture string            `json:"architecture"`
	Description  string            `json:"description"`
	License      string            `json:"license"`
	Licence      string            `json:"licence"`
	Builder      string            `json:"builder"`
	Homepage     string            `json:"homepage"`
	Dependencies map[string]string `json:"dependencies"`
	Breaks       map[string]string `json:"breaks"`
	Break        map[string]string `json:"break"`
	Triggers     []string          `json:"triggers"`
}

type ManifestEntry struct {
	Path       string // leading slash, e.g. /usr/bin/hello
	Type       string // reg, dir, sym, lnk
	Mode       int64
	UID        int
	GID        int
	Size       int64
	SHA256     string
	LinkTarget string
}

type PackageInfo struct {
	FormatVersion int // 1 for v1 (package.json + data.tar.*), 2 for v2 (.FLP/meta.json + direct rootfs)
	Meta          Meta
	RawMeta       string
	Files         []ManifestEntry
	Hooks         map[string]string
	PostCommit    string
	PayloadEntry  string // selected v1 data.tar.* member (highest-priority compression)
}

// NormalizeEntryName converts a tar member name into a clean relative path.
func NormalizeEntryName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	for strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	return strings.TrimPrefix(name, "/")
}

// IsV1HookName reports whether name is one of the v1 lifecycle hooks.
func IsV1HookName(name string) bool {
	for _, h := range V1HookNames {
		if h == name {
			return true
		}
	}
	return false
}

// IsDataTarEntry reports whether name is a v1 payload archive (data.tar or
// data.tar.zst / .xz / .bz2 / .gz).
func IsDataTarEntry(name string) bool {
	return v1DataTarRank(name) >= 0
}

// v1DataTarRank returns the selection priority of a v1 payload entry (lower is
// preferred). An uncompressed data.tar is the lowest-priority fallback.
func v1DataTarRank(name string) int {
	for i, suffix := range V1DataTarSuffixes {
		if name == DataTarPrefix+"."+suffix {
			return i
		}
	}
	if name == DataTarPrefix {
		return len(V1DataTarSuffixes)
	}
	return -1
}

func OpenDecompressor(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, err
	}
	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], magicZstd):
		zr, err := zstd.NewReader(br)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(zr), nil
	case len(head) >= 2 && bytes.Equal(head[:2], magicGzip):
		return gzip.NewReader(br)
	case len(head) >= 4 && bytes.Equal(head[:3], magicBzip) && head[3] >= '1' && head[3] <= '9':
		return io.NopCloser(bzip2.NewReader(br)), nil
	case len(head) >= 6 && bytes.Equal(head[:6], magicXZ):
		if externalXZEnabled() {
			if rc, err := openExternalXZ(br); err == nil {
				return rc, nil
			}
		}
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(xr), nil
	default:
		return io.NopCloser(br), nil
	}
}

// externalXZEnabled reports whether the system xz command may be used as a
// faster decoder. Set FMPM_XZ=0 to always use the pure-Go decoder.
func externalXZEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("FMPM_XZ"))) {
	case "0", "false", "off", "internal":
		return false
	}
	return true
}

// openExternalXZ streams r through "xz -dc". It is used only for xz streams
// because the pure-Go decoder is much slower on large packages.
func openExternalXZ(r io.Reader) (io.ReadCloser, error) {
	path, err := exec.LookPath("xz")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, "-dc")
	cmd.Stdin = r
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &externalXZReader{cmd: cmd, out: out}, nil
}

type externalXZReader struct {
	cmd     *exec.Cmd
	out     io.ReadCloser
	mu      sync.Mutex
	eof     bool
	closed  bool
	waitErr error
}

func (x *externalXZReader) Read(p []byte) (int, error) {
	n, err := x.out.Read(p)
	if err == io.EOF {
		x.mu.Lock()
		x.eof = true
		x.mu.Unlock()
		if waitErr := x.finish(); waitErr != nil {
			return n, fmt.Errorf("xz: %w", waitErr)
		}
	}
	return n, err
}

func (x *externalXZReader) Close() error {
	x.mu.Lock()
	eof := x.eof
	x.mu.Unlock()
	if !eof && x.cmd.Process != nil {
		_ = x.cmd.Process.Kill()
	}
	return x.finish()
}

func (x *externalXZReader) finish() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return x.waitErr
	}
	x.closed = true
	_ = x.out.Close()
	x.waitErr = x.cmd.Wait()
	if !x.eof {
		// Early Close (for example after an extraction error); the kill status
		// is not an error the caller needs to see.
		return nil
	}
	return x.waitErr
}

func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReadPackageInfo reads metadata (and, for v1 archives, the payload manifest,
// hooks and prevent_file) without extracting the package onto the filesystem.
// It scans the outer archive first to choose exactly one payload according to
// V1DataTarSuffixes, then reads only that payload.
func ReadPackageInfo(flpPath string) (*PackageInfo, error) {
	if v2Info, isV2, err := tryReadV2PackageInfo(flpPath); err != nil {
		return nil, err
	} else if isV2 {
		return v2Info, nil
	}

	info := &PackageInfo{FormatVersion: 1}
	var v1Meta *V1Meta
	var preventRaw string
	bestPayloadRank := -1
	payloadEntry := ""

	readOuter := func(fn func(*tar.Reader) error) error {
		f, err := os.Open(flpPath)
		if err != nil {
			return err
		}
		defer f.Close()
		dec, err := OpenDecompressor(f)
		if err != nil {
			return err
		}
		defer dec.Close()
		return fn(tar.NewReader(dec))
	}

	if err := readOuter(func(tr *tar.Reader) error {
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			name := NormalizeEntryName(hdr.Name)

			switch {
			case name == V1MetaEntryPath:
				raw, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				var vm V1Meta
				if err := json.Unmarshal(raw, &vm); err != nil {
					return fmt.Errorf("parse %s: %w", V1MetaEntryPath, err)
				}
				if vm.MetaVersion != 0 && vm.MetaVersion != 1 {
					return fmt.Errorf("unsupported v1 meta_version: %d", vm.MetaVersion)
				}
				v1Meta = &vm
			case name == PreventFileEntry:
				raw, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				preventRaw = string(raw)
			case IsV1HookName(name):
				raw, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				if info.Hooks == nil {
					info.Hooks = make(map[string]string)
				}
				info.Hooks[name] = string(raw)
			case IsDataTarEntry(name):
				rank := v1DataTarRank(name)
				if bestPayloadRank < 0 || rank < bestPayloadRank {
					bestPayloadRank = rank
					payloadEntry = name
				}
			}
		}
	}); err != nil {
		return nil, err
	}

	if v1Meta == nil {
		return nil, fmt.Errorf("%s not found in %s", V1MetaEntryPath, flpPath)
	}
	if payloadEntry != "" {
		info.PayloadEntry = payloadEntry
		if err := readOuter(func(tr *tar.Reader) error {
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					return fmt.Errorf("selected payload %s not found in %s", payloadEntry, flpPath)
				}
				if err != nil {
					return err
				}
				if NormalizeEntryName(hdr.Name) != payloadEntry {
					continue
				}
				files, err := readPayloadManifest(tr)
				if err != nil {
					return fmt.Errorf("read %s: %w", payloadEntry, err)
				}
				info.Files = files
				return nil
			}
		}); err != nil {
			return nil, err
		}
	}

	info.Meta = v1Meta.ToMeta()
	info.Meta.Backup = intersectPreventFiles(ParsePreventFile(preventRaw), info.Files)
	if info.Hooks == nil {
		info.Hooks = make(map[string]string)
	}
	var installSize int64
	for _, f := range info.Files {
		if f.Type == "reg" {
			installSize += f.Size
		}
	}
	info.Meta.InstallSize = installSize
	raw, err := json.Marshal(info.Meta)
	if err != nil {
		return nil, err
	}
	info.RawMeta = string(raw)
	return info, nil
}

// intersectPreventFiles keeps only prevent_file entries that are actually
// released by this package, so stale prevent_file entries are never recorded.
func intersectPreventFiles(prevent []string, files []ManifestEntry) []string {
	if len(prevent) == 0 {
		return []string{}
	}
	released := make(map[string]bool, len(files))
	for _, f := range files {
		if f.Type != "dir" {
			released[f.Path] = true
		}
	}
	out := make([]string, 0, len(prevent))
	for _, p := range prevent {
		if released[p] {
			out = append(out, p)
		}
	}
	return out
}

// readPayloadManifest streams a (possibly compressed) data.tar and returns a
// file manifest with leading-slash paths and per-file SHA-256 digests.
func readPayloadManifest(r io.Reader) ([]ManifestEntry, error) {
	dec, err := OpenDecompressor(r)
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	tr := tar.NewReader(dec)
	var out []ManifestEntry
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		p, ok, err := manifestPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		entry := ManifestEntry{
			Path: p,
			Mode: int64(hdr.Mode),
			UID:  hdr.Uid,
			GID:  hdr.Gid,
			Size: hdr.Size,
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			entry.Type = "reg"
		case tar.TypeDir:
			entry.Type = "dir"
			entry.Size = 0
		case tar.TypeSymlink:
			entry.Type = "sym"
			entry.Size = 0
			entry.LinkTarget = hdr.Linkname
		case tar.TypeLink:
			entry.Type = "lnk"
			entry.Size = 0
			entry.LinkTarget = strings.TrimPrefix(NormalizeEntryName(hdr.Linkname), "/")
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			// Device nodes and FIFOs are not supported by the manifest model.
			continue
		default:
			continue
		}
		if entry.Type == "reg" {
			h := sha256.New()
			if _, err := io.Copy(h, tr); err != nil {
				return nil, err
			}
			entry.SHA256 = hex.EncodeToString(h.Sum(nil))
		}
		out = append(out, entry)
	}
	return out, nil
}

func manifestPath(name string) (string, bool, error) {
	n := NormalizeEntryName(name)
	if n == "" {
		return "", false, nil
	}
	clean := path.Clean(n)
	if clean == "." {
		return "", false, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false, fmt.Errorf("illegal path in archive: %s", name)
	}
	return "/" + clean, true, nil
}

// ParsePreventFile parses a v1 prevent_file entry. It accepts the three
// historical textual formats: a JSON array, a JSON string, or one path per line.
func ParsePreventFile(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var data any
	if err := json.Unmarshal([]byte(raw), &data); err == nil {
		var items []string
		switch v := data.(type) {
		case []any:
			for _, item := range v {
				items = append(items, fmt.Sprint(item))
			}
		case string:
			items = strings.Split(v, "\n")
		}
		return normalizePreventPaths(items)
	}
	return normalizePreventPaths(strings.Split(raw, "\n"))
}

func normalizePreventPaths(items []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(items))
	for _, item := range items {
		n := NormalizeEntryName(strings.TrimSpace(item))
		if n == "" {
			continue
		}
		clean := path.Clean(n)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			continue
		}
		p := "/" + clean
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// NormalizeTriggers trims, normalizes and deduplicates v1 trigger
// declarations while preserving their declaration order. Entries beginning
// with "/" are file/directory triggers and are cleaned as absolute paths;
// other entries are named triggers and are invoked manually.
func NormalizeTriggers(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "/") {
			t = path.Clean(t)
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// ToMeta converts v1 package metadata into the internal representation.
func (v *V1Meta) ToMeta() Meta {
	license := v.License
	if license == "" {
		license = v.Licence
	}
	breaks := v.Breaks
	if breaks == nil {
		breaks = v.Break
	}
	return Meta{
		MetaVersion: 1,
		Name:        v.Name,
		Version:     v.Version,
		Arch:        v.Architecture,
		Description: v.Description,
		Homepage:    v.Homepage,
		License:     license,
		Builder:     v.Builder,
		Depends:     v1DependencyStrings(v.Dependencies),
		Conflicts:   v1ConflictStrings(breaks),
		Backup:      []string{},
		Triggers:    NormalizeTriggers(v.Triggers),
	}
}

func v1DependencyStrings(deps map[string]string) []string {
	if len(deps) == 0 {
		return []string{}
	}
	names := make([]string, 0, len(deps))
	for name := range deps {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, name := range names {
		alternatives := strings.Split(deps[name], "||")
		parts := make([]string, 0, len(alternatives))
		for _, alt := range alternatives {
			specs := translateV1Tokens(alt)
			if len(specs) == 0 {
				parts = append(parts, name)
			} else {
				parts = append(parts, name+strings.Join(specs, " "))
			}
		}
		out = append(out, strings.Join(parts, "|"))
	}
	return out
}

func v1ConflictStrings(deps map[string]string) []string {
	if len(deps) == 0 {
		return []string{}
	}
	names := make([]string, 0, len(deps))
	for name := range deps {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, name := range names {
		// The solver models a single constraint per conflict target, so use the
		// first non-empty OR alternative.
		alternatives := strings.Split(deps[name], "||")
		var chosen string
		for _, alt := range alternatives {
			if strings.TrimSpace(alt) != "" {
				chosen = alt
				break
			}
		}
		specs := translateV1Tokens(chosen)
		if len(specs) == 0 {
			out = append(out, name)
		} else {
			out = append(out, name+strings.Join(specs, " "))
		}
	}
	return out
}

// translateV1Tokens converts the v1/packaging constraint syntax to operators
// understood by libsolver (which implements RPM-style EVR comparisons).
func translateV1Tokens(pattern string) []string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil
	}
	tokens := strings.FieldsFunc(pattern, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	var out []string
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		switch strings.ToLower(tok) {
		case "", "*", "x":
			continue
		}
		if strings.HasPrefix(tok, "^") || strings.HasPrefix(tok, "~") {
			op := tok[0]
			raw := tok[1:]
			major, minor, micro, ok := numericVersionParts(raw)
			if !ok {
				out = append(out, "=="+raw)
				continue
			}
			var upper string
			if op == '^' {
				switch {
				case major > 0:
					upper = fmt.Sprintf("%d.0.0", major+1)
				case minor > 0:
					upper = fmt.Sprintf("0.%d.0", minor+1)
				default:
					upper = fmt.Sprintf("0.0.%d", micro+1)
				}
			} else if strings.Contains(raw, ".") {
				upper = nextVersionPart(major, minor, micro, 1)
			} else {
				upper = nextVersionPart(major, minor, micro, 0)
			}
			out = append(out, ">="+raw, "<"+upper)
			continue
		}
		if hasWildcardPart(tok) {
			parts := strings.Split(tok, ".")
			idx := -1
			for i, part := range parts {
				l := strings.ToLower(part)
				if l == "x" || l == "*" {
					idx = i
					break
				}
			}
			if idx <= 0 {
				continue
			}
			prefix := parts[:idx]
			lower := make([]int, 3)
			for i := 0; i < len(prefix) && i < 3; i++ {
				lower[i] = mustAtoi(prefix, i)
			}
			upper := append([]int(nil), lower...)
			upperLen := len(prefix)
			if upperLen > 3 {
				upperLen = 3
			}
			if upperLen > 0 {
				upper[upperLen-1]++
				for i := upperLen; i < 3; i++ {
					upper[i] = 0
				}
			}
			out = append(out, fmt.Sprintf(">=%d.%d.%d", lower[0], lower[1], lower[2]), fmt.Sprintf("<%d.%d.%d", upper[0], upper[1], upper[2]))
			continue
		}
		switch {
		case strings.HasPrefix(tok, ">="), strings.HasPrefix(tok, "<="),
			strings.HasPrefix(tok, "=="), strings.HasPrefix(tok, "!="),
			strings.HasPrefix(tok, ">"), strings.HasPrefix(tok, "<"),
			strings.HasPrefix(tok, "="):
			out = append(out, tok)
		default:
			out = append(out, "=="+tok)
		}
	}
	return out
}

func hasWildcardPart(tok string) bool {
	for _, part := range strings.Split(tok, ".") {
		l := strings.ToLower(part)
		if l == "x" || l == "*" {
			return true
		}
	}
	return false
}

func numericVersionParts(raw string) (major, minor, micro int, ok bool) {
	parts := strings.Split(raw, ".")
	if len(parts) == 0 {
		return 0, 0, 0, false
	}
	vals := make([]int, 3)
	for i := 0; i < 3; i++ {
		if i >= len(parts) {
			break
		}
		digits := leadingDigits(parts[i])
		if digits == "" {
			return 0, 0, 0, false
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			return 0, 0, 0, false
		}
		vals[i] = n
	}
	return vals[0], vals[1], vals[2], true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func nextVersionPart(major, minor, micro, index int) string {
	vals := []int{major, minor, micro}
	vals[index]++
	for i := index + 1; i < len(vals); i++ {
		vals[i] = 0
	}
	return fmt.Sprintf("%d.%d.%d", vals[0], vals[1], vals[2])
}

func mustAtoi(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	n, _ := strconv.Atoi(leadingDigits(parts[i]))
	return n
}

// tryReadV2PackageInfo peeks at the leading archive entries for .FLP/meta.json.
// If present, it reads .FLP/meta.json, .FLP/files.tsv, and optional .FLP/post_commit
// without decompressing the full rootfs payload.
func tryReadV2PackageInfo(flpPath string) (*PackageInfo, bool, error) {
	f, err := os.Open(flpPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	dec, err := OpenDecompressor(f)
	if err != nil {
		return nil, false, err
	}
	defer dec.Close()

	tr := tar.NewReader(dec)
	info := &PackageInfo{
		FormatVersion: 2,
		Hooks:         make(map[string]string),
	}
	var v2Meta *V2Meta

	for i := 0; i < 4; i++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
		name := NormalizeEntryName(hdr.Name)
		switch name {
		case V2MetaEntryPath:
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, false, err
			}
			var vm V2Meta
			if err := json.Unmarshal(raw, &vm); err != nil {
				return nil, false, fmt.Errorf("parse %s: %w", V2MetaEntryPath, err)
			}
			v2Meta = &vm
			info.RawMeta = string(raw)
		case V2FilesEntryPath:
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, false, err
			}
			info.Files = parseFilesTSV(string(raw))
		case V2PostCommitEntryPath:
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, false, err
			}
			info.PostCommit = string(raw)
			if strings.TrimSpace(info.PostCommit) != "" {
				info.Hooks["post_install"] = info.PostCommit
			}
		default:
			if v2Meta != nil {
				goto done
			}
			return nil, false, nil
		}
	}

done:
	if v2Meta == nil {
		return nil, false, nil
	}
	info.Meta = v2Meta.ToMeta()
	if info.Meta.InstallSize == 0 && len(info.Files) > 0 {
		var total int64
		for _, e := range info.Files {
			if e.Type == "reg" {
				total += e.Size
			}
		}
		info.Meta.InstallSize = total
	}
	return info, true, nil
}

// IsV2ReservedEntry reports whether a normalized tar entry belongs to .FLP/.
func IsV2ReservedEntry(name string) bool {
	return name == ".FLP" || strings.HasPrefix(name, ".FLP/")
}

func parseFilesTSV(tsv string) []ManifestEntry {
	var out []ManifestEntry
	for _, line := range strings.Split(tsv, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 8 {
			continue
		}
		mode, _ := strconv.ParseInt(cols[2], 8, 64)
		uid, _ := strconv.Atoi(cols[3])
		gid, _ := strconv.Atoi(cols[4])
		size, _ := strconv.ParseInt(cols[5], 10, 64)
		sha := cols[6]
		if sha == "-" {
			sha = ""
		}
		lnk := cols[7]
		if lnk == "-" {
			lnk = ""
		}
		out = append(out, ManifestEntry{
			Path:       cols[0],
			Type:       cols[1],
			Mode:       mode,
			UID:        uid,
			GID:        gid,
			Size:       size,
			SHA256:     sha,
			LinkTarget: lnk,
		})
	}
	return out
}
