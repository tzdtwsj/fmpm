package repo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/flmpst/fmpm/internal/config"
	"github.com/flmpst/fmpm/internal/flp"
	"github.com/flmpst/fmpm/internal/progress"
)

// PackageIndexEntry is one package entry derived from a v1 Packages.xz index.
type PackageIndexEntry struct {
	flp.Meta
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	FileSize int64  `json:"size"`
}

// V1PackageEntry is one entry of a v1 per-architecture Packages.xz index.
type V1PackageEntry struct {
	flp.V1Meta
	Hash map[string]string `json:"hash"`
	Size int64             `json:"size"`
}

// RepoMetadata is the signed JSON header at <base>/metadata.
type RepoMetadata struct {
	Repos   map[string][]string `json:"repos"`
	SHA256s map[string]string   `json:"sha256s"`
}

// SyncRepo syncs a single repository (auto-dispatching v1 vs v2).
func SyncRepo(cfg *config.Config, rc config.RepoConfig) error {
	if !rc.Enabled || len(rc.Mirrors) == 0 {
		return nil
	}
	client := &http.Client{Timeout: time.Duration(cfg.Download.TimeoutSec) * time.Second}
	if rc.Format == "v2" || rc.Channel != "" {
		return syncRepoV2(cfg, client, rc)
	}
	meta, metaMirror, err := fetchRepoMetadata(cfg, client, rc)
	if err != nil {
		return fmt.Errorf("sync %s: %w", rc.Name, err)
	}
	repoArches, ok := meta.Repos[rc.Name]
	if !ok {
		return fmt.Errorf("sync %s: metadata does not declare repository %q", rc.Name, rc.Name)
	}
	supported := make(map[string]bool, len(repoArches))
	for _, arch := range repoArches {
		supported[strings.TrimSpace(arch)] = true
	}
	matched := false
	for _, arch := range rc.Arches {
		if !supported[arch] {
			continue
		}
		matched = true
		if err := syncRepoArchV1(cfg, client, rc, arch, meta, metaMirror); err != nil {
			return fmt.Errorf("sync %s/%s: %w", rc.Name, arch, err)
		}
	}
	if !matched {
		return fmt.Errorf("sync %s: no configured architecture is supported by repository metadata (configured=%v, supported=%v)",
			rc.Name, rc.Arches, repoArches)
	}
	return nil
}

// fetchRepoMetadata downloads <base>/metadata and verifies the signature in its
// tail over the JSON prefix.
func fetchRepoMetadata(cfg *config.Config, client *http.Client, rc config.RepoConfig) (*RepoMetadata, string, error) {
	var lastErr error
	for _, mirror := range rc.Mirrors {
		url := strings.TrimRight(mirror, "/") + "/metadata"
		raw, err := httpGetBytesWithProgress(client, url, fmt.Sprintf("下载 %s metadata", rc.Name))
		if err != nil {
			lastErr = err
			continue
		}
		meta, payloads, sig, err := parseRepoMetadata(raw)
		if err != nil {
			lastErr = fmt.Errorf("parse metadata from %s: %w", mirror, err)
			continue
		}
		verified := false
		for _, payload := range payloads {
			if err := verifyV1Signature(payload, sig, cfg); err == nil {
				verified = true
				break
			}
		}
		if !verified {
			lastErr = fmt.Errorf("metadata signature failed (%s)", mirror)
			continue
		}
		return meta, mirror, nil
	}
	return nil, "", fmt.Errorf("all mirrors failed: %w", lastErr)
}

// parseRepoMetadata splits metadata into the JSON prefix and appended signature.
func parseRepoMetadata(raw []byte) (*RepoMetadata, [][]byte, []byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var meta RepoMetadata
	if err := dec.Decode(&meta); err != nil {
		return nil, nil, nil, err
	}
	jsonEnd := int(dec.InputOffset())
	if jsonEnd <= 0 || jsonEnd > len(raw) {
		return nil, nil, nil, fmt.Errorf("invalid metadata JSON boundary")
	}
	tail := raw[jsonEnd:]
	sigStart := -1
	if idx := bytes.Index(tail, []byte("-----BEGIN PGP SIGNATURE-----")); idx >= 0 {
		sigStart = jsonEnd + idx
	} else {
		trimmed := bytes.TrimLeft(tail, " \t\r\n")
		sigStart = len(raw) - len(trimmed)
	}
	if sigStart < jsonEnd || sigStart >= len(raw) {
		return nil, nil, nil, fmt.Errorf("metadata has no signature")
	}
	sig := bytes.TrimSpace(raw[sigStart:])
	if len(sig) == 0 {
		return nil, nil, nil, fmt.Errorf("metadata has an empty signature")
	}
	payloads := [][]byte{raw[:jsonEnd]}
	if sigStart != jsonEnd {
		payloads = append(payloads, raw[:sigStart])
		trimmedPayload := bytes.TrimRight(raw[:sigStart], " \t\r\n")
		if len(trimmedPayload) > 0 && !bytes.Equal(trimmedPayload, raw[:jsonEnd]) {
			payloads = append(payloads, trimmedPayload)
		}
	}
	if len(meta.Repos) == 0 {
		return nil, nil, nil, fmt.Errorf("metadata has no repos")
	}
	if len(meta.SHA256s) == 0 {
		return nil, nil, nil, fmt.Errorf("metadata has no sha256s")
	}
	return &meta, payloads, sig, nil
}

// syncRepoArchV1 syncs one architecture using metadata SHA-256 values. If the
// local Packages.xz already matches, no network download is performed.
func syncRepoArchV1(cfg *config.Config, client *http.Client, rc config.RepoConfig, arch string, meta *RepoMetadata, metaMirror string) error {
	key := "packages/" + rc.Name + "/" + arch + "/Packages.xz"
	expected := metadataHash(meta, key)
	if expected == "" {
		return fmt.Errorf("metadata has no sha256 for %s", key)
	}
	localPath := PackagesIndexPath(cfg, rc.Name, arch)
	if localHash, err := flp.HashFile(localPath); err == nil && strings.EqualFold(localHash, expected) {
		return nil
	}

	mirrors := append([]string{metaMirror}, rc.Mirrors...)
	var lastErr error
	for _, mirror := range mirrors {
		url := strings.TrimRight(mirror, "/") + "/" + key
		raw, err := httpGetBytesWithProgress(client, url, fmt.Sprintf("下载 %s/%s Packages.xz", rc.Name, arch))
		if err != nil {
			lastErr = err
			continue
		}
		if got := sha256Hex(raw); !strings.EqualFold(got, expected) {
			lastErr = fmt.Errorf("sha256 mismatch for %s from %s: got %s, want %s", key, mirror, got, expected)
			continue
		}
		if err := SaveRawPackagesIndex(cfg, rc.Name, arch, raw); err != nil {
			return err
		}
		pkgs, err := parseIndexBytes(raw)
		if err != nil {
			lastErr = err
			continue
		}
		return SaveRepoIndex(cfg, rc, arch, mirror, pkgs)
	}
	return fmt.Errorf("all mirrors failed: %w", lastErr)
}

func metadataHash(meta *RepoMetadata, key string) string {
	if v, ok := meta.SHA256s[key]; ok {
		return strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := meta.SHA256s["/"+key]; ok {
		return strings.ToLower(strings.TrimSpace(v))
	}
	return ""
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func parseIndexBytes(raw []byte) ([]PackageIndexEntry, error) {
	dec, err := flp.OpenDecompressor(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(dec)
	dec.Close()
	if err != nil {
		return nil, err
	}
	return parseV1PackagesIndex(plain)
}

func verifyV1Signature(payload, sig []byte, cfg *config.Config) error {
	entries, err := os.ReadDir(cfg.KeyringsDir())
	if err != nil {
		return fmt.Errorf("read keyring dir %s: %w", cfg.KeyringsDir(), err)
	}
	var lastErr error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if err := verifyOpenPGP(payload, sig, filepath.Join(cfg.KeyringsDir(), entry.Name())); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if lastErr == nil {
		return fmt.Errorf("no OpenPGP public keys found in %s", cfg.KeyringsDir())
	}
	return fmt.Errorf("signature did not match any key in %s: %w", cfg.KeyringsDir(), lastErr)
}

// parseV1PackagesIndex converts a v1 Packages.xz JSON array into package entries.
func parseV1PackagesIndex(data []byte) ([]PackageIndexEntry, error) {
	var entries []V1PackageEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse v1 packages index: %w", err)
	}
	out := make([]PackageIndexEntry, 0, len(entries))
	for _, e := range entries {
		if e.Name == "" || e.Version == "" || e.Architecture == "" {
			return nil, fmt.Errorf("v1 index entry is missing name/version/architecture")
		}
		if strings.ContainsAny(e.Name, "/\\\x00") || strings.ContainsAny(e.Version, "/\\\x00") {
			return nil, fmt.Errorf("v1 index entry has illegal path characters: %q %q", e.Name, e.Version)
		}
		sha := ""
		for k, v := range e.Hash {
			if strings.EqualFold(k, "sha256") {
				sha = strings.TrimSpace(v)
				break
			}
		}
		if sha == "" {
			return nil, fmt.Errorf("v1 index entry %s %s has no sha256 hash", e.Name, e.Version)
		}
		out = append(out, PackageIndexEntry{
			Meta:     e.V1Meta.ToMeta(),
			Filename: e.Name + "_" + e.Version + ".flp",
			SHA256:   strings.ToLower(sha),
			FileSize: e.Size,
		})
	}
	return out, nil
}

// PackageURL returns the download URL of a package for either v1 or v2 repositories.
func PackageURL(rc config.RepoConfig, mirror, arch, filename string) string {
	base := strings.TrimRight(mirror, "/")
	if rc.Format == "v2" || rc.Channel != "" {
		channel := rc.Channel
		if channel == "" {
			channel = "stable"
		}
		return fmt.Sprintf("%s/%s/%s/%s/%s", base, channel, rc.Name, arch, strings.TrimLeft(filename, "/"))
	}
	return fmt.Sprintf("%s/packages/%s/%s/%s", base, rc.Name, arch, filename)
}

func httpGetBytesWithProgress(client *http.Client, url, title string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	bar := progress.New(title, resp.ContentLength)
	defer bar.Done()
	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
			bar.Add(int64(n))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func httpGetBytes(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

func verifyOpenPGP(payload, sigBytes []byte, pubKeyPath string) error {
	keyData, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("read public key %s: %w", pubKeyPath, err)
	}
	keyring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(keyData))
	if err != nil {
		keyring, err = openpgp.ReadKeyRing(bytes.NewReader(keyData))
		if err != nil {
			return fmt.Errorf("read public key %s: %w", pubKeyPath, err)
		}
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(payload), bytes.NewReader(sigBytes), nil); err == nil {
		return nil
	}
	_, err = openpgp.CheckDetachedSignature(keyring, bytes.NewReader(payload), bytes.NewReader(sigBytes), nil)
	return err
}

// V2ReleaseFileRef describes a content-addressed index file referenced by Release.json.
type V2ReleaseFileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// V2Release is the signed entry manifest at {mirror}/{channel}/{repo}/{arch}/Release.json.
type V2Release struct {
	FormatVersion int                         `json:"format_version"`
	Channel       string                      `json:"channel"`
	Repo          string                      `json:"repo"`
	Arch          string                      `json:"arch"`
	Serial        int64                       `json:"serial"`
	GeneratedAt   int64                       `json:"generated_at"`
	ExpiresAt     int64                       `json:"expires_at"`
	Files         map[string]V2ReleaseFileRef `json:"files"`
}

// V2PackageIndexEntry is one package entry inside by-hash/packages.<sha16>.json.zst.
type V2PackageIndexEntry struct {
	flp.V2Meta
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	FileSize int64  `json:"file_size"`
}

// V2PackagesIndex is the v2 static repository package index payload.
type V2PackagesIndex struct {
	FormatVersion int                   `json:"format_version"`
	Packages      []V2PackageIndexEntry `json:"packages"`
}

func syncRepoV2(cfg *config.Config, client *http.Client, rc config.RepoConfig) error {
	channel := rc.Channel
	if channel == "" {
		channel = "stable"
	}
	for _, arch := range rc.Arches {
		if err := syncRepoArchV2(cfg, client, rc, channel, arch); err != nil {
			return fmt.Errorf("sync v2 %s/%s: %w", rc.Name, arch, err)
		}
	}
	return nil
}

func syncRepoArchV2(cfg *config.Config, client *http.Client, rc config.RepoConfig, channel, arch string) error {
	var lastErr error
	for _, mirror := range rc.Mirrors {
		baseURL := fmt.Sprintf("%s/%s/%s/%s", strings.TrimRight(mirror, "/"), channel, rc.Name, arch)
		relRaw, err := httpGetBytesWithProgress(client, baseURL+"/Release.json", fmt.Sprintf("下载 %s/%s Release.json", rc.Name, arch))
		if err != nil {
			lastErr = err
			continue
		}
		sigRaw, err := httpGetBytes(client, baseURL+"/Release.json.sig")
		if err != nil {
			lastErr = fmt.Errorf("fetch Release.json.sig: %w", err)
			continue
		}
		if err := verifyV2Signature(relRaw, sigRaw, cfg, rc); err != nil {
			lastErr = err
			continue
		}
		var rel V2Release
		if err := json.Unmarshal(relRaw, &rel); err != nil {
			lastErr = fmt.Errorf("parse Release.json: %w", err)
			continue
		}
		if rel.ExpiresAt > 0 && time.Now().Unix() > rel.ExpiresAt {
			lastErr = fmt.Errorf("Release.json expired at %d", rel.ExpiresAt)
			continue
		}
		pkgRef, ok := rel.Files["packages"]
		if !ok {
			lastErr = fmt.Errorf("Release.json missing files.packages entry")
			continue
		}
		idxRaw, err := httpGetBytesWithProgress(client, baseURL+"/"+strings.TrimLeft(pkgRef.Path, "/"), fmt.Sprintf("下载 %s/%s packages 索引", rc.Name, arch))
		if err != nil {
			lastErr = err
			continue
		}
		if got := sha256Hex(idxRaw); !strings.EqualFold(got, pkgRef.SHA256) {
			lastErr = fmt.Errorf("sha256 mismatch for %s: got %s, want %s", pkgRef.Path, got, pkgRef.SHA256)
			continue
		}
		pkgs, err := parseV2PackagesIndexBytes(idxRaw)
		if err != nil {
			lastErr = err
			continue
		}
		return SaveRepoIndex(cfg, rc, arch, mirror, pkgs)
	}
	return fmt.Errorf("all mirrors failed: %w", lastErr)
}

func parseV2PackagesIndexBytes(raw []byte) ([]PackageIndexEntry, error) {
	dec, err := flp.OpenDecompressor(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(dec)
	dec.Close()
	if err != nil {
		return nil, err
	}
	var idx V2PackagesIndex
	if err := json.Unmarshal(plain, &idx); err != nil {
		return nil, fmt.Errorf("parse v2 packages index: %w", err)
	}
	out := make([]PackageIndexEntry, 0, len(idx.Packages))
	for _, e := range idx.Packages {
		if e.Name == "" || e.Version == "" || e.Arch == "" {
			return nil, fmt.Errorf("v2 index entry is missing name/version/arch")
		}
		out = append(out, PackageIndexEntry{
			Meta:     e.V2Meta.ToMeta(),
			Filename: e.Filename,
			SHA256:   strings.ToLower(strings.TrimSpace(e.SHA256)),
			FileSize: e.FileSize,
		})
	}
	return out, nil
}

func verifyV2Signature(payload, sig []byte, cfg *config.Config, rc config.RepoConfig) error {
	if rc.GPGKey != "" {
		return verifyOpenPGP(payload, sig, rc.GPGKey)
	}
	for _, dir := range []string{cfg.KeysDir(), cfg.KeyringsDir()} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if err := verifyOpenPGP(payload, sig, filepath.Join(dir, entry.Name())); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("v2 Release.json signature did not match any configured OpenPGP key")
}
