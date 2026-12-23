package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

type Config struct {
	RootDir  string       `toml:"-"`
	CacheDir string       `toml:"cache_dir"`
	Download DownloadConf `toml:"download"`
}

type DownloadConf struct {
	Concurrency int    `toml:"concurrency"`
	TimeoutSec  int    `toml:"timeout_sec"`
	Proxy       string `toml:"proxy"`
}

type RepoConfig struct {
	Name        string   `toml:"name"`
	Format      string   `toml:"format"` // "v1" or "v2"
	Channel     string   `toml:"channel"`
	Priority    int      `toml:"priority"`
	Enabled     bool     `toml:"enabled"`
	Arches      []string `toml:"arches"`
	GPGKey      string   `toml:"gpg_key"`
	MirrorGroup string   `toml:"mirror_group"`
	Mirrors     []string `toml:"mirrors"`
}

type MirrorEntry struct {
	Name    string `toml:"name"`
	Region  string `toml:"region"`
	URL     string `toml:"url"`
	Enabled bool   `toml:"enabled"`
}

type MirrorGroup struct {
	Name    string        `toml:"name"`
	Mirrors []MirrorEntry `toml:"mirrors"`
}

func Default(rootDir string) *Config {
	if rootDir == "" {
		if env := os.Getenv("FMPM_ROOT"); env != "" {
			rootDir = env
		} else {
			rootDir = "/"
		}
	}
	return &Config{
		RootDir:  rootDir,
		CacheDir: filepath.Join(rootDir, "var", "cache", "fmpm"),
		Download: DownloadConf{Concurrency: 4, TimeoutSec: 30},
	}
}

func Load(rootDir string) (*Config, error) {
	cfg := Default(rootDir)
	confPath := filepath.Join(cfg.RootDir, "etc", "fmpm", "fmpm.conf")
	data, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if _, err := toml.Decode(string(data), cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", confPath, err)
	}
	cfg.RootDir = rootDir
	if cfg.CacheDir == "" {
		cfg.CacheDir = filepath.Join(cfg.RootDir, "var", "cache", "fmpm")
	}
	if cfg.Download.Concurrency <= 0 {
		cfg.Download.Concurrency = 4
	}
	if cfg.Download.TimeoutSec <= 0 {
		cfg.Download.TimeoutSec = 30
	}
	return cfg, nil
}

func (c *Config) DBPath() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "packages.db")
}

// InfoDir stores per-package list/conffiles/sha256s and lifecycle hooks.
func (c *Config) InfoDir() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "info")
}

// RepoListsDir stores the downloaded v1 repository indexes as JSON files.
func (c *Config) RepoListsDir() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "lists")
}

// HistoryLogPath stores transaction and file-release history as JSON lines.
func (c *Config) HistoryLogPath() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "history.log")
}

// PendingTriggersPath stores the pending trigger queue, one name per line.
func (c *Config) PendingTriggersPath() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "pending_triggers")
}

func (c *Config) LockPath() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "fmpm.lock")
}

func (c *Config) JournalPath() string {
	return filepath.Join(c.RootDir, "var", "lib", "fmpm", "journal.json")
}

func (c *Config) TriggersDir() string {
	return filepath.Join(c.RootDir, "usr", "lib", "fmpm", "triggers")
}

// SourcesListPath is the v1-style sources.list path.
func (c *Config) SourcesListPath() string {
	return filepath.Join(c.RootDir, "etc", "fmpm", "sources.list")
}

// KeyringsDir is the v1-style OpenPGP keyring directory.
func (c *Config) KeyringsDir() string {
	return filepath.Join(c.RootDir, "etc", "fmpm", "keyrings")
}

// ReposDir is the v2-style repository config directory (/etc/fmpm/repos.d).
func (c *Config) ReposDir() string {
	return filepath.Join(c.RootDir, "etc", "fmpm", "repos.d")
}

// MirrorsDir is the v2-style mirror group directory (/etc/fmpm/mirrors).
func (c *Config) MirrorsDir() string {
	return filepath.Join(c.RootDir, "etc", "fmpm", "mirrors")
}

// KeysDir is the v2-style OpenPGP public key directory (/etc/fmpm/keys).
func (c *Config) KeysDir() string {
	return filepath.Join(c.RootDir, "etc", "fmpm", "keys")
}

// IsCustomRoot reports whether fmpm is targeting a chroot / empty-root directory instead of live "/".
func (c *Config) IsCustomRoot() bool {
	cleaned := filepath.Clean(c.RootDir)
	return cleaned != "/" && cleaned != ""
}

// LoadRepos reads the v1-style sources.list. Each non-comment line is
// "<base-url> <source-name>"; the index lives at
// <base-url>/packages/<source-name>/<arch>/Packages.xz.
func (c *Config) LoadRepos() ([]RepoConfig, error) {
	var repos []RepoConfig
	seen := make(map[string]bool)
	f, err := os.Open(c.SourcesListPath())
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	} else {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 || seen[fields[1]] {
				continue
			}
			seen[fields[1]] = true
			priority := 50 - len(repos)
			if priority < 1 {
				priority = 1
			}
			repos = append(repos, RepoConfig{
				Name:     fields[1],
				Format:   "v1",
				Priority: priority,
				Enabled:  true,
				Arches:   c.v1Arches(),
				Mirrors:  []string{fields[0]},
			})
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	// Also load v2 repository definitions from /etc/fmpm/repos.d/*.toml
	if v2Repos, err := c.loadV2Repos(); err == nil {
		for _, rc := range v2Repos {
			if seen[rc.Name] {
				continue
			}
			seen[rc.Name] = true
			repos = append(repos, rc)
		}
	}
	sort.SliceStable(repos, func(i, j int) bool {
		if repos[i].Priority != repos[j].Priority {
			return repos[i].Priority > repos[j].Priority
		}
		return repos[i].Name < repos[j].Name
	})
	return repos, nil
}

// v1Arches reads the v1 architecture list (/var/lib/fmpm/architectures).
// The v1 client defaults to x86_64 when that file is absent.
func (c *Config) v1Arches() []string {
	path := filepath.Join(c.RootDir, "var", "lib", "fmpm", "architectures")
	raw, err := os.ReadFile(path)
	if err == nil {
		var arches []string
		if json.Unmarshal(raw, &arches) == nil && len(arches) > 0 {
			return arches
		}
	}
	return []string{"x86_64"}
}

func (c *Config) loadV2Repos() ([]RepoConfig, error) {
	entries, err := os.ReadDir(c.ReposDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var repos []RepoConfig
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(c.ReposDir(), e.Name()))
		if err != nil {
			return nil, err
		}
		rc := RepoConfig{
			Format:   "v2",
			Priority: 50,
			Enabled:  true,
		}
		if _, err := toml.Decode(string(raw), &rc); err != nil {
			return nil, fmt.Errorf("parse repo %s: %w", e.Name(), err)
		}
		if rc.Format == "" {
			rc.Format = "v2"
		}
		if rc.MirrorGroup != "" && len(rc.Mirrors) == 0 {
			if mg, err := c.LoadMirrorGroup(rc.MirrorGroup); err == nil {
				for _, m := range mg.Mirrors {
					if m.Enabled && m.URL != "" {
						rc.Mirrors = append(rc.Mirrors, m.URL)
					}
				}
			}
		}
		if len(rc.Arches) == 0 {
			rc.Arches = c.v1Arches()
		}
		if rc.Name == "" {
			rc.Name = strings.TrimSuffix(e.Name(), ".toml")
		}
		repos = append(repos, rc)
	}
	return repos, nil
}

func (c *Config) LoadMirrorGroup(name string) (*MirrorGroup, error) {
	path := filepath.Join(c.MirrorsDir(), name+".toml")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mg MirrorGroup
	if _, err := toml.Decode(string(raw), &mg); err != nil {
		return nil, err
	}
	if mg.Name == "" {
		mg.Name = name
	}
	return &mg, nil
}
