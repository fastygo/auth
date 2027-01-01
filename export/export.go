// Package export turns an auth.config.json into a deterministic file tree for
// a Laravel Go application. The AdminitY constructor and the CLI both call
// Build, so the same configuration produces byte-identical files.
//
// The generated wiring follows how fastygo/adminity and fastygo/core mount
// fastygo/auth on Laravel Go v0.7.0. See ADR-0001, section A8.
package export

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fastygo/auth/config"
)

// ManifestName is the manifest written into every tree.
const ManifestName = "auth.export.json"

// Screens lists the fastygo/core screen spec IDs that the generated auth uses.
// They are packages/specs/screens/login.json and profile.json in fastygo/core.
// A8 does not generate screens.
var Screens = []string{"login", "profile"}

// Tree maps slash-separated relative paths to file contents. Every file uses LF
// line endings and ends with a newline.
type Tree map[string][]byte

// Paths returns the paths of t in sorted order.
func (t Tree) Paths() []string {
	out := make([]string, 0, len(t))
	for p := range t {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// MarshalJSON encodes the tree as a JSON object of paths to file contents.
// Contents are JSON strings, not base64, so a UI can show the file tree.
// encoding/json writes map keys in sorted order.
func (t Tree) MarshalJSON() ([]byte, error) {
	out := make(map[string]string, len(t))
	for p, b := range t {
		out[p] = string(b)
	}
	return json.Marshal(out)
}

// WriteDir writes every file of t below dir, creating directories as needed.
// Existing files are overwritten. Paths that escape dir are rejected.
func (t Tree) WriteDir(dir string) error {
	if dir == "" {
		return errors.New("export: empty directory")
	}
	for _, p := range t.Paths() {
		clean := path.Clean(p)
		if clean != p || path.IsAbs(p) || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsRune(p, 92) {
			return fmt.Errorf("export: invalid path %q", p)
		}
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, t[p], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ManifestFile is one entry of the manifest.
type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// Manifest describes a generated tree. Files lists every generated file except
// the manifest itself.
type Manifest struct {
	Version       int            `json:"version"`
	ConfigVersion int            `json:"configVersion"`
	ConfigSHA256  string         `json:"configSha256"`
	Screens       []string       `json:"screens"`
	Files         []ManifestFile `json:"files"`
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func text(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte{13, 10}, []byte{10})
	if len(b) == 0 || b[len(b)-1] != 10 {
		b = append(b, 10)
	}
	return b
}

func goSource(src string) ([]byte, error) {
	out, err := format.Source([]byte(src))
	if err != nil {
		return nil, fmt.Errorf("export: generated Go does not parse: %w", err)
	}
	return text(out), nil
}

// Build returns the file tree for cfg, including the manifest.
func Build(cfg config.Config) (Tree, error) {
	return BuildWithOptions(cfg, config.Options{})
}

// BuildWithOptions returns the file tree for cfg validated with host-controlled
// options. The generated wiring uses the same options at runtime.
func BuildWithOptions(cfg config.Config, options config.Options) (Tree, error) {
	canonical, err := config.MarshalWithOptions(cfg, options)
	if err != nil {
		return nil, err
	}
	// Work on the normalized copy so omitted defaults and inferred social kinds
	// do not change the output.
	cfg, err = config.LoadWithOptions(canonical, options)
	if err != nil {
		return nil, err
	}

	tree := Tree{}
	tree["auth.config.json"] = canonical
	tree[".env.example"] = text([]byte(envExample(cfg)))
	for p, src := range migrations() {
		b, err := goSource(src)
		if err != nil {
			return nil, err
		}
		tree[p] = b
	}
	wire, err := goSource(wiringWithOptions(cfg, options))
	if err != nil {
		return nil, err
	}
	tree["authwire/authwire.go"] = wire
	cmd, err := goSource(makeUser)
	if err != nil {
		return nil, err
	}
	tree["authwire/makeuser.go"] = cmd

	m := Manifest{
		Version:       1,
		ConfigVersion: cfg.Version,
		ConfigSHA256:  sum(canonical),
		Screens:       slices.Clone(Screens),
		Files:         []ManifestFile{},
	}
	for _, p := range tree.Paths() {
		m.Files = append(m.Files, ManifestFile{Path: p, SHA256: sum(tree[p]), Bytes: len(tree[p])})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	tree[ManifestName] = buf.Bytes()
	return tree, nil
}

func envExample(cfg config.Config) string {
	var b strings.Builder
	b.WriteString("# Generated by github.com/fastygo/auth/export. Names only; set values in your environment.\n")
	b.WriteString("APP_KEY=\nAPP_URL=\nAPP_ENV=\n")
	b.WriteString("DATABASE_URL=\n")
	b.WriteString("SESSION_DRIVER=\nSESSION_LIFETIME=\nSESSION_EXPIRE_ON_CLOSE=\n")
	if cfg.Session.Driver == "database" {
		b.WriteString("SESSION_TABLE=\n")
	}
	b.WriteString("BCRYPT_ROUNDS=\n")
	b.WriteString("FASTYGO_AUTH_DEV_SEED=\n")
	names := []string{}
	for _, p := range cfg.Social.Providers {
		for _, n := range []string{p.ClientIDEnv, p.ClientSecretEnv} {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	for _, n := range names {
		b.WriteString(n + "=\n")
	}
	return b.String()
}

func q(s string) string { return strconv.Quote(s) }

func boolLit(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
