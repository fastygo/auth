package cli_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/examples"
	"github.com/fastygo/auth/export"
	"github.com/fastygo/auth/internal/cli"
	"github.com/fastygo/auth/schema"
)

var update = flag.Bool("update", false, "rewrite golden help output")

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestHelpGolden(t *testing.T) {
	code, out, errOut := run(t, "", "help")
	if code != 0 || errOut != "" {
		t.Fatalf("help: code %d stderr %q", code, errOut)
	}
	path := filepath.Join("testdata", "help.txt")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Fatalf("help differs from golden\n%s", out)
	}
	code, _, _ = run(t, "")
	if code != 2 {
		t.Fatalf("no args exit %d, want 2", code)
	}
	code, _, _ = run(t, "", "nope")
	if code != 2 {
		t.Fatalf("unknown command exit %d, want 2", code)
	}
}

func TestSchemaAndValidate(t *testing.T) {
	code, out, errOut := run(t, "", "schema")
	if code != 0 || errOut != "" || out != string(schema.JSON) {
		t.Fatalf("schema: code %d", code)
	}
	code, out, errOut = run(t, "", "validate", filepath.Join("..", "..", "examples", "adminity.auth.config.json"))
	if code != 0 {
		t.Fatalf("validate: %d %s", code, errOut)
	}
	cfg, err := config.Load(examples.Adminity)
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Fatal("validate output is not canonical")
	}
	code, _, errOut = run(t, `{"version":1,"hash":{"rounds":2}}`, "validate", "-")
	if code != 1 || !strings.Contains(errOut, "hash.rounds") {
		t.Fatalf("invalid validate: code %d stderr %q", code, errOut)
	}
	code, _, errOut = run(t, `{"version":1,"unknown":true}`, "validate", "-")
	if code != 1 || !strings.Contains(errOut, "unknown key") {
		t.Fatalf("unknown key: code %d stderr %q", code, errOut)
	}
}

func TestInitProfiles(t *testing.T) {
	dir := t.TempDir()
	for _, profile := range []string{"default", "adminity", "authfly"} {
		out := filepath.Join(dir, profile+".json")
		code, _, errOut := run(t, "", "init", "--profile", profile, "-o", out)
		if code != 0 {
			t.Fatalf("init %s: %d %s", profile, code, errOut)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		switch profile {
		case "default":
			raw, _ = config.Marshal(config.Defaults())
		case "adminity":
			raw = examples.Adminity
		case "authfly":
			raw = examples.Authfly
		}
		cfg, err := config.Load(raw)
		if err != nil {
			t.Fatal(err)
		}
		want, err := config.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("init %s is not canonical", profile)
		}
		code, _, _ = run(t, "", "init", "--profile", profile, "-o", out)
		if code != 1 {
			t.Fatalf("init overwrite %s exit %d, want 1", profile, code)
		}
		code, _, errOut = run(t, "", "init", "--profile", profile, "-o", out, "--force")
		if code != 0 {
			t.Fatalf("init force %s: %d %s", profile, code, errOut)
		}
	}
	code, _, _ := run(t, "", "init", "--profile", "other")
	if code != 2 {
		t.Fatalf("bad profile exit %d, want 2", code)
	}
}

func TestSetAndGet(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "auth.config.json")
	if code, _, errOut := run(t, "", "init", "-o", file); code != 0 {
		t.Fatalf("init: %d %s", code, errOut)
	}
	code, _, errOut := run(t, "", "set", file, "twoFactor.enabled=true", "session.driver=database", "apiTokens.defaultScopes=records.read,records.write")
	if code != 0 {
		t.Fatalf("set: %d %s", code, errOut)
	}
	code, out, errOut := run(t, "", "get", file, "twoFactor.enabled")
	if code != 0 || strings.TrimSpace(out) != "true" {
		t.Fatalf("get bool: %d %q %s", code, out, errOut)
	}
	code, out, _ = run(t, "", "get", file, "session.driver")
	if code != 0 || strings.TrimSpace(out) != "database" {
		t.Fatalf("get string: %d %q", code, out)
	}
	code, out, _ = run(t, "", "get", file, "apiTokens.defaultScopes")
	if code != 0 || !strings.Contains(out, "records.write") {
		t.Fatalf("get list: %d %q", code, out)
	}
	code, _, errOut = run(t, "", "set", file, "hash.rounds=2")
	if code != 1 || !strings.Contains(errOut, "hash.rounds") {
		t.Fatalf("invalid set: %d %q", code, errOut)
	}
	code, _, _ = run(t, "", "get", file, "no.such")
	if code != 1 {
		t.Fatalf("unknown get exit %d, want 1", code)
	}
}

func TestExportParity(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		t.Run(name, func(t *testing.T) {
			src := filepath.Join("..", "..", "examples", name+".auth.config.json")
			raw, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(raw)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := export.Build(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantZip, err := tree.Zip()
			if err != nil {
				t.Fatal(err)
			}
			canonical, err := config.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := export.ConstructorJSON(tree, canonical)
			if err != nil {
				t.Fatal(err)
			}

			zipPath := filepath.Join(t.TempDir(), "out.zip")
			code, _, errOut := run(t, "", "export", src, "--zip", zipPath)
			if code != 0 {
				t.Fatalf("export zip: %d %s", code, errOut)
			}
			gotZip, err := os.ReadFile(zipPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotZip, wantZip) {
				t.Fatal("CLI zip differs from Tree.Zip")
			}
			zr, err := zip.NewReader(bytes.NewReader(gotZip), int64(len(gotZip)))
			if err != nil {
				t.Fatal(err)
			}
			if len(zr.File) != len(tree) {
				t.Fatalf("zip entries %d, tree %d", len(zr.File), len(tree))
			}

			code, out, errOut := run(t, "", "export", src, "--json")
			if code != 0 {
				t.Fatalf("export json: %d %s", code, errOut)
			}
			if out != string(wantJSON) {
				t.Fatal("CLI JSON differs from constructor export JSON")
			}
			var payload struct {
				Tree      map[string]string `json:"tree"`
				Paths     []string          `json:"paths"`
				Manifest  export.Manifest   `json:"manifest"`
				Canonical string            `json:"canonical"`
			}
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Canonical != string(canonical) {
				t.Fatal("canonical differs")
			}
			if len(payload.Tree) != len(tree) {
				t.Fatal("tree size differs")
			}
			for p, b := range tree {
				if payload.Tree[p] != string(b) {
					t.Fatalf("%s differs", p)
				}
			}

			dir := t.TempDir()
			code, _, errOut = run(t, "", "export", src, "--out", dir)
			if code != 0 {
				t.Fatalf("export dir: %d %s", code, errOut)
			}
			code, out, errOut = run(t, "", "check", src, "--dir", dir)
			if code != 0 || strings.TrimSpace(out) != "ok" {
				t.Fatalf("check: %d %s %s", code, out, errOut)
			}
			if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("CHANGED=\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			code, _, errOut = run(t, "", "check", "--dir", dir)
			if code != 1 || !strings.Contains(errOut, "changed") {
				t.Fatalf("drift: %d %s", code, errOut)
			}
		})
	}
}

func TestInitThenExportDeterministic(t *testing.T) {
	dir := t.TempDir()
	var zips [][]byte
	for i := 0; i < 2; i++ {
		cfgPath := filepath.Join(dir, "cfg.json")
		code, _, errOut := run(t, "", "init", "--profile", "adminity", "-o", cfgPath, "--force")
		if code != 0 {
			t.Fatalf("init: %d %s", code, errOut)
		}
		zipPath := filepath.Join(dir, "out.zip")
		code, _, errOut = run(t, "", "export", cfgPath, "--zip", zipPath)
		if code != 0 {
			t.Fatalf("export: %d %s", code, errOut)
		}
		b, err := os.ReadFile(zipPath)
		if err != nil {
			t.Fatal(err)
		}
		zips = append(zips, b)
	}
	if !bytes.Equal(zips[0], zips[1]) {
		t.Fatal("init then export is not deterministic")
	}
	code, out, _ := run(t, string(examples.Authfly), "export", "-", "--json")
	if code != 0 {
		t.Fatalf("stdin export: %d", code)
	}
	cfg, err := config.Load(examples.Authfly)
	if err != nil {
		t.Fatal(err)
	}
	want, err := export.ConstructorJSONFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Fatal("stdin export JSON differs")
	}
	_ = io.Discard
}

func TestVersion(t *testing.T) {
	code, out, errOut := run(t, "", "version")
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "fastygo-auth ") {
		t.Fatalf("version: %d %q %q", code, out, errOut)
	}
}
