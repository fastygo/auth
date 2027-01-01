package export_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/export"
)

var update = flag.Bool("update", false, "rewrite golden files under testdata/export")

func loadExample(t *testing.T, name string) config.Config {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "examples", name+".auth.config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestGoldenExamples(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		t.Run(name, func(t *testing.T) {
			tree, err := export.Build(loadExample(t, name))
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join("..", "testdata", "export", name)
			if *update {
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
				if err := tree.WriteDir(dir); err != nil {
					t.Fatal(err)
				}
			}
			got := map[string]bool{}
			for _, p := range tree.Paths() {
				got[p] = true
				want, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
				if err != nil {
					t.Fatalf("%s: %v (run go test ./export -update)", p, err)
				}
				if !bytes.Equal(want, tree[p]) {
					t.Errorf("%s differs from golden", p)
				}
				if bytes.Contains(tree[p], []byte("\r")) {
					t.Errorf("%s has CR", p)
				}
				if len(tree[p]) == 0 || tree[p][len(tree[p])-1] != '\n' {
					t.Errorf("%s has no trailing newline", p)
				}
			}
			err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				rel, err := filepath.Rel(dir, path)
				if err != nil {
					return err
				}
				rel = filepath.ToSlash(rel)
				if !got[rel] {
					t.Errorf("golden has extra file %s", rel)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeterministic(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		cfg := loadExample(t, name)
		a, err := export.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := export.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		canon, err := config.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		round, err := config.Load(canon)
		if err != nil {
			t.Fatal(err)
		}
		c, err := export.Build(round)
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []export.Tree{b, c} {
			if strings.Join(a.Paths(), "\n") != strings.Join(other.Paths(), "\n") {
				t.Fatalf("%s: paths differ", name)
			}
			for _, p := range a.Paths() {
				if !bytes.Equal(a[p], other[p]) {
					t.Fatalf("%s: %s differs", name, p)
				}
			}
		}
	}
}

func TestManifest(t *testing.T) {
	cfg := loadExample(t, "adminity")
	tree, err := export.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m export.Manifest
	if err := json.Unmarshal(tree[export.ManifestName], &m); err != nil {
		t.Fatal(err)
	}
	if strings.Join(m.Screens, ",") != "login,profile" {
		t.Fatalf("screens = %v", m.Screens)
	}
	canon, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	if m.ConfigSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("config sha = %s", m.ConfigSHA256)
	}
	if len(m.Files) != len(tree)-1 {
		t.Fatalf("manifest lists %d files, tree has %d", len(m.Files), len(tree))
	}
	for i, f := range m.Files {
		if i > 0 && m.Files[i-1].Path >= f.Path {
			t.Fatalf("manifest not sorted at %s", f.Path)
		}
		if f.Path == export.ManifestName {
			t.Fatal("manifest lists itself")
		}
		body, ok := tree[f.Path]
		if !ok {
			t.Fatalf("missing %s", f.Path)
		}
		sum := sha256.Sum256(body)
		if f.SHA256 != hex.EncodeToString(sum[:]) || f.Bytes != len(body) {
			t.Fatalf("bad digest for %s", f.Path)
		}
	}
	encoded, err := json.Marshal(tree)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["authwire/authwire.go"] != string(tree["authwire/authwire.go"]) {
		t.Fatal("tree JSON does not carry file contents as strings")
	}
}

func TestFeatureTogglesOff(t *testing.T) {
	tree, err := export.Build(loadExample(t, "authfly"))
	if err != nil {
		t.Fatal(err)
	}
	wire := string(tree["authwire/authwire.go"])
	for _, bad := range []string{"two-factor.challenge", "password.reset", "two-factor-challenge"} {
		if strings.Contains(wire, bad) {
			t.Errorf("authfly wiring contains %s", bad)
		}
	}
	adminity, err := export.Build(loadExample(t, "adminity"))
	if err != nil {
		t.Fatal(err)
	}
	aw := string(adminity["authwire/authwire.go"])
	for _, bad := range []string{"SocialProviders", "BuildSocialProviders", "ApplyBuiltin"} {
		if strings.Contains(aw, bad) {
			t.Errorf("adminity wiring contains %s", bad)
		}
	}
	if !strings.Contains(aw, "two-factor.challenge") || !strings.Contains(aw, "password.reset") {
		t.Error("adminity wiring is missing named routes")
	}
	if !strings.Contains(wire, "SocialProviders") {
		t.Error("authfly wiring is missing social providers")
	}
}

func TestWriteDirRejectsEscape(t *testing.T) {
	tree := export.Tree{"../escape": []byte("x\n")}
	if err := tree.WriteDir(t.TempDir()); err == nil {
		t.Fatal("expected error")
	}
}

func TestGeneratedAppCompiles(t *testing.T) {
	if testing.Short() {
		t.Skip("compile test")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"adminity", "authfly"} {
		t.Run(name, func(t *testing.T) {
			tree, err := export.Build(loadExample(t, name))
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := tree.WriteDir(dir); err != nil {
				t.Fatal(err)
			}
			if name == "adminity" {
				smoke := []byte(smokeTest)
				if err := os.WriteFile(filepath.Join(dir, "authwire", "smoke_test.go"), smoke, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			run := func(args ...string) {
				t.Helper()
				cmd := exec.Command("go", args...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GOWORK=off")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
				}
			}
			run("mod", "init", "app")
			run("mod", "edit", "-require=go.laravel.com@v0.7.0", "-replace=github.com/fastygo/auth="+root)
			run("mod", "tidy")
			run("build", "./...")
			run("vet", "./...")
			if name == "adminity" {
				run("test", "./authwire")
			}
		})
	}
}

const smokeTest = `package authwire_test

import (
	"context"
	"net/url"
	"path/filepath"
	"testing"

	fgauth "github.com/fastygo/auth"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"app/authwire"
)

func TestLoginSmoke(t *testing.T) {
	dsn := "sqlite://" + filepath.Join(t.TempDir(), "auth.db")
	store, err := authwire.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	created, err := store.Users.SeedDevAdmin(context.Background(), func(k string) string {
		return map[string]string{"FASTYGO_AUTH_DEV_SEED": "1", "APP_ENV": "local"}[k]
	})
	if err != nil || !created {
		t.Fatalf("seed: created=%v err=%v", created, err)
	}

	opts := authwire.Options(store)
	opts.Drivers = []db.Driver{sqlite.Driver}
	prev := opts.Routes.Web
	opts.Routes.Web = func(r *routing.Router, cfg *config.Config) {
		if prev != nil {
			prev(r, cfg)
		}
		r.Post("/login", func(req *web.Request) *web.Response {
			remember := req.FormValue("remember") == "1"
			if err := lgauth.Attempt(req, req.FormValue("login"), req.FormValue("password"), remember); err != nil {
				return web.Fail(err)
			}
			return web.Text("ok")
		})
		r.Get("/me", func(req *web.Request) *web.Response {
			u := lgauth.User[fgauth.User](req.Context())
			if u == nil {
				return web.Text("guest")
			}
			return web.Text("user:" + u.Name)
		})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"SESSION_DRIVER": "database",
		"DATABASE_URL":   dsn,
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}))
	if got := c.Get("/me").AssertOK(); got.Body != "guest" {
		t.Fatalf("guest sees %q", got.Body)
	}
	c.PostJSON("/login", map[string]string{"login": "admin", "password": "wrong"}).AssertStatus(422)
	c.Post("/login", url.Values{"login": {"admin"}, "password": {fgauth.DevAdminPassword}, "remember": {"1"}}).AssertOK()
	if got := c.Get("/me").AssertOK(); got.Body != "user:admin" {
		t.Fatalf("signed in sees %q", got.Body)
	}
	if code := c.Get("/two-factor-challenge").Status; code != 501 {
		t.Fatalf("challenge placeholder status %d", code)
	}
}
`
