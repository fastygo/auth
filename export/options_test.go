package export_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/export"
)

func loopbackConfig() config.Config {
	cfg := config.Defaults()
	cfg.Social.Providers = []config.SocialProvider{{
		Name: "dev", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_SECRET",
		AuthorizeURL: "http://localhost:8080/authorize",
		TokenURL:     "http://127.0.0.1:8080/token",
		UserinfoURL:  "http://[::1]:8080/userinfo",
	}}
	return cfg
}

func TestBuildWithOptionsLoopback(t *testing.T) {
	cfg := loopbackConfig()
	dev := config.Options{AllowLoopbackHTTP: true}
	checkInsecure := func(err error) {
		t.Helper()
		var ve *config.ValidationError
		if !errors.As(err, &ve) || ve.Code != config.CodeInsecureURL || ve.Field != "social.providers[0].authorizeUrl" {
			t.Fatalf("want insecure URL error, got %v", err)
		}
	}
	_, err := export.Build(cfg)
	checkInsecure(err)
	_, err = export.BuildWithOptions(cfg, config.Options{})
	checkInsecure(err)
	_, err = export.ConstructorJSONFor(cfg)
	checkInsecure(err)
	_, err = export.ConstructorJSONForWithOptions(cfg, config.Options{})
	checkInsecure(err)

	tree, err := export.BuildWithOptions(cfg, dev)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(tree["authwire/authwire.go"])
	for _, want := range []string{
		"return authconfig.LoadWithOptions([]byte(configJSON), authconfig.Options{AllowLoopbackHTTP: true})",
		"fgauth.BuildSocialProvidersWithOptions(SocialProviders, nil, authconfig.Options{AllowLoopbackHTTP: true})",
		"hooks.AllowLoopbackHTTP = true",
	} {
		if !strings.Contains(wire, want) {
			t.Errorf("generated wiring lacks %q", want)
		}
	}
	if _, err := config.LoadWithOptions(tree["auth.config.json"], dev); err != nil {
		t.Fatal(err)
	}
	body, err := export.ConstructorJSONForWithOptions(cfg, dev)
	if err != nil {
		t.Fatal(err)
	}
	want, err := export.ConstructorJSON(tree, tree["auth.config.json"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, want) {
		t.Fatal("constructor JSON differs from the exported tree")
	}
	var decoded struct{ Canonical string }
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Canonical != string(tree["auth.config.json"]) {
		t.Fatalf("constructor canonical config differs: %v", err)
	}

	cfg.Social.Providers[0].TokenURL = "http://idp.example.com/token"
	_, err = export.BuildWithOptions(cfg, dev)
	var ve *config.ValidationError
	if !errors.As(err, &ve) || ve.Code != config.CodeInsecureURL {
		t.Fatalf("non-loopback HTTP accepted: %v", err)
	}
	if _, err := export.ConstructorJSONForWithOptions(cfg, dev); err == nil {
		t.Fatal("constructor accepted non-loopback HTTP")
	}
}

func TestBuildWithOptionsDefaultsAndPrefix(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		cfg := loadExample(t, name)
		a, err := export.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := export.BuildWithOptions(cfg, config.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: default options changed the export", name)
		}
	}

	cfg := loopbackConfig()
	cfg.Social.Providers[0].ClientIDEnv = "HOST_ID"
	cfg.Social.Providers[0].ClientSecretEnv = "HOST_SECRET"
	opts := config.Options{AllowLoopbackHTTP: true, SocialEnvPrefix: "HOST_"}
	tree, err := export.BuildWithOptions(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(tree["authwire/authwire.go"])
	for _, want := range []string{
		`authconfig.Options{SocialEnvPrefix: "HOST_", AllowLoopbackHTTP: true}`,
		`hooks.SocialEnvPrefix = "HOST_"`,
	} {
		if !strings.Contains(wire, want) {
			t.Errorf("generated wiring lacks %q:\n%s", want, wire)
		}
	}
	if _, err := export.BuildWithOptions(cfg, config.Options{SocialEnvPrefix: "1bad"}); err == nil {
		t.Fatal("invalid prefix accepted")
	}

	tree, err = export.BuildWithOptions(config.Defaults(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "authwire.go", tree["authwire/authwire.go"], 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tree["authwire/authwire.go"]), "hooks.AllowLoopbackHTTP = true") {
		t.Fatal("export without providers did not preserve handler option")
	}
}

func TestGeneratedAppWithOptions(t *testing.T) {
	if testing.Short() {
		t.Skip("compile test")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := export.BuildWithOptions(loopbackConfig(), config.Options{AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := tree.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	test := `package authwire

import "testing"

func TestDevelopmentConfigLoads(t *testing.T) {
	cfg, err := Config()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Social.Providers) != 1 || Social == nil {
		t.Fatal("development provider was not loaded")
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "authwire", "options_test.go"), []byte(test), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"mod", "init", "app"},
		{"mod", "edit", "-require=go.laravel.com@v0.7.0", "-replace=github.com/fastygo/auth=" + root},
		{"mod", "tidy"},
		{"test", "./authwire"},
	} {
		cmd := exec.Command("go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
}
