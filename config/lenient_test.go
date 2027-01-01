package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func lenientProvider(name string, changes map[string]any) map[string]any {
	p := map[string]any{
		"name":            name,
		"clientIdEnv":     "FASTYGO_AUTH_SOCIAL_ID",
		"clientSecretEnv": "FASTYGO_AUTH_SOCIAL_SECRET",
		"authorizeUrl":    "https://idp.example.com/authorize",
		"tokenUrl":        "https://idp.example.com/token",
		"userinfoUrl":     "https://idp.example.com/userinfo",
	}
	for k, v := range changes {
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	return p
}

func lenientData(t *testing.T, providers ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"version": 1,
		"session": map[string]any{"lifetimeMinutes": 77},
		"social":  map[string]any{"providers": providers, "linkByVerifiedEmail": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadLenientDropsInvalidProviders(t *testing.T) {
	data := lenientData(t,
		lenientProvider("first", map[string]any{"clientSecretEnv": "DATABASE_PASSWORD"}),
		lenientProvider("first", nil),
		lenientProvider("insecure", map[string]any{"tokenUrl": "http://localhost:8080/token"}),
		lenientProvider("first", map[string]any{"tokenUrl": "https://other.example.com/token"}),
		lenientProvider("google", map[string]any{"authorizeUrl": nil, "tokenUrl": nil, "userinfoUrl": nil}),
		lenientProvider("custom", map[string]any{"kind": "builtin"}),
		lenientProvider("BAD", nil),
		lenientProvider("scopes", map[string]any{"scopes": []string{"openid", "openid"}}),
		lenientProvider("missing", map[string]any{"clientIdEnv": nil}),
		lenientProvider("url", map[string]any{"authorizeUrl": "ftp://idp.example.com"}),
		lenientProvider("last", nil),
	)
	cfg, dropped, err := LoadLenient(data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range cfg.Social.Providers {
		names = append(names, p.Name+":"+p.Kind)
	}
	if want := []string{"first:oidc", "google:builtin", "last:oidc"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("kept %v, want %v", names, want)
	}
	if cfg.Session.LifetimeMinutes != 77 || !cfg.Social.LinkByVerifiedEmail {
		t.Fatal("other settings were not preserved")
	}
	if cfg.Social.Providers[0].TokenURL != "https://idp.example.com/token" {
		t.Fatal("duplicate replaced the first valid provider")
	}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	type item struct{ field, code string }
	var got []item
	for _, e := range dropped {
		got = append(got, item{e.Field, e.Code})
		if !strings.HasPrefix(e.Error(), "config: "+e.Field) {
			t.Errorf("error text %q does not identify %s", e.Error(), e.Field)
		}
	}
	want := []item{
		{"social.providers[0].clientSecretEnv", CodeEnvNotAllowed},
		{"social.providers[2].tokenUrl", CodeInsecureURL},
		{"social.providers[3].name", CodeDuplicate},
		{"social.providers[5]", CodeInvalidValue},
		{"social.providers[6].name", CodeInvalidFormat},
		{"social.providers[7].scopes", CodeDuplicate},
		{"social.providers[8].clientIdEnv", CodeRequired},
		{"social.providers[9].authorizeUrl", CodeInvalidURL},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dropped:\n%v\nwant:\n%v", got, want)
	}
	if _, err := Load(data); err == nil {
		t.Fatal("strict loader accepted invalid providers")
	}
}

func TestLoadLenientOptionsAndValidConfig(t *testing.T) {
	dev := lenientProvider("dev", map[string]any{
		"authorizeUrl": "http://localhost:8080/authorize",
		"tokenUrl":     "http://127.0.0.1:8080/token",
		"userinfoUrl":  "http://[::1]:8080/userinfo",
		"clientIdEnv":  "HOST_ID", "clientSecretEnv": "HOST_SECRET",
	})
	data := lenientData(t, dev)
	opts := Options{AllowLoopbackHTTP: true, SocialEnvPrefix: "HOST_"}
	cfg, dropped, err := LoadLenient(data, opts)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("dropped %v, err %v", dropped, err)
	}
	strict, err := LoadWithOptions(data, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, strict) {
		t.Fatalf("lenient and strict results differ:\n%+v\n%+v", cfg, strict)
	}
	_, dropped, err = LoadLenient(data, Options{AllowLoopbackHTTP: true})
	if err != nil || len(dropped) != 1 || dropped[0].Code != CodeEnvNotAllowed {
		t.Fatalf("default prefix: dropped %v, err %v", dropped, err)
	}

	for _, input := range []string{`{"version":1}`, `{"version":1,"social":{"providers":[]}}`} {
		got, dropped, err := LoadLenient([]byte(input), Options{})
		want, werr := Load([]byte(input))
		if err != nil || werr != nil || len(dropped) != 0 || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %+v, %v, %v", input, got, dropped, err)
		}
	}
	all := lenientData(t, lenientProvider("bad", map[string]any{"clientIdEnv": "SECRET"}))
	cfg, dropped, err = LoadLenient(all, Options{})
	if err != nil || len(dropped) != 1 || len(cfg.Social.Providers) != 0 {
		t.Fatalf("all dropped: %+v, %v, %v", cfg.Social, dropped, err)
	}
}

func TestLoadLenientFatalErrors(t *testing.T) {
	bad := `{"name":"bad","clientIdEnv":"SECRET","clientSecretEnv":"SECRET"}`
	cases := []string{
		`{`,
		`[]`,
		`{"social":{}}`,
		`{"version":1} {}`,
		`{"version":2}`,
		fmt.Sprintf(`{"version":1,"hash":{"rounds":2},"social":{"providers":[%s]}}`, bad),
		fmt.Sprintf(`{"version":1,"apiTokens":{"defaultScopes":[]},"social":{"providers":[%s]}}`, bad),
		fmt.Sprintf(`{"version":1,"unknown":true,"social":{"providers":[%s]}}`, bad),
		fmt.Sprintf(`{"version":1,"session":null,"social":{"providers":[%s]}}`, bad),
		fmt.Sprintf(`{"version":1,"social":{"providers":[%s],"linkByVerifiedEmail":"yes"}}`, bad),
		`{"version":1,"social":{"providers":{}}}`,
		`{"version":1,"social":{"providers":null}}`,
		`{"version":1,"social":{"providers":[null]}}`,
		`{"version":1,"social":{"providers":["bad"]}}`,
		`{"version":1,"social":{"providers":[{"name":"x","clientSecret":"value"}]}}`,
		`{"version":1,"social":{"providers":[{"name":5}]}}`,
		`{"version":1,"social":{"providers":[{"name":"x","scopes":null}]}}`,
	}
	for _, input := range cases {
		cfg, dropped, err := LoadLenient([]byte(input), Options{})
		if err == nil {
			t.Errorf("accepted %s", input)
			continue
		}
		if dropped != nil || !reflect.DeepEqual(cfg, Config{}) {
			t.Errorf("%s returned a partial result", input)
		}
	}
	_, _, err := LoadLenient(lenientData(t, lenientProvider("first", nil)), Options{SocialEnvPrefix: "1bad"})
	if err == nil {
		t.Fatal("invalid options accepted")
	}
	_, _, err = LoadLenient([]byte(`{"version":1,"apiTokens":{"defaultScopes":[]}}`), Options{})
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Field != "apiTokens.defaultScopes" {
		t.Fatalf("want apiTokens.defaultScopes error, got %v", err)
	}
}
