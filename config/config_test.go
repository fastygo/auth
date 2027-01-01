package config

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	for _, in := range []string{`{"version":1}`} {
		c, err := Load([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		want, _ := Marshal(Defaults())
		got, _ := Marshal(c)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: defaults differ\n%s\n%s", in, got, want)
		}
	}
}

func TestRoundTripBytes(t *testing.T) {
	for _, path := range []string{"../examples/adminity.auth.config.json"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Load(data)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		out, err := Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("%s: round trip differs\n%s", path, out)
		}
		if !bytes.HasSuffix(out, []byte("}\n")) || bytes.Contains(out, []byte("\r")) {
			t.Fatal("canonical output must use LF and end with a newline")
		}
		again, _ := Load(out)
		out2, _ := Marshal(again)
		if !bytes.Equal(out, out2) {
			t.Fatal("not stable")
		}
	}
}

func TestPartialConfigCanonical(t *testing.T) {
	c, err := Load([]byte(`{"session":{"driver":"database"},"version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := Marshal(c)
	full, _ := Marshal(Defaults())
	if !bytes.Equal(out, bytes.Replace(full, []byte(`"driver": "cookie"`), []byte(`"driver": "database"`), 1)) {
		t.Fatalf("partial config not canonical:\n%s", out)
	}
}

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"unknown top key":         `{"version":1,"magicLink":{}}`,
		"unknown nested key":      `{"version":1,"login":{"username":true}}`,
		"missing version":         `{"login":{"identifier":"email"}}`,
		"wrong version":           `{"version":2}`,
		"bad identifier":          `{"version":1,"login":{"identifier":"username"}}`,
		"remember too long":       `{"version":1,"remember":{"lifetimeDays":401}}`,
		"remember zero":           `{"version":1,"remember":{"lifetimeDays":0}}`,
		"throttle zero":           `{"version":1,"throttle":{"loginPerMinute":0}}`,
		"two factor throttle":     `{"version":1,"throttle":{"twoFactorPerMinute":6}}`,
		"confirmation zero":       `{"version":1,"passwordConfirmation":{"withinMinutes":0}}`,
		"idle negative":           `{"version":1,"idleTimeout":{"minutes":-1}}`,
		"reset lifetime fixed":    `{"version":1,"passwordReset":{"linkLifetimeMinutes":30}}`,
		"verify lifetime fixed":   `{"version":1,"emailVerification":{"linkLifetimeMinutes":5}}`,
		"pii default":             `{"version":1,"apiTokens":{"defaultScopes":["records.read","pii.read"]}}`,
		"unknown scope":           `{"version":1,"apiTokens":{"defaultScopes":["dataset:app"]}}`,
		"duplicate scope":         `{"version":1,"apiTokens":{"defaultScopes":["records.read","records.read"]}}`,
		"empty scopes":            `{"version":1,"apiTokens":{"defaultScopes":[]}}`,
		"bad session driver":      `{"version":1,"session":{"driver":"sqlite"}}`,
		"hash driver":             `{"version":1,"hash":{"driver":"argon2id"}}`,
		"rounds low":              `{"version":1,"hash":{"rounds":3}}`,
		"rounds high":             `{"version":1,"hash":{"rounds":32}}`,
		"wrong type":              `{"version":1,"devSeed":{"enabled":"yes"}}`,
		"float":                   `{"version":1,"hash":{"rounds":12.0}}`,
		"null":                    `{"version":1,"hash":null}`,
		"section not object":      `{"version":1,"login":3}`,
		"trailing data":           `{"version":1} {}`,
		"array":                   `[]`,
		"not json":                `{`,
		"social unknown key":      `{"version":1,"social":{"google":{}}}`,
		"social provider unknown": `{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_A","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_B","clientSecret":"x"}]}}`,
		"social secret value":     `{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"A B","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_B"}]}}`,
		"social missing env":      `{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_A"}]}}`,
		"social bad name":         `{"version":1,"social":{"providers":[{"name":"Google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_A","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_B"}]}}`,
		"social duplicate":        `{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_A","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_B"},{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_C","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_D"}]}}`,
		"social dup scope":        `{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_A","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_B","scopes":["email","email"]}]}}`,
		"social providers null":   `{"version":1,"social":{"providers":null}}`,
		"social not object":       `{"version":1,"social":[]}`,
	}
	for name, in := range cases {
		if _, err := Load([]byte(in)); err == nil {
			t.Errorf("%s: accepted %s", name, in)
		}
	}
}

func TestValidVariants(t *testing.T) {
	for _, in := range []string{
		`{"version":1,"login":{"identifier":"email"}}`,
		`{"version":1,"remember":{"enabled":false,"lifetimeDays":1}}`,
		`{"version":1,"apiTokens":{"defaultScopes":["records.write","modules.call"],"defaultExpiryDays":30}}`,
		`{"version":1,"session":{"driver":"redis","lifetimeMinutes":30,"expireOnClose":true},"hash":{"rounds":4}}`,
		`{"version":1,"idleTimeout":{"minutes":15},"devSeed":{"enabled":true}}`,
		`{"version":1,"social":{"providers":[{"name":"google","clientIdEnv":"FASTYGO_AUTH_SOCIAL_GOOGLE_CLIENT_ID","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_GOOGLE_CLIENT_SECRET"},{"name":"acme","clientIdEnv":"FASTYGO_AUTH_SOCIAL_ACME_ID","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_ACME_SECRET","authorizeUrl":"https://id.example/oauth/authorize","tokenUrl":"https://id.example/auth/token","userinfoUrl":"https://id.example/auth/userinfo","redirectUrl":"https://app.example/auth/acme/callback","scopes":["openid","email"]}]}}`,
	} {
		c, err := Load([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		out, err := Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Load(out); err != nil {
			t.Errorf("canonical output rejected: %v", err)
		}
	}
}

// TestSchemaDefaultsMatchDefaults compares every "default" in the JSON Schema
// with Defaults() serialized to JSON.
func TestSocialKinds(t *testing.T) {
	c, err := Load([]byte(`{"version":1,"social":{"providers":[{"name":"github","clientIdEnv":"FASTYGO_AUTH_SOCIAL_GITHUB_CLIENT_ID","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_GITHUB_CLIENT_SECRET"},{"name":"authfly","issuer":"https://id.example","authorizeUrl":"https://id.example/oauth/authorize","tokenUrl":"https://id.example/auth/token","userinfoUrl":"https://id.example/auth/userinfo","clientIdEnv":"FASTYGO_AUTH_SOCIAL_AUTHFLY_CLIENT_ID","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_AUTHFLY_CLIENT_SECRET"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Social.Providers[0].Kind != "builtin" || c.Social.Providers[1].Kind != "oidc" {
		t.Fatalf("kinds: %+v", c.Social.Providers)
	}
	if strings.Join(c.Social.Providers[1].Scopes, " ") != "openid email profile" {
		t.Fatalf("oidc default scopes: %v", c.Social.Providers[1].Scopes)
	}
	out, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	out2, _ := Marshal(again)
	if !bytes.Equal(out, out2) {
		t.Fatal("social output not stable")
	}
	data, err := os.ReadFile("../examples/authfly.auth.config.json")
	if err != nil {
		t.Fatal(err)
	}
	preset, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := Marshal(preset)
	if !bytes.Equal(canon, data) {
		t.Fatalf("authfly preset is not canonical:\n%s", canon)
	}
}

func TestSchemaDefaultsMatchDefaults(t *testing.T) {
	data, err := os.ReadFile("../schema/auth.config.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" || !strings.Contains(schema["$id"].(string), "fastygo/auth") {
		t.Fatal("schema dialect or $id")
	}
	def, _ := Marshal(Defaults())
	var defaults map[string]any
	_ = json.Unmarshal(def, &defaults)

	checked := 0
	var walk func(props map[string]any, vals map[string]any, path string)
	walk = func(props map[string]any, vals map[string]any, path string) {
		for name, raw := range props {
			p := raw.(map[string]any)
			key := strings.TrimPrefix(path+"."+name, ".")
			v, present := vals[name]
			if !present {
				t.Errorf("%s: in schema but not in Defaults()", key)
				continue
			}
			if sub, ok := p["properties"].(map[string]any); ok {
				walk(sub, v.(map[string]any), key)
				continue
			}
			d, ok := p["default"]
			if !ok {
				t.Errorf("%s: schema has no default", key)
				continue
			}
			a, _ := json.Marshal(d)
			b, _ := json.Marshal(v)
			if !bytes.Equal(a, b) {
				t.Errorf("%s: schema default %s, Defaults() %s", key, a, b)
			}
			checked++
		}
		for name := range vals {
			if _, ok := props[name]; !ok {
				t.Errorf("%s.%s: in Defaults() but not in schema", path, name)
			}
		}
	}
	walk(schema["properties"].(map[string]any), defaults, "")
	if checked < 20 {
		t.Fatalf("only %d defaults checked", checked)
	}
}
