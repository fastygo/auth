package auth

import (
	"errors"
	"fmt"
	"testing"

	"github.com/fastygo/auth/config"
	"go.laravel.com/auth/social"
)

func policyProvider() config.SocialProvider {
	return config.SocialProvider{
		Name:            "custom",
		Kind:            "oidc",
		ClientIDEnv:     "FASTYGO_AUTH_SOCIAL_CUSTOM_ID",
		ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_CUSTOM_SECRET",
		AuthorizeURL:    "https://id.example.com/authorize",
		TokenURL:        "https://id.example.com/token",
		UserinfoURL:     "https://id.example.com/userinfo",
	}
}

func policyConfig(p config.SocialProvider) config.Config {
	second := config.SocialProvider{Name: "google", Kind: "builtin", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_GOOGLE_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_GOOGLE_SECRET"}
	c := config.Defaults()
	first := second
	first.Name = "github"
	c.Social.Providers = []config.SocialProvider{first, second, p}
	return c
}

func requirePolicyError(t *testing.T, err error, field string) {
	t.Helper()
	if field == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %v is not a *config.ValidationError", err)
	}
	if ve.Field != field || ve.Message == "" {
		t.Fatalf("error %+v, want field %s", ve, field)
	}
}

func TestSocialPolicy(t *testing.T) {
	custom := config.Options{SocialEnvPrefix: "HOST_OAUTH_"}
	cases := []struct {
		name    string
		change  func(*config.SocialProvider)
		options config.Options
		field   string
	}{
		{name: "allowed https", change: func(*config.SocialProvider) {}},
		{name: "disallowed client id", change: func(p *config.SocialProvider) { p.ClientIDEnv = "APP_KEY" }, field: "social.providers[2].clientIdEnv"},
		{name: "disallowed secret", change: func(p *config.SocialProvider) { p.ClientSecretEnv = "DATABASE_URL" }, field: "social.providers[2].clientSecretEnv"},
		{name: "lowercase prefix", change: func(p *config.SocialProvider) { p.ClientSecretEnv = "fastygo_auth_social_secret" }, field: "social.providers[2].clientSecretEnv"},
		{name: "prefix only", change: func(p *config.SocialProvider) { p.ClientSecretEnv = config.DefaultSocialEnvPrefix }, field: "social.providers[2].clientSecretEnv"},
		{name: "custom prefix", options: custom, change: func(p *config.SocialProvider) {
			p.ClientIDEnv, p.ClientSecretEnv = "HOST_OAUTH_ID", "HOST_OAUTH_SECRET"
		}},
		{name: "custom prefix replaces default", options: custom, change: func(*config.SocialProvider) {}, field: "social.providers[0].clientIdEnv"},
		{name: "http rejected", change: func(p *config.SocialProvider) { p.TokenURL = "http://id.example.com/token" }, field: "social.providers[2].tokenUrl"},
		{name: "http authorize rejected", change: func(p *config.SocialProvider) { p.AuthorizeURL = "http://id.example.com/authorize" }, field: "social.providers[2].authorizeUrl"},
		{name: "http userinfo rejected", change: func(p *config.SocialProvider) { p.UserinfoURL = "http://10.0.0.1/userinfo" }, field: "social.providers[2].userinfoUrl"},
		{name: "http localhost", options: config.Options{AllowLoopbackHTTP: true}, change: func(p *config.SocialProvider) { p.TokenURL = "http://localhost:8080/token" }},
		{name: "http ipv4 loopback", options: config.Options{AllowLoopbackHTTP: true}, change: func(p *config.SocialProvider) { p.TokenURL = "http://127.0.0.1:8080/token" }},
		{name: "http ipv6 loopback", options: config.Options{AllowLoopbackHTTP: true}, change: func(p *config.SocialProvider) { p.TokenURL = "http://[::1]:8080/token" }},
		{name: "localhost suffix", change: func(p *config.SocialProvider) { p.TokenURL = "http://localhost.example.com/token" }, field: "social.providers[2].tokenUrl"},
		{name: "localhost userinfo", change: func(p *config.SocialProvider) { p.TokenURL = "http://localhost@example.com/token" }, field: "social.providers[2].tokenUrl"},
		{name: "https userinfo", change: func(p *config.SocialProvider) { p.TokenURL = "https://user@example.com/token" }, field: "social.providers[2].tokenUrl"},
		{name: "https without host", change: func(p *config.SocialProvider) { p.TokenURL = "https:///token" }, field: "social.providers[2].tokenUrl"},
		{name: "other scheme", change: func(p *config.SocialProvider) { p.TokenURL = "ftp://id.example.com/token" }, field: "social.providers[2].tokenUrl"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := policyProvider()
			tc.change(&p)
			cfg := policyConfig(p)
			if tc.options.SocialEnvPrefix != "" && tc.name == "custom prefix" {
				for i := range cfg.Social.Providers[:2] {
					cfg.Social.Providers[i].ClientIDEnv = "HOST_OAUTH_ID"
					cfg.Social.Providers[i].ClientSecretEnv = "HOST_OAUTH_SECRET"
				}
			}
			reads := 0
			env := func(string) string { reads++; return "value" }
			requirePolicyError(t, config.ValidateWithOptions(cfg, tc.options), tc.field)
			built, err := BuildSocialProvidersWithOptions(cfg.Social.Providers, env, tc.options)
			requirePolicyError(t, err, tc.field)
			if reads != 0 {
				t.Fatal("building providers read credentials")
			}
			if tc.field != "" && built != nil {
				t.Fatal("rejected providers were returned")
			}
			if tc.options == (config.Options{}) {
				_, err := BuildSocialProviders(cfg.Social.Providers, env)
				requirePolicyError(t, err, tc.field)
			}
			if tc.field != "" {
				badCfg := config.Defaults()
				badCfg.Social.Providers = cfg.Social.Providers
				if _, err := config.MarshalWithOptions(badCfg, tc.options); err == nil {
					t.Fatal("marshaling accepted invalid providers")
				}
			}
		})
	}
}

func TestSocialPolicyCustomPrefixRoundTrip(t *testing.T) {
	options := config.Options{SocialEnvPrefix: "HOST_OAUTH_"}
	p := policyProvider()
	p.ClientIDEnv, p.ClientSecretEnv = "HOST_OAUTH_ID", "HOST_OAUTH_SECRET"
	cfg := config.Defaults()
	cfg.Social.Providers = []config.SocialProvider{p}
	data, err := config.MarshalWithOptions(cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadWithOptions(data, options); err != nil {
		t.Fatal(err)
	}
	requirePolicyError(t, config.Validate(cfg), "social.providers[0].clientIdEnv")
	if _, err := config.Load(data); err == nil {
		t.Fatal("default loading accepted a custom prefix")
	}
	for _, prefix := range []string{"*", "1HOST_", "HOST ", "HOST-"} {
		bad := config.Options{SocialEnvPrefix: prefix}
		if err := config.ValidateWithOptions(config.Defaults(), bad); err == nil {
			t.Errorf("validation accepted prefix %q", prefix)
		}
		if _, err := BuildSocialProvidersWithOptions(nil, nil, bad); err == nil {
			t.Errorf("builder accepted prefix %q", prefix)
		}
	}
	bad := policyProvider()
	bad.ClientSecretEnv = "APP_KEY"
	cfg.Social.Providers = []config.SocialProvider{bad}
	err = config.Validate(cfg)
	want := "config: social.providers[0].clientSecretEnv must name an environment variable starting with FASTYGO_AUTH_SOCIAL_ followed by a name"
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestBuildSocialProvidersRefusesWithoutValidation(t *testing.T) {
	for _, mutate := range []func(*config.SocialProvider){
		func(p *config.SocialProvider) { p.ClientIDEnv = "APP_KEY" },
		func(p *config.SocialProvider) { p.ClientSecretEnv = "APP_KEY" },
		func(p *config.SocialProvider) { p.TokenURL = "http://attacker.example.com/token" },
	} {
		p := policyProvider()
		mutate(&p)
		reads := []string{}
		env := func(k string) string { reads = append(reads, k); return "value" }
		if _, err := BuildSocialProviders([]config.SocialProvider{p}, env); err == nil {
			t.Fatal("builder accepted an invalid provider")
		}

		// Even a later change to a stored provider must not resolve credentials.
		for _, o := range []config.Options{{}, {SocialEnvPrefix: "HOST_OAUTH_"}} {
			s := &SocialProviders{
				entries: map[social.Provider]config.SocialProvider{"custom": p},
				env:     env,
				options: o,
			}
			if _, err := s.Options("custom"); err == nil {
				t.Fatal("options resolved an invalid provider")
			}
			if _, err := s.Custom(); err == nil {
				t.Fatal("custom providers resolved an invalid provider")
			}
			filtered, _ := s.SupportedCustomProviders(s, []config.SocialProvider{p})
			if _, err := filtered.Options("custom"); err == nil {
				t.Fatal("filtered providers resolved an invalid provider")
			}
		}
		if len(reads) != 0 {
			t.Fatal(fmt.Sprintf("credentials were read: %v", reads))
		}
	}
}
