package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
)

func TestHandlerAllowLoopbackHTTP(t *testing.T) {
	for _, prefix := range []string{"", config.DefaultSocialEnvPrefix} {
		for _, tc := range []struct {
			name    string
			url     string
			allow   bool
			wantErr bool
		}{
			{"default", "http://127.0.0.1:8080", false, true},
			{"localhost", "http://localhost:8080", true, false},
			{"ipv4", "http://127.0.0.1:8080", true, false},
			{"ipv6", "http://[::1]:8080", true, false},
			{"remote", "http://id.example.com", true, true},
			{"https", "https://id.example.com", false, false},
		} {
			t.Run(fmt.Sprintf("prefix=%s/%s", prefix, tc.name), func(t *testing.T) {
				p := config.SocialProvider{
					Name: "custom", Kind: "oidc",
					ClientIDEnv: "FASTYGO_AUTH_SOCIAL_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_SECRET",
					AuthorizeURL: tc.url + "/authorize", TokenURL: tc.url + "/token", UserinfoURL: tc.url + "/userinfo",
				}
				cfg := config.Defaults()
				cfg.Social.Providers = []config.SocialProvider{p}
				env := func(string) string { return "value" }

				// Register the same provider at startup with development HTTP
				// enabled. Per-request handlers must still use their own hook.
				registeredURL := p
				static, err := fgauth.BuildSocialProvidersWithOptions([]config.SocialProvider{registeredURL}, env, config.Options{AllowLoopbackHTTP: true})
				if err != nil {
					if tc.name != "remote" {
						t.Fatal(err)
					}
					static = nil
				}
				for _, mode := range []struct {
					name   string
					static *fgauth.SocialProviders
					prefix string
				}{
					{"no static", nil, prefix},
					{"static", static, prefix},
				} {
					t.Run(mode.name, func(t *testing.T) {
						h := New(nil, config.Defaults(), mode.static, "", Hooks{
							ConfigFor:         func(*http.Request) (config.Config, error) { return cfg, nil },
							SocialEnv:         env,
							SocialEnvPrefix:   mode.prefix,
							AllowLoopbackHTTP: tc.allow,
							Dev:               true,
						})
						ctx := context.WithValue(context.Background(), requestConfigKey{}, requestConfig{owner: h, cfg: cfg})
						_, err := h.socialFor(ctx)
						if !tc.wantErr {
							if err != nil {
								t.Fatal(err)
							}
							return
						}
						var ve *config.ValidationError
						if !errors.As(err, &ve) || ve.Code != config.CodeInsecureURL {
							t.Fatalf("error = %v, want %s", err, config.CodeInsecureURL)
						}
					})
				}
			})
		}
	}
}
