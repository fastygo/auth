package handlers

import (
	"context"
	"net/http"
	"testing"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"go.laravel.com/auth/social"
)

func TestHandlerSocialEnvPrefix(t *testing.T) {
	cfg := config.Defaults()
	cfg.Social.Providers = []config.SocialProvider{{Name: "google", ClientIDEnv: "HOST_OAUTH_ID", ClientSecretEnv: "HOST_OAUTH_SECRET"}}
	env := func(k string) string { return k }
	inherited, err := fgauth.BuildSocialProvidersWithOptions(cfg.Social.Providers, env, config.Options{SocialEnvPrefix: "HOST_OAUTH_"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		static  *fgauth.SocialProviders
		hooks   Hooks
		allowed bool
	}{
		{name: "default", hooks: Hooks{SocialEnv: env}},
		{name: "hook", hooks: Hooks{SocialEnv: env, SocialEnvPrefix: "HOST_OAUTH_"}, allowed: true},
		{name: "inherited", static: inherited, allowed: true},
		{name: "hook overrides inherited", static: inherited, hooks: Hooks{SocialEnvPrefix: "OTHER_"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hooks := tc.hooks
			hooks.ConfigFor = func(*http.Request) (config.Config, error) { return cfg, nil }
			h := New(nil, config.Defaults(), tc.static, "", hooks)
			ctx := context.WithValue(context.Background(), requestConfigKey{}, requestConfig{owner: h, cfg: cfg})
			s, err := h.socialFor(ctx)
			if !tc.allowed {
				if err == nil {
					t.Fatal("disallowed credential reference accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			opts, err := s.providers.Options(social.Google)
			if err != nil || opts.Client.ClientID != "HOST_OAUTH_ID" {
				t.Fatalf("provider credentials: %v", err)
			}
		})
	}
}
