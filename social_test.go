package auth_test

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"go.laravel.com/auth/social"
	"go.laravel.com/hash"

	auth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
)

func socialProfile(provider social.Provider, id, email string, verified bool) *social.Profile {
	return &social.Profile{Provider: provider, ID: id, Email: email, EmailVerified: verified, Name: "Social User"}
}

func TestResolveSocialUser(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			raw := prepare(t, tg)
			users := auth.NewUsers(raw, tg.dialect)
			ctx := context.Background()
			off := auth.SocialLoginOptions{}
			on := auth.SocialLoginOptions{LinkByVerifiedEmail: true}

			get := func(t *testing.T, id string) auth.User {
				t.Helper()
				u, err := users.Find(ctx, id)
				if err != nil || u == nil {
					t.Fatalf("find %s: %v", id, err)
				}
				return *u
			}
			local := func(t *testing.T, email string) *auth.User {
				t.Helper()
				u, err := users.CreateUser(ctx, email, "Local", "admin", "local-password")
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			count := func(t *testing.T) int {
				t.Helper()
				var n int
				if err := raw.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			resolve := func(t *testing.T, p *social.Profile, opts auth.SocialLoginOptions) *auth.User {
				t.Helper()
				u, err := users.ResolveSocialUser(ctx, p, opts)
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			refused := func(t *testing.T, p *social.Profile, opts auth.SocialLoginOptions, want error) {
				t.Helper()
				before := count(t)
				u, err := users.ResolveSocialUser(ctx, p, opts)
				if !errors.Is(err, want) || u != nil {
					t.Fatalf("got user %+v, error %v; want %v", u, err, want)
				}
				if after := count(t); after != before {
					t.Fatalf("refused login changed user count from %d to %d", before, after)
				}
			}

			t.Run("new and returning user", func(t *testing.T) {
				u := resolve(t, socialProfile("authfly", "sub-new", "new@example.com", true), off)
				if len(u.ID) != 26 || u.Provider != "authfly" || u.ExternalID == nil || *u.ExternalID != "sub-new" {
					t.Fatalf("new user: %+v", u)
				}
				if u.Role != "editor" || u.Name != "Social User" || !u.HasVerifiedEmail() {
					t.Fatalf("new user defaults: %+v", u)
				}
				var pw sql.NullString
				if err := raw.QueryRow("SELECT password_hash FROM users WHERE email = 'new@example.com'").Scan(&pw); err != nil || pw.Valid {
					t.Fatalf("password_hash = %+v, %v; want NULL", pw, err)
				}
				if hash.Check("", u.AuthPassword()) || hash.Check("anything", u.AuthPassword()) {
					t.Fatal("social user accepts a password")
				}
				before := count(t)
				// The identity match wins even if the email changed or is unverified.
				again := resolve(t, socialProfile("authfly", "sub-new", "changed@example.com", false), off)
				if again.ID != u.ID || count(t) != before {
					t.Fatalf("returning user: %+v", again)
				}
				again = resolve(t, socialProfile("authfly", "sub-new", "", false), auth.SocialLoginOptions{DisableRegistration: true})
				if again.ID != u.ID {
					t.Fatal("returning user not found with registration disabled")
				}
			})

			t.Run("email linking off", func(t *testing.T) {
				l := local(t, "off@example.com")
				refused(t, socialProfile(social.Google, "g-off", "OFF@example.com", true), off, auth.ErrSocialEmailTaken)
				refused(t, socialProfile(social.Google, "g-off", "off@example.com", false), off, auth.ErrSocialEmailTaken)
				if got := get(t, l.ID); !reflect.DeepEqual(got, *l) {
					t.Fatalf("local account changed: %+v", got)
				}
				cfg, err := config.Load([]byte(`{"version":1}`))
				if err != nil || cfg.Social.LinkByVerifiedEmail {
					t.Fatalf("email linking must be off by default: %v", err)
				}
			})

			t.Run("email linking on", func(t *testing.T) {
				l := local(t, "on@example.com")
				refused(t, socialProfile(social.Google, "g-on", "on@example.com", false), on, auth.ErrSocialEmailNotVerified)
				if got := get(t, l.ID); !reflect.DeepEqual(got, *l) {
					t.Fatalf("unverified email changed local account: %+v", got)
				}
				u := resolve(t, socialProfile(social.Google, "g-on", "On@Example.com", true), on)
				if u.ID != l.ID || u.Provider != "google" || u.ExternalID == nil || *u.ExternalID != "g-on" {
					t.Fatalf("linked user: %+v", u)
				}
				if u.Role != "admin" || u.AuthPassword() != l.AuthPassword() || !u.HasVerifiedEmail() {
					t.Fatalf("linking changed role or password: %+v", u)
				}
				if again := resolve(t, socialProfile(social.Google, "g-on", "on@example.com", true), off); again.ID != l.ID {
					t.Fatal("linked user is not found by identity")
				}
				cfg, err := config.Load([]byte(`{"version":1,"social":{"linkByVerifiedEmail":true}}`))
				if err != nil || !cfg.Social.LinkByVerifiedEmail {
					t.Fatalf("email linking config: %v", err)
				}
			})

			t.Run("conflicts", func(t *testing.T) {
				u := resolve(t, socialProfile(social.GitHub, "shared-id", "conflict@example.com", true), off)
				for _, opts := range []auth.SocialLoginOptions{off, on} {
					// Same external id from another provider.
					refused(t, socialProfile(social.Google, "shared-id", "other@example.com", true), opts, auth.ErrSocialDifferentProvider)
					// Same email from another provider.
					refused(t, socialProfile(social.Google, "g-conflict", "conflict@example.com", true), opts, auth.ErrSocialDifferentProvider)
					// Same email from another account of the same provider.
					refused(t, socialProfile(social.GitHub, "gh-conflict", "conflict@example.com", true), opts, auth.ErrSocialEmailTaken)
				}
				if got := get(t, u.ID); !reflect.DeepEqual(got, *u) {
					t.Fatalf("conflicting login changed account: %+v", got)
				}
			})

			t.Run("unverified new user", func(t *testing.T) {
				u := resolve(t, socialProfile(social.Microsoft, "m-unverified", "unverified@example.com", false), on)
				if u.HasVerifiedEmail() {
					t.Fatal("unverified email stored as verified")
				}
			})

			t.Run("invalid and disabled registration", func(t *testing.T) {
				refused(t, nil, off, auth.ErrSocialProfile)
				refused(t, socialProfile("", "x", "x@example.com", true), off, auth.ErrSocialProfile)
				refused(t, socialProfile(social.Google, "", "x@example.com", true), off, auth.ErrSocialProfile)
				refused(t, socialProfile("local", "x", "x@example.com", true), off, auth.ErrSocialProfile)
				refused(t, socialProfile(social.Google, "no-email", " ", true), off, auth.ErrSocialEmailRequired)
				refused(t, socialProfile(social.Google, "closed", "closed@example.com", true), auth.SocialLoginOptions{DisableRegistration: true}, auth.ErrSocialRegistrationDisabled)
				u := resolve(t, socialProfile(social.Google, "viewer", "viewer@example.com", true), auth.SocialLoginOptions{DefaultRole: "viewer"})
				if u.Role != "viewer" {
					t.Fatalf("role = %q", u.Role)
				}
			})
		})
	}
}

func TestBuildSocialProviders(t *testing.T) {
	values := map[string]string{
		"FASTYGO_AUTH_SOCIAL_MY_GOOGLE_ID": "google-id", "FASTYGO_AUTH_SOCIAL_MY_GOOGLE_SECRET": "google-secret",
		"FASTYGO_AUTH_SOCIAL_MY_IDP_ID": "idp-id", "FASTYGO_AUTH_SOCIAL_MY_IDP_SECRET": "idp-secret",
	}
	reads := 0
	env := func(k string) string { reads++; return values[k] }
	b, err := auth.BuildSocialProviders([]config.SocialProvider{
		{Name: "google", Kind: "builtin", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_MY_GOOGLE_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_MY_GOOGLE_SECRET", RedirectURL: "/admin/google/callback", Scopes: []string{"calendar"}},
		{Name: "authfly", Kind: "oidc", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_MY_IDP_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_MY_IDP_SECRET",
			AuthorizeURL: "https://id.example.com/oauth/authorize", TokenURL: "https://id.example.com/auth/token", UserinfoURL: "https://id.example.com/auth/userinfo"},
	}, env)
	if err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Fatal("builder read credentials before they were needed")
	}
	builtin, err := b.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	g := builtin[social.Google]
	if len(builtin) != 1 || g == nil || g.ClientID != "google-id" || g.ClientSecret != "google-secret" || g.RedirectURI != "/admin/google/callback" {
		t.Fatal("unexpected builtin providers")
	}
	opts, err := b.Options(social.Google)
	if err != nil || !reflect.DeepEqual(opts.Scopes, []string{"calendar"}) {
		t.Fatalf("google options error: %v", err)
	}
	custom, err := b.Custom()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := custom["authfly"]
	if len(custom) != 1 || !ok || c.ClientID != "idp-id" || c.ClientSecret != "idp-secret" || c.User == nil ||
		c.AuthorizeURL != "https://id.example.com/oauth/authorize" || c.TokenURL != "https://id.example.com/auth/token" ||
		!reflect.DeepEqual(c.Scopes, []string{"openid", "email", "profile"}) {
		t.Fatal("unexpected custom providers")
	}

	values["FASTYGO_AUTH_SOCIAL_MY_IDP_SECRET"] = "rotated"
	opts, err = b.Options("authfly")
	if err != nil || opts.Client.ClientSecret != "rotated" {
		t.Fatalf("credentials were not reread: %v", err)
	}
	delete(values, "FASTYGO_AUTH_SOCIAL_MY_IDP_SECRET")
	if _, err := b.Custom(); err == nil || err.Error() != `auth: social provider "authfly": environment variable FASTYGO_AUTH_SOCIAL_MY_IDP_SECRET is not set` {
		t.Fatalf("missing secret error: %v", err)
	}
	if _, err := b.Options(social.GitHub); err == nil {
		t.Fatal("unconfigured provider accepted")
	}

	bad := []config.SocialProvider{
		{Name: "local", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"},
		{Name: "google", ClientIDEnv: "123.apps.googleusercontent.com", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"},
		{Name: "authfly", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"},
		{Name: "google", Kind: "oidc", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"},
		{Name: "authfly", Kind: "builtin", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"},
		{Name: "google", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B", AuthorizeURL: "https://evil.example.com"},
	}
	for _, p := range bad {
		if _, err := auth.BuildSocialProviders([]config.SocialProvider{p}, env); err == nil {
			t.Errorf("accepted invalid provider %+v", p)
		}
	}
	dup := config.SocialProvider{Name: "github", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B"}
	if _, err := auth.BuildSocialProviders([]config.SocialProvider{dup, dup}, env); err == nil {
		t.Error("accepted duplicate provider")
	}

	t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_GOOGLE_ID", "from-env")
	t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_GOOGLE_SECRET", "from-env-secret")
	osBuilder, err := auth.BuildSocialProviders([]config.SocialProvider{{Name: "google", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_GOOGLE_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_GOOGLE_SECRET"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts, err = osBuilder.Options(social.Google)
	if err != nil || opts.Client.ClientID != "from-env" {
		t.Fatalf("os environment not used: %v", err)
	}
}
