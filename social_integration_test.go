package auth_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	laravel "go.laravel.com"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	auth "github.com/fastygo/auth"
	authconfig "github.com/fastygo/auth/config"
)

// TestSocialLoginIntegration drives the real Laravel Go redirect and callback
// against a local fake OAuth2 and userinfo server.
func TestSocialLoginIntegration(t *testing.T) {
	for _, tg := range targets(t) {
		for _, viaRegistrar := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/registrar=%v", tg.name, viaRegistrar), func(t *testing.T) {
				tg := tg
				if tg.dialect == auth.SQLite {
					tg.url = "sqlite://" + t.TempDir() + "/app.db"
				}
				raw := prepare(t, tg)
				users := auth.NewUsers(raw, tg.dialect)

				var mu sync.Mutex
				challenge := ""
				info := map[string]any{"sub": "fake-1", "name": "Fake User", "email": "fake@example.com", "email_verified": true}
				exchanges := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/auth/token":
						_ = r.ParseForm()
						sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
						if r.Method != http.MethodPost || r.PostForm.Get("code") != "good-code" ||
							r.PostForm.Get("client_id") != "test-client" || r.PostForm.Get("client_secret") != "test-secret" ||
							base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte("{\"error\":\"invalid_grant\"}"))
							return
						}
						exchanges++
						_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-1", "token_type": "Bearer", "expires_in": 3600})
					case "/auth/userinfo":
						if r.Header.Get("Authorization") != "Bearer access-1" {
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
						_ = json.NewEncoder(w).Encode(info)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(srv.Close)

				setInfo := func(sub, email string, verified bool) {
					mu.Lock()
					defer mu.Unlock()
					info = map[string]any{"sub": sub, "name": "Fake User", "email": email, "email_verified": verified}
				}
				t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_ID", "test-client")
				t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_SECRET", "test-secret")
				providers, err := auth.BuildSocialProvidersWithOptions([]authconfig.SocialProvider{
					{Name: "authfly", Kind: "oidc", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_SECRET",
						AuthorizeURL: srv.URL + "/oauth/authorize", TokenURL: srv.URL + "/auth/token", UserinfoURL: srv.URL + "/auth/userinfo"},
					{Name: "google", Kind: "builtin", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_IDP_SECRET", Scopes: []string{"calendar"}},
				}, nil, authconfig.Options{AllowLoopbackHTTP: true})
				if err != nil {
					t.Fatal(err)
				}

				login := auth.SocialLoginOptions{}
				var lastErr error
				opts := app(tg)
				opts.Users = []laravel.UserProvider{laravel.Users[auth.User](users)}
				if viaRegistrar {
					opts.Register = func(r *laravel.Registrar) error { return providers.Register(r) }
				} else {
					custom, err := providers.Custom()
					if err != nil {
						t.Fatal(err)
					}
					opts.SocialProviders = custom
				}
				baseConfigure := opts.Configure
				opts.Configure = func(cfg *config.Config, env *config.Env) {
					baseConfigure(cfg, env)
					if err := providers.ApplyBuiltin(&cfg.Social); err != nil {
						t.Error(err)
					}
				}
				baseRoutes := opts.Routes.Web
				opts.Routes.Web = func(route *routing.Router, cfg *config.Config) {
					baseRoutes(route, cfg)
					route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
						return providers.Redirect(r, social.Provider(r.PathValue("provider")))
					})
					route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
						u, err := users.SocialLogin(r, providers, social.Provider(r.PathValue("provider")), login)
						lastErr = err
						if errors.Is(err, lgauth.ErrTwoFactorRequired) {
							return web.Text("two-factor")
						}
						if err != nil {
							return web.Fail(err)
						}
						return web.Text("signed in:" + u.ID)
					})
				}
				newClient := func() *laraveltest.Client {
					return laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))
				}
				c := newClient()

				start := func(t *testing.T, c *laraveltest.Client) (string, url.Values) {
					t.Helper()
					location := c.Get("/auth/authfly/redirect").AssertStatus(http.StatusFound).Header.Get("Location")
					u, err := url.Parse(location)
					if err != nil {
						t.Fatal(err)
					}
					if u.Host != srv.Listener.Addr().String() || u.Path != "/oauth/authorize" {
						t.Fatalf("authorization URL: %s", location)
					}
					q := u.Query()
					if q.Get("scope") != "openid email profile" || q.Get("code_challenge_method") != "S256" {
						t.Fatalf("authorization query: %s", u.RawQuery)
					}
					mu.Lock()
					challenge = q.Get("code_challenge")
					mu.Unlock()
					return "/auth/authfly/callback", q
				}
				callback := func(c *laraveltest.Client, path, state string) *webtest.Response {
					return c.Get(path + "?" + url.Values{"state": {state}, "code": {"good-code"}}.Encode())
				}
				flow := func(t *testing.T, c *laraveltest.Client) *webtest.Response {
					t.Helper()
					path, q := start(t, c)
					return callback(c, path, q.Get("state"))
				}
				sessionIDs := func(t *testing.T) map[string]sql.NullString {
					t.Helper()
					rows, err := raw.Query("SELECT id, user_id FROM sessions")
					if err != nil {
						t.Fatal(err)
					}
					defer rows.Close()
					out := map[string]sql.NullString{}
					for rows.Next() {
						var id string
						var uid sql.NullString
						if err := rows.Scan(&id, &uid); err != nil {
							t.Fatal(err)
						}
						out[id] = uid
					}
					return out
				}

				t.Run("invalid state and new user", func(t *testing.T) {
					path, q := start(t, c)
					c.Get("/auth/authfly/callback?state=wrong&code=good-code").AssertForbidden()
					mu.Lock()
					n := exchanges
					mu.Unlock()
					if n != 0 {
						t.Fatal("invalid state exchanged the code")
					}
					before := sessionIDs(t)
					if len(before) == 0 {
						t.Fatal("redirect did not store a session")
					}
					res := callback(c, path, q.Get("state")).AssertOK()
					u, err := users.FindByEmail(t.Context(), "fake@example.com")
					if err != nil || u == nil || res.Body != "signed in:"+u.ID || u.Provider != "authfly" {
						t.Fatalf("callback %q, user %+v, err %v", res.Body, u, err)
					}
					after := sessionIDs(t)
					for id := range before {
						if _, still := after[id]; still {
							t.Fatal("session id was not regenerated at login")
						}
					}
					found := false
					for _, uid := range after {
						found = found || (uid.Valid && uid.String == u.ID)
					}
					if !found {
						t.Fatal("no authenticated session after login")
					}
					if got := c.Get("/admin/me").AssertOK(); got.Body != "user:Fake User:editor" {
						t.Fatalf("panel sees %q", got.Body)
					}
					callback(c, path, q.Get("state")).AssertForbidden()

					// Returning user gets the same row.
					again := flow(t, newClient()).AssertOK()
					if again.Body != res.Body {
						t.Fatalf("returning login %q, first %q", again.Body, res.Body)
					}
				})

				t.Run("linking and conflicts", func(t *testing.T) {
					setInfo("admin-sub", auth.DevAdminEmail, true)
					flow(t, newClient()).AssertStatus(http.StatusConflict)
					if !errors.Is(lastErr, auth.ErrSocialEmailTaken) {
						t.Fatalf("linking off: %v", lastErr)
					}
					login.LinkByVerifiedEmail = true
					setInfo("admin-sub", auth.DevAdminEmail, false)
					flow(t, newClient()).AssertForbidden()
					if !errors.Is(lastErr, auth.ErrSocialEmailNotVerified) {
						t.Fatalf("unverified: %v", lastErr)
					}
					setInfo("admin-sub", auth.DevAdminEmail, true)
					linked := newClient()
					flow(t, linked).AssertOK()
					if got := linked.Get("/admin/me").AssertOK(); got.Body != "user:admin:admin" {
						t.Fatalf("linked panel sees %q", got.Body)
					}
					setInfo("another-sub", auth.DevAdminEmail, true)
					flow(t, newClient()).AssertStatus(http.StatusConflict)
					if !errors.Is(lastErr, auth.ErrSocialEmailTaken) {
						t.Fatalf("same provider conflict: %v", lastErr)
					}
					login.LinkByVerifiedEmail = false

					guest := newClient()
					if got := guest.Get("/admin/me").AssertOK(); got.Body != "guest" {
						t.Fatalf("guest sees %q", got.Body)
					}
					flow(t, guest).AssertStatus(http.StatusConflict)
					if got := guest.Get("/admin/me").AssertOK(); got.Body != "guest" {
						t.Fatalf("failed login signed in: %q", got.Body)
					}
				})

				t.Run("builtin redirect and unknown provider", func(t *testing.T) {
					location := c.Get("/auth/google/redirect").AssertStatus(http.StatusFound).Header.Get("Location")
					u, err := url.Parse(location)
					if err != nil {
						t.Fatal(err)
					}
					if u.Host != "accounts.google.com" || u.Query().Get("client_id") != "test-client" || u.Query().Get("scope") != "openid email profile calendar" {
						t.Fatalf("google authorization URL: %s", location)
					}
					c.Get("/auth/github/redirect").AssertNotFound()
					c.Get("/auth/github/callback?state=x&code=y").AssertNotFound()
				})
			})
		}
	}
}
