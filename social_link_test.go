package auth_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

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

func TestSocialLinkIntegration(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			raw := prepare(t, tg)
			users := auth.NewUsers(raw, tg.dialect)

			var mu sync.Mutex
			sub := "google-unused"
			challenge := ""
			exchanges := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/token":
					_ = r.ParseForm()
					sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
					if r.PostForm.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write(json.RawMessage("{\"error\":\"invalid_grant\"}"))
						return
					}
					exchanges++
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "expires_in": 3600})
				case "/userinfo":
					if r.Header.Get("Authorization") != "Bearer access" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"sub": sub, "name": "Provider User", "email": sub + "@provider.example", "email_verified": true})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			setSub := func(v string) {
				mu.Lock()
				sub = v
				mu.Unlock()
			}
			exchangeCount := func() int {
				mu.Lock()
				defer mu.Unlock()
				return exchanges
			}

			t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_LINK_ID", "client")
			t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_LINK_SECRET", "secret")
			var list []authconfig.SocialProvider
			for _, name := range []string{"authfly", "second"} {
				list = append(list, authconfig.SocialProvider{Name: name, Kind: "oidc",
					ClientIDEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_LINK_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_LINK_SECRET",
					AuthorizeURL: srv.URL + "/authorize", TokenURL: srv.URL + "/token", UserinfoURL: srv.URL + "/userinfo"})
			}
			providers, err := auth.BuildSocialProvidersWithOptions(list, nil, authconfig.Options{AllowLoopbackHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			custom, err := providers.Custom()
			if err != nil {
				t.Fatal(err)
			}

			var lastErr error
			mode := ""
			closed := auth.SocialLoginOptions{DisableRegistration: true}
			result := func(u *auth.User, err error) *web.Response {
				lastErr = err
				if err != nil {
					return web.Fail(err)
				}
				return web.Text(u.ID)
			}
			opts := app(tg)
			opts.Users = []laravel.UserProvider{laravel.Users[auth.User](users)}
			opts.SocialProviders = custom
			base := opts.Routes.Web
			opts.Routes.Web = func(route *routing.Router, cfg *config.Config) {
				base(route, cfg)
				route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
					return providers.Redirect(r, social.Provider(r.PathValue("provider")))
				})
				route.Get("/auth/{provider}/connect", func(r *web.Request) *web.Response {
					return users.LinkSocialRedirect(r, providers, social.Provider(r.PathValue("provider")))
				})
				route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
					provider := social.Provider(r.PathValue("provider"))
					switch mode {
					case "login":
						return result(users.SocialLogin(r, providers, provider, closed))
					case "link":
						return result(users.LinkSocial(r, providers, provider))
					default:
						if auth.IsSocialLinkCallback(r, provider) {
							mode = "dispatched-link"
						} else {
							mode = "dispatched-login"
						}
						return result(users.SocialCallback(r, providers, provider, closed))
					}
				})
				route.Post("/profile/disconnect", func(r *web.Request) *web.Response {
					u := lgauth.User[auth.User](r)
					if id := r.URL.Query().Get("user"); id != "" {
						u, _ = users.Find(r, id)
					}
					err := users.UnlinkSocial(r, u)
					lastErr = err
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("disconnected:" + u.Provider)
				})
				route.Post("/profile/disconnect-bridged", web.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					u := lgauth.User[auth.User](r.Context())
					lastErr = users.UnlinkSocial(r.Context(), u)
					if lastErr != nil {
						w.WriteHeader(http.StatusConflict)
						return
					}
					_, _ = w.Write([]byte("disconnected"))
				}))).Middleware(auth.SessionBridge{})
				route.Get("/profile/id", func(r *web.Request) *web.Response {
					u := lgauth.User[auth.User](r)
					if u == nil {
						return web.Text("guest")
					}
					return web.Text(u.ID)
				})
				route.Get("/profile/test-confirmation", func(r *web.Request) *web.Response {
					r.Session().Put("auth.password_confirmed_at", time.Now().UTC())
					return web.Text("confirmed")
				})
				route.Get("/profile/clear-confirmation", func(r *web.Request) *web.Response {
					r.Session().Forget("auth.password_confirmed_at")
					return web.Text("cleared")
				})
			}
			c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))

			exec := func(t *testing.T, q string, args ...any) {
				t.Helper()
				if tg.dialect == auth.Postgres {
					n := 0
					out := ""
					for _, ch := range q {
						if ch == '?' {
							n++
							out += "$" + strconv.Itoa(n)
						} else {
							out += string(ch)
						}
					}
					q = out
				}
				if _, err := raw.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			get := func(t *testing.T, id string) auth.User {
				t.Helper()
				u, err := users.Find(t.Context(), id)
				if err != nil || u == nil {
					t.Fatalf("find user %s: %v", id, err)
				}
				return *u
			}
			start := func(t *testing.T, client *laraveltest.Client, provider, action, identity string) string {
				t.Helper()
				setSub(identity)
				location := client.Get("/auth/" + provider + "/" + action).AssertStatus(http.StatusFound).Header.Get("Location")
				u, err := url.Parse(location)
				if err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				challenge = u.Query().Get("code_challenge")
				mu.Unlock()
				return "/auth/" + provider + "/callback?" + url.Values{"state": {u.Query().Get("state")}, "code": {"good-code"}}.Encode()
			}
			call := func(t *testing.T, client *laraveltest.Client, provider, action, identity, handler string) *webtest.Response {
				t.Helper()
				cb := start(t, client, provider, action, identity)
				mode = handler
				lastErr = nil
				return client.Get(cb)
			}
			expect := func(t *testing.T, res *webtest.Response, want error) {
				t.Helper()
				if !errors.Is(lastErr, want) {
					t.Fatalf("error = %v, status %d, body %q; want %v", lastErr, res.Status, res.Body, want)
				}
			}
			sessions := func(t *testing.T) map[string]string {
				t.Helper()
				rows, err := raw.Query("SELECT id, user_id FROM sessions WHERE user_id IS NOT NULL")
				if err != nil {
					t.Fatal(err)
				}
				defer rows.Close()
				out := map[string]string{}
				for rows.Next() {
					var id string
					var uid sql.NullString
					if err := rows.Scan(&id, &uid); err != nil {
						t.Fatal(err)
					}
					out[id] = uid.String
				}
				return out
			}
			confirm := func(t *testing.T) {
				t.Helper()
				c.Post("/confirm", url.Values{"password": {auth.DevAdminPassword}}).AssertOK()
			}

			adminRow, err := users.FindByEmail(t.Context(), auth.DevAdminEmail)
			if err != nil || adminRow == nil {
				t.Fatal(err)
			}
			adminID := adminRow.ID
			other, err := users.ResolveSocialUser(t.Context(), socialProfile("authfly", "other-sub", "other@example.com", true), auth.SocialLoginOptions{})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("guest cannot link or unlink", func(t *testing.T) {
				c.Get("/auth/authfly/connect").AssertStatus(http.StatusUnauthorized)
				mode = "link"
				res := c.Get("/auth/authfly/callback?state=x&code=good-code")
				expect(t, res, auth.ErrNotAuthenticated)
				res = c.Post("/profile/disconnect?user="+adminID, nil)
				expect(t, res, auth.ErrNotAuthenticated)
			})

			c.Post("/login", url.Values{"login": {"admin"}, "password": {auth.DevAdminPassword}}).AssertOK()

			t.Run("link without confirmation", func(t *testing.T) {
				before := get(t, adminID)
				c.Get("/auth/authfly/connect").AssertStatus(http.StatusLocked)

				// Starting a login callback does not bypass the callback check.
				cb := start(t, c, "authfly", "redirect", "admin-sub")
				mode = "link"
				expect(t, c.Get(cb), auth.ErrPasswordNotConfirmed)

				// Confirmation expires between the redirect and the callback.
				confirm(t)
				cb = start(t, c, "authfly", "connect", "admin-sub")
				users.PasswordConfirmationWithin = time.Nanosecond
				beforeExchanges := exchangeCount()
				mode = "link"
				res := c.Get(cb)
				users.PasswordConfirmationWithin = 0
				expect(t, res, auth.ErrPasswordNotConfirmed)
				if exchangeCount() != beforeExchanges {
					t.Fatal("callback without password confirmation exchanged the code")
				}

				// The failed link is not turned into a login.
				mode = "login"
				expect(t, c.Get(cb), auth.ErrSocialCallbackMode)
				if got := get(t, adminID); !reflect.DeepEqual(got, before) {
					t.Fatalf("user changed without confirmation: %+v", got)
				}
				if got := c.Get("/profile/id").AssertOK().Body; got != adminID {
					t.Fatalf("session user = %q", got)
				}
			})

			t.Run("identity in use", func(t *testing.T) {
				confirm(t)
				before := get(t, adminID)
				res := call(t, c, "authfly", "connect", "other-sub", "")
				expect(t, res, auth.ErrSocialIdentityInUse)
				res.AssertStatus(http.StatusConflict)
				// external_id is unique across providers.
				res = call(t, c, "second", "connect", "other-sub", "link")
				expect(t, res, auth.ErrSocialIdentityInUse)
				if got := get(t, adminID); !reflect.DeepEqual(got, before) {
					t.Fatalf("user changed after conflict: %+v", got)
				}
				if got := get(t, other.ID); !reflect.DeepEqual(got, *other) {
					t.Fatalf("other user changed: %+v", got)
				}
			})

			t.Run("link happy path", func(t *testing.T) {
				confirm(t)
				beforeSessions := sessions(t)
				before := get(t, adminID)
				cb := start(t, c, "authfly", "connect", "admin-sub")

				// A wrong state is rejected and the retry remains a link.
				mode = ""
				c.Get("/auth/authfly/callback?state=wrong&code=good-code").AssertForbidden()
				beforeSessions = sessions(t)
				mode = ""
				lastErr = nil
				res := c.Get(cb).AssertOK()
				if mode != "dispatched-link" || res.Body != adminID || lastErr != nil {
					t.Fatalf("mode %q, body %q, err %v", mode, res.Body, lastErr)
				}
				u := get(t, adminID)
				if u.Provider != "authfly" || u.ExternalID == nil || *u.ExternalID != "admin-sub" {
					t.Fatalf("linked user: %+v", u)
				}
				if u.Email != before.Email || u.AuthPassword() != before.AuthPassword() || u.Role != before.Role {
					t.Fatalf("linking changed other fields: %+v", u)
				}
				if after := sessions(t); !reflect.DeepEqual(after, beforeSessions) {
					t.Fatalf("authenticated sessions changed: before %v, after %v", beforeSessions, after)
				}
				if got := c.Get("/profile/id").AssertOK().Body; got != adminID {
					t.Fatalf("session user = %q", got)
				}
				mode = ""
				c.Get(cb).AssertForbidden()
				if mode != "dispatched-login" {
					// A replay after a completed link must still fail; the
					// framework consumed the state.
					t.Logf("replay mode %q", mode)
				}
			})

			t.Run("already linked to another provider", func(t *testing.T) {
				before := get(t, adminID)
				c.Get("/auth/second/connect").AssertStatus(http.StatusConflict)

				res := call(t, c, "authfly", "connect", "different-admin-sub", "link")
				expect(t, res, auth.ErrSocialAlreadyLinked)

				// Simulate the user being connected elsewhere between the start
				// and the callback.
				cb := start(t, c, "authfly", "connect", "admin-sub")
				exec(t, "UPDATE users SET provider = 'second', external_id = 'second-sub' WHERE id = ?", adminID)
				mode = "link"
				expect(t, c.Get(cb), auth.ErrSocialAlreadyLinked)
				exec(t, "UPDATE users SET provider = 'authfly', external_id = 'admin-sub' WHERE id = ?", adminID)

				if got := get(t, adminID); !reflect.DeepEqual(got, before) {
					t.Fatalf("user changed: %+v", got)
				}
			})

			t.Run("unlink", func(t *testing.T) {
				before := get(t, adminID)
				c.Get("/profile/clear-confirmation").AssertOK()
				expect(t, c.Post("/profile/disconnect", nil), auth.ErrPasswordNotConfirmed)
				if got := get(t, adminID); !reflect.DeepEqual(got, before) {
					t.Fatal("unlinked without password confirmation")
				}

				confirm(t)
				c.Post("/profile/disconnect?user="+other.ID, nil).AssertForbidden()

				res := c.Post("/profile/disconnect", nil).AssertOK()
				if res.Body != "disconnected:local" {
					t.Fatalf("unlink body %q", res.Body)
				}
				u := get(t, adminID)
				if u.Provider != "local" || u.ExternalID != nil || u.AuthPassword() != before.AuthPassword() {
					t.Fatalf("unlinked user: %+v", u)
				}
				if got := c.Get("/profile/id").AssertOK().Body; got != adminID {
					t.Fatalf("session user = %q", got)
				}

				// Connect again and disconnect through a bridged handler.
				call(t, c, "second", "connect", "admin-second", "link").AssertOK()
				if u := get(t, adminID); u.Provider != "second" {
					t.Fatalf("relinked user: %+v", u)
				}
				c.Post("/profile/disconnect-bridged", nil).AssertOK()
				if u := get(t, adminID); u.Provider != "local" || u.ExternalID != nil {
					t.Fatalf("bridged unlink: %+v", u)
				}
			})

			t.Run("login mode and unlink without password", func(t *testing.T) {
				fresh := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))
				res := call(t, fresh, "authfly", "redirect", "other-sub", "").AssertOK()
				if mode != "dispatched-login" || res.Body != other.ID {
					t.Fatalf("mode %q, body %q, err %v", mode, res.Body, lastErr)
				}
				if got := fresh.Get("/profile/id").AssertOK().Body; got != other.ID {
					t.Fatalf("login mode session user = %q", got)
				}
				// A login callback cannot be handled as a link.
				cb := start(t, fresh, "authfly", "redirect", "other-sub")
				mode = "link"
				expect(t, fresh.Get(cb), auth.ErrPasswordNotConfirmed)

				for _, value := range []any{nil, "", "not-a-bcrypt-hash"} {
					exec(t, "UPDATE users SET password_hash = ? WHERE id = ?", value, other.ID)
					// A changed password invalidates existing sessions; sign in again.
					fresh = laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))
					call(t, fresh, "authfly", "redirect", "other-sub", "login").AssertOK()
					fresh.Get("/profile/test-confirmation").AssertOK()
					expect(t, fresh.Post("/profile/disconnect", nil), auth.ErrSocialUnlinkNoPassword)
					u := get(t, other.ID)
					if u.Provider != "authfly" || u.ExternalID == nil || *u.ExternalID != "other-sub" {
						t.Fatalf("user without password was unlinked: %+v", u)
					}
				}
			})
		})
	}
}
