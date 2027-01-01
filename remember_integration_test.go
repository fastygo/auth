package auth_test

import (
	"context"
	"database/sql"
	"encoding/json"

	"net/url"

	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	auth "github.com/fastygo/auth"
)

func TestRememberReloginMultipleDevices(t *testing.T) {
	for _, tg := range targets(t) {
		for _, action := range []string{"logout", "password", "password after restore", "disable two-factor"} {
			t.Run(tg.name+"/"+action, func(t *testing.T) {
				tg := tg
				if tg.dialect == auth.SQLite {
					tg.url = "sqlite://" + t.TempDir() + "/app.db"
				}
				raw := prepare(t, tg)
				const key = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
				enc, err := crypt.New(key, crypt.AES256CBC)
				if err != nil {
					t.Fatal(err)
				}
				users := auth.NewUsers(raw, tg.dialect)
				users.Encrypter = enc
				done := func(err error) *web.Response {
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				}
				opts := laravel.Options{
					Drivers: []db.Driver{sqlite.Driver, postgres.Driver},
					Users:   []laravel.UserProvider{laravel.Users[auth.User](users)},
					Configure: func(cfg *config.Config, _ *config.Env) {
						cfg.App.Key = key
						cfg.Database.Default = ""
						cfg.Database.URL = tg.url
						cfg.Hashing.Rounds = 4
					},
					Middleware: func(m *laravel.Middleware, _ *config.Config) {
						m.Web = append(m.Web, auth.RememberHash{}, lgauth.Session[auth.User]{})
					},
					Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
						route.Post("/login", func(r *web.Request) *web.Response {
							return done(lgauth.Attempt(r, "admin", auth.DevAdminPassword, true))
						}).Name("login.attempt")
						route.Post("/direct", func(r *web.Request) *web.Response {
							u, err := users.FindForLogin(r.Context(), "admin")
							if err != nil {
								return web.Fail(err)
							}
							return done(lgauth.Login(r, u, true))
						})
						route.Get("/me", func(r *web.Request) *web.Response {
							if u := lgauth.User[auth.User](r.Context()); u != nil {
								return web.Text("user")
							}
							return web.Text("guest")
						})
						route.Get("/two-factor-challenge", func(r *web.Request) *web.Response { return web.Text("challenge") }).Name("two-factor.challenge")
						route.Post("/logout", func(r *web.Request) *web.Response { return done(lgauth.Logout(r)) })
						route.Post("/password", func(r *web.Request) *web.Response {
							return done(lgauth.UpdatePassword(r, "changed-password-123"))
						})
						route.Post("/2fa/enable", func(r *web.Request) *web.Response {
							if err := lgauth.EnableTwoFactor(r); err != nil {
								return web.Fail(err)
							}
							setup, err := lgauth.PendingTwoFactorSetup(r)
							if err != nil {
								return web.Fail(err)
							}
							return web.Text(setup.Secret())
						})
						route.Post("/2fa/confirm", func(r *web.Request) *web.Response {
							return done(lgauth.ConfirmTwoFactor(r, r.FormValue("code")))
						})
						route.Post("/2fa/challenge", func(r *web.Request) *web.Response {
							return done(lgauth.CompleteTwoFactorChallenge(r, r.FormValue("code")))
						})
						route.Post("/2fa/disable", func(r *web.Request) *web.Response { return done(lgauth.DisableTwoFactor(r)) })
					}},
				}
				first := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url, "APP_KEY": key}))

				clear := func() {
					t.Helper()
					if _, err := raw.Exec("DELETE FROM sessions"); err != nil {
						t.Fatal(err)
					}
				}
				stored := func() string {
					t.Helper()
					var s sql.NullString
					if err := raw.QueryRow("SELECT remember_token FROM users WHERE name = 'admin'").Scan(&s); err != nil {
						t.Fatal(err)
					}
					return s.String
				}
				save := func(c *laraveltest.Client) string {
					t.Helper()
					v, ok := c.Cookie("remember_web")
					if !ok || v == "" {
						t.Fatal("remember cookie missing")
					}
					return v
				}
				decode := func(c string) map[string]any {
					t.Helper()
					plain, ok := cookie.Decrypt(enc, "remember_web", c)
					if !ok {
						t.Fatal("cannot decrypt remember cookie")
					}
					var p map[string]any
					if err := json.Unmarshal([]byte(plain), &p); err != nil {
						t.Fatal(err)
					}
					return p
				}
				replay := func(v string) *laraveltest.Client {
					c := first.NewBrowser()
					c.SetCookie("remember_web", v)
					return c
				}
				expect := func(v string, want string) {
					t.Helper()
					clear()
					if got := replay(v).Get("/me").AssertOK(); got.Body != want {
						t.Fatalf("restored user = %q, want %q", got.Body, want)
					}
				}

				twoFactor := action == "disable two-factor"
				var recovery []string
				if twoFactor {
					secret := ""
					setup := first.NewBrowser()
					setup.PostJSON("/login", map[string]any{}).AssertOK()
					secret = setup.PostJSON("/2fa/enable", map[string]any{}).AssertOK().Body
					setup.Post("/2fa/confirm", url.Values{"code": {testTOTP(t, secret, time.Now().Add(-30*time.Second))}}).AssertOK()
					u, err := users.FindForLogin(context.Background(), "admin")
					if err != nil {
						t.Fatal(err)
					}
					recovery = u.TwoFactorCredentials().RecoveryCodes()
					if _, err := raw.Exec("UPDATE users SET remember_token = NULL"); err != nil {
						t.Fatal(err)
					}
				}
				challenges := 0
				rememberLogin := func(c *laraveltest.Client) {
					t.Helper()
					res := c.PostJSON("/login", map[string]any{})
					if !twoFactor {
						res.AssertOK()
						return
					}
					if res.Status != 200 || !strings.Contains(res.Body, "two_factor") {
						t.Fatalf("expected two-factor challenge, got %d %s", res.Status, res.Body)
					}
					c.Post("/2fa/challenge", url.Values{"code": {recovery[challenges]}}).AssertOK()
					challenges++
				}

				rememberLogin(first)
				initialStored := stored()
				a := save(first)

				second := first.NewBrowser()
				rememberLogin(second)
				b := save(second)
				if b == a {
					t.Fatal("second device received the same cookie")
				}

				expect(b, "user")
				expect(a, "user")
				if !twoFactor {
					third := first.NewBrowser()
					third.PostJSON("/direct", map[string]any{}).AssertOK()
					expect(save(third), "user")

					// Logging in again from the same browser also issues a usable cookie.
					again := replay(b)
					clear()
					again.Get("/me").AssertOK()
					rememberLogin(again)
					expect(save(again), "user")
				}
				if got := stored(); got != initialStored {
					t.Fatal("re-login changed stored remember token")
				}
				if len(initialStored) != 64 {
					t.Fatalf("stored remember token is not a SHA-256 hash: len %d", len(initialStored))
				}
				pa, pb := decode(a), decode(b)
				ta, _ := pa["token"].(string)
				tb, _ := pb["token"].(string)
				if auth.HashRememberToken(ta) != initialStored {
					t.Fatal("first device token does not match stored hash")
				}
				if ta == initialStored || tb == initialStored || tb == "" || tb == ta {
					t.Fatal("cookies must contain distinct credentials other than the stored hash")
				}

				// The stored hash itself must not restore a session.
				forged := decode(a)
				forged["token"] = initialStored
				data, err := json.Marshal(forged)
				if err != nil {
					t.Fatal(err)
				}
				expect(cookie.Encrypt(enc, "remember_web", string(data)), "guest")

				// A sealed credential cannot be moved to another user.
				moved := decode(b)
				moved["id"] = "another-user"
				data, err = json.Marshal(moved)
				if err != nil {
					t.Fatal(err)
				}
				expect(cookie.Encrypt(enc, "remember_web", string(data)), "guest")

				sealed := enc.EncryptString("unrelated ciphertext")
				forged["token"] = "fg-remember-v1." + sealed
				data, err = json.Marshal(forged)
				if err != nil {
					t.Fatal(err)
				}
				expect(cookie.Encrypt(enc, "remember_web", string(data)), "guest")

				switch action {
				case "logout":
					first.PostJSON("/logout", map[string]any{}).AssertOK()
					if stored() == initialStored {
						t.Fatal("logout did not rotate remember token")
					}
					expect(a, "guest")
					expect(b, "guest")
				case "password", "password after restore":
					actor := second
					if action == "password after restore" {
						clear()
						actor = replay(b)
						actor.Get("/me").AssertOK()
					}
					actor.PostJSON("/password", map[string]any{}).AssertOK()
					expect(a, "guest")
					expect(b, "guest")
					expect(save(actor), "user")
				case "disable two-factor":
					clear()
					actor := replay(b)
					actor.Get("/me").AssertOK()
					actor.PostJSON("/2fa/disable", map[string]any{}).AssertOK()
					if stored() == initialStored {
						t.Fatal("disabling two-factor did not rotate remember token")
					}
					expect(a, "guest")
					expect(b, "guest")
					expect(save(actor), "user")
				}
			})
		}
	}
}
