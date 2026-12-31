package auth_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	auth "github.com/fastygo/auth"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type target struct {
	name    string
	url     string
	dialect auth.Dialect
}

func targets(t *testing.T) []target {
	out := []target{{"sqlite", "sqlite://" + filepath.Join(t.TempDir(), "app.db"), auth.SQLite}}
	if u := os.Getenv("TEST_POSTGRES_URL"); u != "" {
		out = append(out, target{"postgres", u, auth.Postgres})
	}
	return out
}

func driverName(d auth.Dialect) string {
	if d == auth.Postgres {
		return "pgx"
	}
	return "sqlite"
}

func dsn(tg target) string {
	if tg.dialect == auth.SQLite {
		return strings.TrimPrefix(tg.url, "sqlite://")
	}
	return tg.url
}

// prepare creates the Entity v3 system tables with the laravel-starter shape
// and seeds the dev admin.
func prepare(t *testing.T, tg target) *sql.DB {
	t.Helper()
	raw, err := sql.Open(driverName(tg.dialect), dsn(tg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	if tg.dialect == auth.Postgres {
		if _, err := raw.Exec("DROP TABLE IF EXISTS sessions, users, api_tokens"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(auth.SystemTablesDDL); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(auth.RememberTokenDDL); err != nil {
		t.Fatal(err)
	}
	created, err := auth.NewUsers(raw, tg.dialect).SeedDevAdmin(context.Background(), func(k string) string {
		return map[string]string{"FASTYGO_AUTH_DEV_SEED": "1", "APP_ENV": "local"}[k]
	})
	if err != nil || !created {
		t.Fatalf("seed: %v %v", created, err)
	}
	return raw
}

// panel mimics the fastygo/core panel: its own ServeMux behind one http.Handler.
func panel() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/me", func(w http.ResponseWriter, r *http.Request) {
		u := lgauth.User[auth.User](r.Context())
		if u == nil {
			fmt.Fprint(w, "guest")
			return
		}
		fmt.Fprintf(w, "user:%s:%s", u.Name, u.Role)
	})
	mux.HandleFunc("GET /admin/sensitive", func(w http.ResponseWriter, r *http.Request) {
		err := auth.RequirePasswordConfirmed[auth.User](r.Context(), 0, time.Now())
		switch {
		case err == nil:
			fmt.Fprint(w, "confirmed")
		case errors.Is(err, auth.ErrPasswordConfirmationRequired):
			w.WriteHeader(http.StatusLocked)
		case errors.Is(err, lgauth.ErrUnauthenticated):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, err)
		}
	})
	body := func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
		fmt.Fprintf(w, "read:%d err:%v", n, err)
	}
	mux.HandleFunc("POST /admin/upload", body)
	mux.HandleFunc("POST /admin/upload-verb", body)
	return mux
}

func app(tg target) laravel.Options {
	return laravel.Options{
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver},
		Users:   []laravel.UserProvider{},
		Configure: func(cfg *config.Config, _ *config.Env) {
			cfg.Database.Default = ""
			cfg.Database.URL = tg.url
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web = append(m.Web, auth.RememberHash{}, lgauth.Session[auth.User]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/login", func(r *web.Request) *web.Response {
					remember := r.FormValue("remember") == "1"
					if err := lgauth.Attempt(r, r.FormValue("login"), r.FormValue("password"), remember); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				}).Name("login.attempt")
				route.Get("/two-factor-challenge", func(r *web.Request) *web.Response { return web.Text("challenge") }).Name("two-factor.challenge")
				route.Post("/confirm", func(r *web.Request) *web.Response {
					if err := lgauth.ConfirmPassword(r, r.FormValue("password")); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/logout", func(r *web.Request) *web.Response {
					if err := lgauth.Logout(r); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				// Standard handler registered with Handle: no automatic body parsing.
				route.Handle("/admin/{path...}", panel()).Middleware(auth.SessionBridge{})
				// Same handler registered with a verb method, for comparison.
				route.Handle("/big/admin/{path...}", http.StripPrefix("/big", panel())).Limits(web.Limits{Body: web.NoLimit})
				route.Post("/admin/upload-verb", web.WrapHandler(http.StripPrefix("", panel()))).Middleware(auth.SessionBridge{})
			},
		},
	}
}

func TestIntegrationLaravelGo(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			raw := prepare(t, tg)
			opts := app(tg)
			users := auth.NewUsers(raw, tg.dialect)
			opts.Users = []laravel.UserProvider{laravel.Users[auth.User](users)}
			c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))

			// guest inside the wrapped panel
			if got := c.Get("/admin/me").AssertOK(); got.Body != "guest" {
				t.Fatalf("guest sees %q", got.Body)
			}

			// wrong password
			c.PostJSON("/login", map[string]string{"login": "admin", "password": "wrong"}).AssertStatus(http.StatusUnprocessableEntity)

			// sign in by name with remember me
			c.Post("/login", url.Values{"login": {"admin"}, "password": {auth.DevAdminPassword}, "remember": {"1"}}).AssertOK()
			if got := c.Get("/admin/me").AssertOK(); got.Body != "user:admin:admin" {
				t.Fatalf("panel sees %q", got.Body)
			}
			var sessions int
			var uid sql.NullString
			if err := raw.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessions); err != nil || sessions == 0 {
				t.Fatalf("sessions rows = %d, %v", sessions, err)
			}
			if err := raw.QueryRow("SELECT user_id FROM sessions WHERE user_id IS NOT NULL LIMIT 1").Scan(&uid); err != nil || !uid.Valid || len(uid.String) != 26 {
				t.Fatalf("sessions.user_id = %+v, %v", uid, err)
			}
			var remember sql.NullString
			if err := raw.QueryRow("SELECT remember_token FROM users WHERE name = 'admin'").Scan(&remember); err != nil || !remember.Valid || remember.String == "" {
				t.Fatalf("remember_token = %+v, %v", remember, err)
			}

			// password confirmation inside the panel's own mux
			c.Get("/admin/sensitive").AssertStatus(http.StatusLocked)
			c.PostJSON("/confirm", map[string]string{"password": "nope"}).AssertStatus(http.StatusUnprocessableEntity)
			c.Get("/admin/sensitive").AssertStatus(http.StatusLocked)
			c.Post("/confirm", url.Values{"password": {auth.DevAdminPassword}}).AssertOK()
			if got := c.Get("/admin/sensitive").AssertOK(); got.Body != "confirmed" {
				t.Fatalf("sensitive = %q", got.Body)
			}
			c.Travel(4 * time.Hour)
			c.Get("/admin/sensitive").AssertStatus(http.StatusLocked)
			c.TravelBack()

			// body limit: 3 MiB upload
			big := make([]byte, 3<<20)
			for _, path := range []string{"/admin/upload", "/admin/upload-verb"} {
				res := c.PostBody(path, "application/octet-stream", big)
				t.Logf("%s: status=%d body=%q", path, res.Status, res.Body)
			}
			form := c.PostBody("/admin/upload", "application/json", big)
			t.Logf("json via Handle: status=%d body=%q", form.Status, form.Body)
			unlimited := c.PostBody("/big/admin/upload", "application/octet-stream", big)
			t.Logf("octet via Handle + Limits NoLimit: status=%d body=%q", unlimited.Status, unlimited.Body)
			verbJSON := c.PostBody("/admin/upload-verb", "application/json", big)
			t.Logf("json via Post+WrapHandler: status=%d body=%q", verbJSON.Status, verbJSON.Body)

			// remember_token holds a hex SHA-256, never the raw cookie token
			if len(remember.String) != 64 || strings.Trim(remember.String, "0123456789abcdef") != "" {
				t.Fatalf("remember_token is not hex SHA-256: %q", remember.String)
			}
			if rawCookie, ok := c.Cookie("remember_web"); !ok || strings.Contains(rawCookie, remember.String) {
				t.Fatalf("remember cookie missing or contains stored hash: ok=%v", ok)
			}

			// the session expires on the server; the remember cookie restores it
			if _, err := raw.Exec("DELETE FROM sessions"); err != nil {
				t.Fatal(err)
			}
			restored := c.Get("/admin/me").AssertOK()
			t.Logf("after sessions deleted: %q", restored.Body)
			if restored.Body != "user:admin:admin" {
				t.Fatalf("remember cookie did not restore the session: %q", restored.Body)
			}

			// logout rotates the remember token
			c.Post("/logout", nil).AssertOK()
			var after sql.NullString
			_ = raw.QueryRow("SELECT remember_token FROM users WHERE name = 'admin'").Scan(&after)
			if after.String == remember.String {
				t.Fatalf("logout did not rotate remember token")
			}
			if got := c.Get("/admin/me").AssertOK(); got.Body != "guest" {
				t.Fatalf("after logout panel sees %q", got.Body)
			}
		})
	}
}
