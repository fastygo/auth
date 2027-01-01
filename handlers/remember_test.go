package handlers_test

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/handlers"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
)

func TestLoginRepeatedRemember(t *testing.T) {
	for _, tg := range targets(t) {
		for _, action := range []string{"logout", "password", "disable two-factor"} {
			t.Run(tg.name+"/"+action, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.Remember.Enabled = true
				cfg.TwoFactor.Enabled = true
				cfg.Throttle.LoginPerMinute = 50
				first := newTestApp(t, tg, cfg, nil, handlers.Hooks{})
				browser := func() *testClient {
					c := *first
					c.cookies = map[string]*http.Cookie{}
					c.csrf = ""
					return &c
				}
				clear := func() {
					t.Helper()
					if _, err := first.db.Exec("DELETE FROM sessions"); err != nil {
						t.Fatal(err)
					}
				}
				stored := func() string {
					t.Helper()
					var s sql.NullString
					if err := first.db.QueryRow("SELECT remember_token FROM users WHERE name = 'admin'").Scan(&s); err != nil {
						t.Fatal(err)
					}
					return s.String
				}
				rememberName := func(c *testClient) string {
					for name := range c.cookies {
						if strings.HasPrefix(name, "remember_web") {
							return name
						}
					}
					return ""
				}
				save := func(c *testClient) *http.Cookie {
					t.Helper()
					name := rememberName(c)
					if name == "" {
						t.Fatal("remember cookie missing")
					}
					cp := *c.cookies[name]
					return &cp
				}
				replay := func(ck *http.Cookie) *testClient {
					c := browser()
					cp := *ck
					c.cookies[ck.Name] = &cp
					return c
				}
				expect := func(ck *http.Cookie, want bool) {
					t.Helper()
					clear()
					rec, _ := replay(ck).do("GET", "/admin/api/auth/me", nil, false)
					status := http.StatusUnauthorized
					if want {
						status = http.StatusOK
					}
					if rec.Code != status {
						t.Fatalf("restore status %d, want %d: %s", rec.Code, status, rec.Body)
					}
				}
				post := func(c *testClient, path string, body any) map[string]any {
					t.Helper()
					rec, out := c.do("POST", "/admin"+path, body, true)
					if rec.Code != http.StatusOK {
						t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body)
					}
					if tok, ok := out["csrf"].(string); ok && tok != "" {
						c.csrf = tok
					}
					return out
				}

				var recovery []string
				if action == "disable two-factor" {
					setup := browser()
					if rec, _ := setup.login("admin", fgauth.DevAdminPassword, false); rec.Code != http.StatusOK {
						t.Fatalf("setup login: %d %s", rec.Code, rec.Body)
					}
					out := post(setup, "/api/profile/two-factor/enable", nil)
					secret, _ := out["secret"].(string)
					out = post(setup, "/api/profile/two-factor/confirm", map[string]string{
						"code": testTOTP(t, secret, time.Now().Add(-30*time.Second)),
					})
					codes, _ := out["recoveryCodes"].([]any)
					for _, code := range codes {
						recovery = append(recovery, code.(string))
					}
				}
				challenges := 0
				login := func(c *testClient) {
					t.Helper()
					rec, _ := c.login("admin", fgauth.DevAdminPassword, true)
					if len(recovery) > 0 {
						if rec.Code != http.StatusAccepted {
							t.Fatalf("expected two-factor challenge: %d %s", rec.Code, rec.Body)
						}
						post(c, "/api/auth/two-factor-challenge", map[string]string{"recoveryCode": recovery[challenges]})
						challenges++
						return
					}
					if rec.Code != http.StatusOK {
						t.Fatalf("login: %d %s", rec.Code, rec.Body)
					}
				}

				login(first)
				initial := stored()
				a := save(first)
				second := browser()
				login(second)
				b := save(second)
				if a.Value == b.Value {
					t.Fatal("second device received the same remember cookie")
				}

				expect(b, true)
				expect(a, true)
				if stored() != initial {
					t.Fatal("repeated remember login changed the stored token")
				}
				enc, err := crypt.New("base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", crypt.AES256CBC)
				if err != nil {
					t.Fatal(err)
				}
				for _, ck := range []*http.Cookie{a, b} {
					plain, ok := cookie.Decrypt(enc, "remember_web", cookie.Unescape(ck.Value))
					if !ok {
						t.Fatalf("cannot decrypt %s", ck.Name)
					}
					var p struct {
						Token string `json:"token"`
					}
					if err := json.Unmarshal([]byte(plain), &p); err != nil {
						t.Fatal(err)
					}
					if p.Token == "" || p.Token == initial || p.Token == stored() {
						t.Fatal("cookie exposes the stored remember hash")
					}
				}

				actor := replay(b)
				clear()
				rec, out := actor.do("GET", "/admin/api/auth/me", nil, false)
				if rec.Code != http.StatusOK {
					t.Fatalf("restore actor: %d %s", rec.Code, rec.Body)
				}
				actor.csrf, _ = out["csrf"].(string)

				switch action {
				case "logout":
					post(actor, "/api/auth/logout", nil)
					if stored() == initial {
						t.Fatal("logout did not rotate remember token")
					}
				case "password":
					post(actor, "/api/profile/password", map[string]string{
						"currentPassword": fgauth.DevAdminPassword,
						"newPassword":     "profile-pass-456",
					})
				case "disable two-factor":
					post(actor, "/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword})
					post(actor, "/api/profile/two-factor/disable", nil)
					if stored() == initial {
						t.Fatal("disabling two-factor did not rotate remember token")
					}
				}
				expect(a, false)
				expect(b, false)
				if action != "logout" {
					expect(save(actor), true)
				}
			})
		}
	}
}
