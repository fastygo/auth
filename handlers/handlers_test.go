package handlers_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/handlers"
	_ "github.com/jackc/pgx/v5/stdlib"
	laravel "go.laravel.com"
	lgauth "go.laravel.com/auth"
	lgconfig "go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/mail"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	_ "modernc.org/sqlite"
)

type target struct {
	name    string
	url     string
	dialect fgauth.Dialect
}

func targets(t *testing.T) []target {
	t.Helper()
	out := []target{{"sqlite", "sqlite://" + filepath.Join(t.TempDir(), "auth.db"), fgauth.SQLite}}
	if u := os.Getenv("TEST_POSTGRES_URL"); u != "" {
		out = append(out, target{"postgres", u, fgauth.Postgres})
	}
	return out
}

type captureTransport struct {
	mu     sync.Mutex
	emails []*mail.Email
}

func (c *captureTransport) Send(_ context.Context, email *mail.Email) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emails = append(c.emails, email)
	return nil
}

func (c *captureTransport) Last() *mail.Email {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.emails) == 0 {
		return nil
	}
	return c.emails[len(c.emails)-1]
}

type testClient struct {
	t       *testing.T
	auth    *handlers.Handlers
	h       http.Handler
	db      *sql.DB
	users   *fgauth.Users
	mail    *captureTransport
	cookies map[string]*http.Cookie
	csrf    string
}

func newTestApp(t *testing.T, tg target, cfg config.Config, envMap map[string]string, hooks handlers.Hooks) *testClient {
	t.Helper()
	driver := "sqlite"
	dsn := strings.TrimPrefix(tg.url, "sqlite://")
	ctx := context.Background()
	if tg.dialect == fgauth.SQLite {
		tg.url = "sqlite://" + filepath.Join(t.TempDir(), "auth.db")
		dsn = strings.TrimPrefix(tg.url, "sqlite://")
	} else {
		driver = "pgx"
		// Isolate handlers tests in their own PostgreSQL schema so parallel
		// go test ./... runs never collide with the root package's public tables.
		adminDB, err := sql.Open("pgx", tg.url)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := adminDB.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS handlers_test"); err != nil {
			_ = adminDB.Close()
			t.Fatal(err)
		}
		_ = adminDB.Close()
		u, err := url.Parse(tg.url)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", "handlers_test")
		u.RawQuery = q.Encode()
		tg.url = u.String()
		dsn = tg.url
	}
	raw, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if tg.dialect == fgauth.SQLite {
		raw.SetMaxOpenConns(1)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if tg.dialect == fgauth.Postgres {
		if _, err := raw.ExecContext(ctx, "DROP TABLE IF EXISTS sessions, users, api_tokens"); err != nil {
			t.Fatal(err)
		}
	}
	if err := fgauth.EnsureSystemTables(ctx, raw, tg.dialect); err != nil {
		t.Fatal(err)
	}
	users := fgauth.NewUsers(raw, tg.dialect)
	created, err := users.SeedDevAdmin(ctx, func(k string) string {
		return map[string]string{"FASTYGO_AUTH_DEV_SEED": "1", "APP_ENV": "local"}[k]
	})
	if err != nil || !created {
		t.Fatalf("seed dev admin: created=%v err=%v", created, err)
	}

	var sp *fgauth.SocialProviders
	if len(cfg.Social.Providers) > 0 {
		sp, err = fgauth.BuildSocialProvidersWithOptions(cfg.Social.Providers, func(k string) string { return envMap[k] }, config.Options{AllowLoopbackHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
	}

	hooks.AllowLoopbackHTTP = true
	h := handlers.New(users, cfg, sp, "/admin", hooks)
	mt := &captureTransport{}

	opts := laravel.Options{
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver},
		Users:   []laravel.UserProvider{laravel.Users[fgauth.User](users)},
		Mailers: map[string]mail.Transport{"log": mt},
		Configure: func(c *lgconfig.Config, _ *lgconfig.Env) {
			c.App.Key = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			c.App.URL = "http://example.com"
			c.App.Debug = true
			c.Database.Default = ""
			c.Database.URL = tg.url
			c.Session.Driver = "database"
			c.Session.Table = "sessions"
			c.Session.Cookie = "laravel_session"
			c.Hashing.Rounds = 4
			if sp != nil {
				if err := sp.ApplyBuiltin(&c.Social); err != nil {
					t.Error(err)
				}
			}
		},
		Middleware: func(m *laravel.Middleware, _ *lgconfig.Config) {
			m.Remove(middleware.ValidateCSRFToken{}, middleware.TrustHosts{})
			m.Web = append(m.Web,
				fgauth.RememberHash{},
				lgauth.Session[fgauth.User]{},
				fgauth.SessionBridge{},
				fgauth.IdleTimeout{Timeout: h.IdleTimeout(), Now: hooks.Now},
			)
		},
		Routes: laravel.Routes{
			Web: func(r *routing.Router, _ *lgconfig.Config) {
				handlers.Mount(r, h)
			},
		},
	}
	if sp != nil {
		opts.Register = sp.Register
	}
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	return &testClient{
		t:       t,
		auth:    h,
		h:       app,
		db:      raw,
		users:   users,
		mail:    mt,
		cookies: map[string]*http.Cookie{},
	}
}

func (c *testClient) do(method, path string, body any, withCSRF bool) (*httptest.ResponseRecorder, map[string]any) {
	c.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			c.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, "http://example.com"+path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if withCSRF && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func (c *testClient) login(username, password string, remember bool) (*httptest.ResponseRecorder, map[string]any) {
	c.t.Helper()
	rec, out := c.do("POST", "/admin/api/auth/login", map[string]any{
		"username": username,
		"password": password,
		"remember": remember,
	}, false)
	if tok, ok := out["csrf"].(string); ok && tok != "" {
		c.csrf = tok
	}
	return rec, out
}

func errCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

func testTOTP(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code)
}

func TestLoginIdentifierAndContract(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name+"/emailOrName", func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Login.Identifier = "emailOrName"
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{Dev: true})

			rec, out := c.do("GET", "/admin/api/auth/options", nil, false)
			if rec.Code != http.StatusOK || out["dev"] != true || out["remember"] != true {
				t.Fatalf("options: %d %s", rec.Code, rec.Body)
			}

			// Invalid JSON -> 400 bad_request.
			badReq := httptest.NewRequest("POST", "http://example.com/admin/api/auth/login", strings.NewReader("{bad"))
			badRec := httptest.NewRecorder()
			c.h.ServeHTTP(badRec, badReq)
			var badOut map[string]any
			_ = json.Unmarshal(badRec.Body.Bytes(), &badOut)
			if badRec.Code != http.StatusBadRequest || errCode(badOut) != "bad_request" {
				t.Fatalf("bad json: %d %s", badRec.Code, badRec.Body)
			}

			// Wrong password -> 401 invalid_credentials.
			rec, out = c.login("admin", "wrong", false)
			if rec.Code != http.StatusUnauthorized || errCode(out) != "invalid_credentials" {
				t.Fatalf("wrong password: %d %s", rec.Code, rec.Body)
			}

			// Login by username.
			rec, out = c.login("admin", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("login by name: %d %s", rec.Code, rec.Body)
			}
			user, _ := out["user"].(map[string]any)
			if user["username"] != "admin" || out["csrf"] == "" {
				t.Fatalf("unexpected me payload: %v", out)
			}

			// Logout -> 200 {"ok":true}.
			rec, out = c.do("POST", "/admin/api/auth/logout", nil, false)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("logout: %d %s", rec.Code, rec.Body)
			}

			// Login by email.
			rec, _ = c.login("admin@localhost", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("login by email: %d", rec.Code)
			}
		})

		t.Run(tg.name+"/emailOnly", func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Login.Identifier = "email"
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{})

			// Username must be rejected when identifier is "email".
			rec, out := c.login("admin", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusUnauthorized || errCode(out) != "invalid_credentials" {
				t.Fatalf("expected name login to fail under email identifier: %d %s", rec.Code, rec.Body)
			}
			// Email must succeed.
			rec, _ = c.login("admin@localhost", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("email login failed: %d", rec.Code)
			}
		})
	}
}

func TestLoginThrottle(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Throttle.LoginPerMinute = 3
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{})

			for i := 0; i < 3; i++ {
				rec, out := c.login("admin", "wrong-pass", false)
				if rec.Code != http.StatusUnauthorized || errCode(out) != "invalid_credentials" {
					t.Fatalf("attempt %d: %d %s", i+1, rec.Code, rec.Body)
				}
			}
			rec, out := c.login("admin", "wrong-pass", false)
			if rec.Code != http.StatusTooManyRequests || errCode(out) != "rate_limited" {
				t.Fatalf("expected 429 rate_limited, got %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestRememberMeLogoutAndIdleExpiry(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			now := time.Now().UTC()
			var mu sync.Mutex
			clock := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			}
			cfg := config.Defaults()
			cfg.Remember.Enabled = true
			cfg.IdleTimeout.Minutes = 10
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{Now: clock})

			rec, _ := c.login("admin", fgauth.DevAdminPassword, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("remember login: %d %s", rec.Code, rec.Body)
			}
			hasRemember := false
			for name := range c.cookies {
				if strings.HasPrefix(name, "remember_web") {
					hasRemember = true
				}
			}
			if !hasRemember {
				t.Fatalf("expected remember_web cookie, got %v", c.cookies)
			}

			// Simulate browser restart: clear sessions table and drop session cookie.
			if _, err := c.db.ExecContext(context.Background(), "DELETE FROM sessions"); err != nil {
				t.Fatal(err)
			}
			delete(c.cookies, "laravel_session")

			rec, out := c.do("GET", "/admin/api/auth/me", nil, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("remember-me restore failed: %d %s", rec.Code, rec.Body)
			}
			c.csrf, _ = out["csrf"].(string)

			// Advance clock past idle timeout -> must log out and clear remember cookie.
			mu.Lock()
			now = now.Add(11 * time.Minute)
			mu.Unlock()

			rec, out = c.do("GET", "/admin/api/auth/me", nil, false)
			if rec.Code != http.StatusUnauthorized || errCode(out) != "unauthenticated" {
				t.Fatalf("expected 401 after idle timeout: %d %s", rec.Code, rec.Body)
			}
			// Subsequent request must stay 401 (remember-me cleared).
			rec, _ = c.do("GET", "/admin/api/auth/me", nil, false)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("remember-me bypassed idle timeout: %d", rec.Code)
			}

			// Remember disabled in config -> no remember cookie issued.
			cfg2 := config.Defaults()
			cfg2.Remember.Enabled = false
			c2 := newTestApp(t, tg, cfg2, nil, handlers.Hooks{})
			rec, _ = c2.login("admin", fgauth.DevAdminPassword, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("login with remember disabled: %d", rec.Code)
			}
			for name := range c2.cookies {
				if strings.HasPrefix(name, "remember_web") {
					t.Fatalf("unexpected remember cookie when disabled: %s", name)
				}
			}
		})
	}
}

func TestPasswordConfirmationAndCSRF(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			var audited []handlers.AuditEvent
			cfg := config.Defaults()
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{
				ConfirmTTL: 15 * time.Minute,
				Audit: func(_ context.Context, ev handlers.AuditEvent) {
					audited = append(audited, ev)
				},
			})
			rec, _ := c.login("admin", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("login: %d", rec.Code)
			}

			// Missing CSRF on POST /api/auth/confirm -> 403 csrf.
			rec, out := c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, false)
			if rec.Code != http.StatusForbidden || errCode(out) != "csrf" {
				t.Fatalf("expected 403 csrf, got %d %s", rec.Code, rec.Body)
			}

			// Initial status: unconfirmed.
			rec, out = c.do("GET", "/admin/api/auth/confirm", nil, false)
			if rec.Code != http.StatusOK || out["confirmed"] != false {
				t.Fatalf("confirm status: %d %s", rec.Code, rec.Body)
			}

			// Wrong password -> 401 invalid_credentials + audit event.
			rec, out = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": "wrong"}, true)
			if rec.Code != http.StatusUnauthorized || errCode(out) != "invalid_credentials" {
				t.Fatalf("wrong confirm: %d %s", rec.Code, rec.Body)
			}
			if len(audited) != 1 || audited[0].Message != "password confirmation failed" {
				t.Fatalf("expected audit event, got %+v", audited)
			}

			// Valid password -> 200 confirmed:true + expiresAt.
			rec, out = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, true)
			if rec.Code != http.StatusOK || out["confirmed"] != true || out["expiresAt"] == "" {
				t.Fatalf("valid confirm: %d %s", rec.Code, rec.Body)
			}

			rec, out = c.do("GET", "/admin/api/auth/confirm", nil, false)
			if rec.Code != http.StatusOK || out["confirmed"] != true {
				t.Fatalf("confirmed status: %d %s", rec.Code, rec.Body)
			}

			// Exhaust confirmation rate limit (5 attempts).
			for i := 0; i < 5; i++ {
				rec, _ = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": "wrong"}, true)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("wrong attempt %d: %d", i+1, rec.Code)
				}
			}
			rec, out = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": "wrong"}, true)
			if rec.Code != http.StatusTooManyRequests || errCode(out) != "confirmation_rate_limited" || rec.Header().Get("Retry-After") != "900" {
				t.Fatalf("expected 429 confirmation_rate_limited, got %d %s Retry-After=%q", rec.Code, rec.Body, rec.Header().Get("Retry-After"))
			}
		})
	}
}

func TestTwoFactorLifecycle(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.TwoFactor.Enabled = true
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{})

			if rec, _ := c.login("admin", fgauth.DevAdminPassword, false); rec.Code != http.StatusOK {
				t.Fatalf("login: %d", rec.Code)
			}

			// 1. Enable 2FA.
			rec, out := c.do("POST", "/admin/api/profile/two-factor/enable", nil, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("enable 2fa: %d %s", rec.Code, rec.Body)
			}
			secret, _ := out["secret"].(string)
			qrSVG, _ := out["qrSvg"].(string)
			if secret == "" || !strings.Contains(qrSVG, "<svg") {
				t.Fatalf("unexpected enable output: %v", out)
			}

			// 2. Confirm 2FA (previous 30s step so current step is fresh for challenge).
			rec, out = c.do("POST", "/admin/api/profile/two-factor/confirm", map[string]string{
				"code": testTOTP(t, secret, time.Now().Add(-30*time.Second)),
			}, true)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("confirm 2fa: %d %s", rec.Code, rec.Body)
			}
			rawCodes, _ := out["recoveryCodes"].([]any)
			if len(rawCodes) < 4 {
				t.Fatalf("expected recovery codes, got %v", out)
			}
			recoveryCode, _ := rawCodes[0].(string)

			// 3. Logout and sign in -> 202 twoFactorRequired -> bad code 422 -> valid TOTP 200.
			c.do("POST", "/admin/api/auth/logout", nil, false)
			rec, out = c.login("admin", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusAccepted || out["twoFactorRequired"] != true {
				t.Fatalf("expected 202 twoFactorRequired, got %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/auth/two-factor-challenge", map[string]string{"code": "000000"}, false)
			if rec.Code != http.StatusUnprocessableEntity || errCode(out) != "invalid_code" {
				t.Fatalf("expected 422 invalid_code, got %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/auth/two-factor-challenge", map[string]string{
				"code": testTOTP(t, secret, time.Now()),
			}, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("totp challenge: %d %s", rec.Code, rec.Body)
			}
			c.csrf, _ = out["csrf"].(string)

			// 4. Logout and sign in using a recovery code.
			c.do("POST", "/admin/api/auth/logout", nil, false)
			rec, _ = c.login("admin", fgauth.DevAdminPassword, false)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("expected 202, got %d", rec.Code)
			}
			rec, out = c.do("POST", "/admin/api/auth/two-factor-challenge", map[string]string{
				"recoveryCode": recoveryCode,
			}, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("recovery code challenge: %d %s", rec.Code, rec.Body)
			}
			c.csrf, _ = out["csrf"].(string)

			// 5. Regenerate recovery codes requires password confirmation.
			rec, out = c.do("POST", "/admin/api/profile/two-factor/recovery-codes", nil, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "password_confirmation_required" {
				t.Fatalf("expected 403 password_confirmation_required, got %d %s", rec.Code, rec.Body)
			}
			rec, _ = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("confirm password: %d", rec.Code)
			}
			rec, out = c.do("POST", "/admin/api/profile/two-factor/recovery-codes", nil, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("regenerate recovery codes: %d %s", rec.Code, rec.Body)
			}
			if codes, _ := out["recoveryCodes"].([]any); len(codes) < 4 {
				t.Fatalf("expected new recovery codes, got %v", out)
			}

			// 6. Disable 2FA and verify normal login succeeds without challenge.
			rec, out = c.do("POST", "/admin/api/profile/two-factor/disable", nil, true)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("disable 2fa: %d %s", rec.Code, rec.Body)
			}
			c.do("POST", "/admin/api/auth/logout", nil, false)
			if rec, _ := c.login("admin", fgauth.DevAdminPassword, false); rec.Code != http.StatusOK {
				t.Fatalf("login after disable 2fa: %d", rec.Code)
			}
		})
	}
}

func TestPasswordResetEmailVerificationAndProfileCredentials(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			var afterEmail string
			var verifyLink string
			cfg := config.Defaults()
			cfg.PasswordReset.Enabled = true
			cfg.EmailVerification.Enabled = true
			c := newTestApp(t, tg, cfg, nil, handlers.Hooks{
				AfterEmailChange: func(_ context.Context, _ *fgauth.User, newEmail string) {
					afterEmail = newEmail
				},
				SendVerificationEmail: func(_ context.Context, _ *fgauth.User, link string) error {
					verifyLink = link
					return nil
				},
			})

			// 1. Forgot password validation error.
			rec, out := c.do("POST", "/admin/api/auth/forgot-password", map[string]string{"email": "bad"}, false)
			if rec.Code != http.StatusUnprocessableEntity || errCode(out) != "validation" {
				t.Fatalf("expected 422 validation, got %d %s", rec.Code, rec.Body)
			}

			// 2. Request password reset link.
			rec, out = c.do("POST", "/admin/api/auth/forgot-password", map[string]string{"email": "admin@localhost"}, false)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("forgot-password: %d %s", rec.Code, rec.Body)
			}
			em := c.mail.Last()
			if em == nil {
				t.Fatal("expected password reset email")
			}
			re := regexp.MustCompile(`https?://[^\s"'<>]+/admin/reset-password/([^?\s"'<>]+)\?[^\s"'<>]*`)
			match := re.FindStringSubmatch(em.Text + " " + em.HTML)
			if len(match) < 2 {
				t.Fatalf("reset URL not found in email: %q", em.Text)
			}
			resetURL, err := url.Parse(match[0])
			if err != nil {
				t.Fatal(err)
			}
			token := match[1]
			email := resetURL.Query().Get("email")
			if email == "" {
				email = "admin@localhost"
			}

			// Invalid token -> 422 invalid_token.
			rec, out = c.do("POST", "/admin/api/auth/reset-password", map[string]string{
				"token":    "wrong-token",
				"email":    email,
				"password": "new-password-123",
			}, false)
			if rec.Code != http.StatusUnprocessableEntity || errCode(out) != "invalid_token" {
				t.Fatalf("expected 422 invalid_token, got %d %s", rec.Code, rec.Body)
			}

			// Complete password reset.
			rec, out = c.do("POST", "/admin/api/auth/reset-password", map[string]string{
				"token":    token,
				"email":    email,
				"password": "new-password-123",
			}, false)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("reset-password: %d %s (email=%q token=%q url=%q)", rec.Code, rec.Body, email, token, match[0])
			}
			if rec, _ := c.login("admin", fgauth.DevAdminPassword, false); rec.Code != http.StatusUnauthorized {
				t.Fatalf("old password should fail, got %d", rec.Code)
			}
			if rec, _ := c.login("admin", "new-password-123", false); rec.Code != http.StatusOK {
				t.Fatalf("login with reset password: %d", rec.Code)
			}

			// 3. Profile password change.
			rec, out = c.do("POST", "/admin/api/profile/password", map[string]string{
				"currentPassword": "wrong",
				"newPassword":     "profile-pass-456",
			}, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "invalid_password" {
				t.Fatalf("wrong current password: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/password", map[string]string{
				"currentPassword": "new-password-123",
				"newPassword":     "profile-pass-456",
			}, true)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("profile password change: %d %s", rec.Code, rec.Body)
			}
			if tok, ok := out["csrf"].(string); ok && tok != "" {
				c.csrf = tok
			}

			// 4. Profile email change.
			rec, out = c.do("POST", "/admin/api/profile/email", map[string]string{
				"currentPassword": "wrong",
				"email":           "owner@example.com",
			}, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "invalid_password" {
				t.Fatalf("wrong password for email change: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/email", map[string]string{
				"currentPassword": "profile-pass-456",
				"email":           "owner@example.com",
			}, true)
			if rec.Code != http.StatusOK || out["email"] != "owner@example.com" || afterEmail != "owner@example.com" {
				t.Fatalf("profile email change: %d %s hook=%q", rec.Code, rec.Body, afterEmail)
			}

			// 5. Email verification send + verify.
			rec, out = c.do("POST", "/admin/api/auth/email/verification-notification", nil, true)
			if rec.Code != http.StatusOK || out["ok"] != true || verifyLink == "" {
				t.Fatalf("verification notification: %d %s link=%q", rec.Code, rec.Body, verifyLink)
			}
			u, err := url.Parse(verifyLink)
			if err != nil {
				t.Fatal(err)
			}
			// Tampered signature -> 403 invalid_verification_link.
			rec, out = c.do("GET", u.Path+"?expires=9999999999&signature=bad", nil, false)
			if rec.Code != http.StatusForbidden || errCode(out) != "invalid_verification_link" {
				t.Fatalf("tampered verify link: %d %s", rec.Code, rec.Body)
			}
			// Valid signed link -> 200 verified:true.
			rec, out = c.do("GET", u.RequestURI(), nil, false)
			if rec.Code != http.StatusOK || out["verified"] != true {
				t.Fatalf("verify email: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestSocialLoginAndLinkRoutes(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer"}`))
		case "/userinfo":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"idp-user-1","email":"admin@localhost","email_verified":true,"name":"Admin"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)

	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			impersonating := false
			cfg := config.Defaults()
			cfg.Social.Providers = []config.SocialProvider{{
				Name:            "authfly",
				Kind:            "oidc",
				ClientIDEnv:     "FASTYGO_AUTH_SOCIAL_AUTHFLY_ID",
				ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_AUTHFLY_SECRET",
				Scopes:          []string{"openid", "email", "profile"},
				AuthorizeURL:    idp.URL + "/authorize",
				TokenURL:        idp.URL + "/token",
				UserinfoURL:     idp.URL + "/userinfo",
			}}
			envMap := map[string]string{
				"FASTYGO_AUTH_SOCIAL_AUTHFLY_ID":     "client-1",
				"FASTYGO_AUTH_SOCIAL_AUTHFLY_SECRET": "secret-1",
			}
			c := newTestApp(t, tg, cfg, envMap, handlers.Hooks{
				IsImpersonating: func(_ context.Context, _ *session.Session, _ *fgauth.User) bool { return impersonating },
			})
			_ = impersonating

			// Options expose authfly label without leaking secrets.
			rec, out := c.do("GET", "/admin/api/auth/options", nil, false)
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "secret-1") {
				t.Fatalf("options: %d %s", rec.Code, rec.Body)
			}

			// Unconfigured provider redirects with socialError=social_not_configured.
			rec, _ = c.do("GET", "/admin/api/auth/social/unknown/redirect", nil, false)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/login?socialError=social_not_configured" {
				t.Fatalf("unknown redirect: %d %q", rec.Code, rec.Header().Get("Location"))
			}

			// Sign in locally, confirm password, connect authfly.
			if rec, _ := c.login("admin", fgauth.DevAdminPassword, false); rec.Code != http.StatusOK {
				t.Fatalf("login: %d", rec.Code)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/authfly/connect", nil, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "password_confirmation_required" {
				t.Fatalf("connect without confirmation: %d %s", rec.Code, rec.Body)
			}
			if rec, _ := c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, true); rec.Code != http.StatusOK {
				t.Fatalf("confirm: %d", rec.Code)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/authfly/connect", nil, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("connect: %d %s", rec.Code, rec.Body)
			}
			authURL, err := url.Parse(out["url"].(string))
			if err != nil {
				t.Fatal(err)
			}
			state := authURL.Query().Get("state")
			rec, _ = c.do("GET", "/auth/authfly/callback?code=c1&state="+url.QueryEscape(state), nil, false)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/profile?socialLinked=1" {
				t.Fatalf("connect callback: %d %q", rec.Code, rec.Header().Get("Location"))
			}

			// Status shows linked authfly.
			rec, out = c.do("GET", "/admin/api/profile/social", nil, false)
			if rec.Code != http.StatusOK || out["linked"] != "authfly" || out["label"] != "Authfly" {
				t.Fatalf("social status: %d %s", rec.Code, rec.Body)
			}

			// Logout and sign in via social redirect + callback.
			c.do("POST", "/admin/api/auth/logout", nil, false)
			rec, _ = c.do("GET", "/admin/api/auth/social/authfly/redirect", nil, false)
			if rec.Code != http.StatusFound {
				t.Fatalf("social redirect: %d", rec.Code)
			}
			authURL, err = url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			state = authURL.Query().Get("state")
			rec, _ = c.do("GET", "/auth/authfly/callback?code=c2&state="+url.QueryEscape(state), nil, false)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/" {
				t.Fatalf("social login callback: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			rec, out = c.do("GET", "/admin/api/auth/me", nil, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("me after social login: %d %s", rec.Code, rec.Body)
			}
			c.csrf, _ = out["csrf"].(string)

			// Impersonation blocks social connect and disconnect.
			impersonating = true
			rec, out = c.do("POST", "/admin/api/profile/social/authfly/connect", nil, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "social_impersonation" {
				t.Fatalf("impersonating connect: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/disconnect", nil, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "social_impersonation" {
				t.Fatalf("impersonating disconnect: %d %s", rec.Code, rec.Body)
			}
			impersonating = false

			// Disconnect requires password confirmation, then succeeds.
			rec, out = c.do("POST", "/admin/api/profile/social/disconnect", nil, true)
			if rec.Code != http.StatusForbidden || errCode(out) != "password_confirmation_required" {
				t.Fatalf("disconnect without confirm: %d %s", rec.Code, rec.Body)
			}
			if rec, _ := c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, true); rec.Code != http.StatusOK {
				t.Fatalf("confirm: %d", rec.Code)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/disconnect", nil, true)
			if rec.Code != http.StatusOK || out["ok"] != true || out["linked"] != "" {
				t.Fatalf("disconnect: %d %s", rec.Code, rec.Body)
			}
		})
	}
}
