package handlers_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/handlers"
)

type tenantClient struct {
	base    *testClient
	tenant  string
	mu      sync.Mutex
	cookies map[string]*http.Cookie
	csrf    string
}

func newTenantClient(base *testClient, tenant string) *tenantClient {
	return &tenantClient{base: base, tenant: tenant, cookies: map[string]*http.Cookie{}}
}

func (c *tenantClient) do(method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, "http://example.com/admin"+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Tenant", c.tenant)
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.base.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if tok, ok := out["csrf"].(string); ok && tok != "" {
		c.csrf = tok
	}
	return rec, out
}

func (c *tenantClient) expect(method, path string, body any, status int, code string) map[string]any {
	c.base.t.Helper()
	rec, out := c.do(method, path, body)
	if rec.Code != status || (code != "" && errCode(out) != code) {
		c.base.t.Errorf("tenant %s %s %s: got %d %s, want %d %s", c.tenant, method, path, rec.Code, rec.Body, status, code)
	}
	return out
}

func (c *tenantClient) login(name string, remember bool, status int) {
	c.base.t.Helper()
	c.expect("POST", "/api/auth/login", map[string]any{"username": name, "password": fgauth.DevAdminPassword, "remember": remember}, status, "")
}

func (c *tenantClient) hasRemember() bool {
	for name := range c.cookies {
		if strings.HasPrefix(name, "remember_web") {
			return true
		}
	}
	return false
}

func tenantConfigs() (config.Config, config.Config) {
	a := config.Defaults()
	a.Login.Identifier = "emailOrName"
	a.Throttle.LoginPerMinute = 100
	a.PasswordConfirmation.WithinMinutes = 60
	a.IdleTimeout.Minutes = 0
	a.Remember.Enabled = true
	a.TwoFactor.Enabled = true
	a.PasswordReset.Enabled = true
	a.EmailVerification.Enabled = true

	b := config.Defaults()
	b.Login.Identifier = "email"
	b.Throttle.LoginPerMinute = 2
	b.PasswordConfirmation.WithinMinutes = 1
	b.IdleTimeout.Minutes = 5
	b.Remember.Enabled = false
	b.TwoFactor.Enabled = false
	b.PasswordReset.Enabled = false
	b.EmailVerification.Enabled = false
	return a, b
}

func TestPerRequestTenantConfig(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			a, b := tenantConfigs()
			var mu sync.Mutex
			offset := time.Duration(0)
			clock := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return time.Now().Add(offset)
			}
			var calls atomic.Int64
			resolver := func(r *http.Request) (config.Config, error) {
				calls.Add(1)
				switch r.Header.Get("X-Tenant") {
				case "a":
					return a, nil
				case "b":
					return b, nil
				default:
					return config.Config{}, errors.New("private tenant database detail")
				}
			}
			// The static configuration disables every feature; the hook must still
			// mount the feature routes.
			static := config.Defaults()
			static.TwoFactor.Enabled = false
			static.PasswordReset.Enabled = false
			static.EmailVerification.Enabled = false
			base := newTestApp(t, tg, static, nil, handlers.Hooks{ConfigFor: resolver, Now: clock})
			initialIdentifier := base.users.LoginIdentifier
			initialConfirmation := base.users.PasswordConfirmationWithin

			ca := newTenantClient(base, "a")
			before := calls.Load()
			out := ca.expect("GET", "/api/auth/options", nil, 200, "")
			if out["twoFactor"] != true || out["passwordReset"] != true || out["remember"] != true {
				t.Fatalf("tenant a options: %v", out)
			}
			if calls.Load() != before+1 {
				t.Fatalf("ConfigFor called %d times for one request", calls.Load()-before)
			}
			out = newTenantClient(base, "b").expect("GET", "/api/auth/options", nil, 200, "")
			if out["twoFactor"] != false || out["passwordReset"] != false || out["remember"] != false {
				t.Fatalf("tenant b options: %v", out)
			}

			bad := newTenantClient(base, "bad")
			for _, path := range []string{"/api/auth/options", "/api/auth/me", "/two-factor-challenge", "/reset-password/token"} {
				rec, out := bad.do("GET", path, nil)
				if rec.Code != 500 || errCode(out) != "internal" || strings.Contains(rec.Body.String(), "private tenant") {
					t.Fatalf("config error %s: %d %s", path, rec.Code, rec.Body)
				}
			}

			ca.login("admin", true, 200)
			if !ca.hasRemember() {
				t.Fatal("tenant a did not issue remember cookie")
			}

			cb := newTenantClient(base, "b")
			cb.login("admin@localhost", true, 200)
			if cb.hasRemember() {
				t.Fatal("tenant b issued remember cookie although remember is disabled")
			}

			disabled := []struct {
				method, path, code string
			}{
				{"POST", "/api/auth/two-factor-challenge", "two_factor_unavailable"},
				{"POST", "/api/profile/two-factor/enable", "two_factor_unavailable"},
				{"POST", "/api/profile/two-factor/confirm", "two_factor_unavailable"},
				{"POST", "/api/profile/two-factor/disable", "two_factor_unavailable"},
				{"POST", "/api/profile/two-factor/recovery-codes", "two_factor_unavailable"},
				{"GET", "/two-factor-challenge", "two_factor_unavailable"},
				{"POST", "/api/auth/forgot-password", "password_reset_unavailable"},
				{"POST", "/api/auth/reset-password", "password_reset_unavailable"},
				{"GET", "/reset-password/token", "password_reset_unavailable"},
				{"POST", "/api/auth/email/verification-notification", "email_verification_unavailable"},
				{"GET", "/api/auth/email/verify/id/hash", "email_verification_unavailable"},
			}
			for _, d := range disabled {
				cb.expect(d.method, d.path, nil, http.StatusNotImplemented, d.code)
			}
			ca.expect("GET", "/two-factor-challenge", nil, http.StatusAccepted, "")
			ca.expect("GET", "/reset-password/token", nil, http.StatusOK, "")
			ca.expect("GET", "/api/auth/email/verify/id/hash", nil, http.StatusForbidden, "invalid_verification_link")

			ca.expect("POST", "/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, 200, "")
			cb.expect("POST", "/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, 200, "")
			mu.Lock()
			offset = 2 * time.Minute
			mu.Unlock()
			if out := ca.expect("GET", "/api/auth/confirm", nil, 200, ""); out["confirmed"] != true {
				t.Fatalf("tenant a confirmation expired early: %v", out)
			}
			if out := cb.expect("GET", "/api/auth/confirm", nil, 200, ""); out["confirmed"] != false {
				t.Fatalf("tenant b confirmation did not use its window: %v", out)
			}

			// Concurrent tenants with different identifiers and feature settings.
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(2)
				go func() {
					defer wg.Done()
					c := newTenantClient(base, "a")
					c.login("admin", true, 200)
					c.expect("GET", "/api/auth/me", nil, 200, "")
					c.expect("POST", "/api/profile/two-factor/enable", nil, 200, "")
				}()
				go func() {
					defer wg.Done()
					c := newTenantClient(base, "b")
					c.expect("GET", "/api/auth/options", nil, 200, "")
					c.expect("POST", "/api/profile/two-factor/enable", nil, http.StatusNotImplemented, "two_factor_unavailable")
				}()
			}
			wg.Wait()

			mu.Lock()
			offset = 10 * time.Minute
			mu.Unlock()
			cb.expect("GET", "/api/auth/me", nil, 401, "unauthenticated")
			ca.expect("GET", "/api/auth/me", nil, 200, "")

			if base.users.LoginIdentifier != initialIdentifier || base.users.PasswordConfirmationWithin != initialConfirmation {
				t.Fatal("per-request configuration mutated shared Users")
			}
		})
	}
}

func TestPerRequestTenantThrottleAndIdentifier(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			a, b := tenantConfigs()
			// Start with a static configuration that allows login by name.
			static := a
			base := newTestApp(t, tg, static, nil, handlers.Hooks{
				ConfigFor: func(r *http.Request) (config.Config, error) {
					switch r.Header.Get("X-Tenant") {
					case "b":
						return b, nil
					default:
						return a, nil
					}
				},
			})
			newTenantClient(base, "a").login("admin", false, 200)
			cb := newTenantClient(base, "b")
			cb.expect("POST", "/api/auth/login", map[string]any{"username": "admin", "password": fgauth.DevAdminPassword}, 401, "invalid_credentials")
			cb.expect("POST", "/api/auth/login", map[string]any{"username": "admin", "password": "wrong"}, 401, "invalid_credentials")
			cb.expect("POST", "/api/auth/login", map[string]any{"username": "admin", "password": "wrong"}, 429, "rate_limited")

			newTenantClient(base, "a").login("admin@localhost", false, 200)
			if base.users.LoginIdentifier != "emailOrName" {
				t.Fatalf("shared login identifier changed to %q", base.users.LoginIdentifier)
			}
		})
	}
}

func TestPerRequestTenantHookOverrides(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			_, b := tenantConfigs()
			var mu sync.Mutex
			offset := time.Duration(0)
			base := newTestApp(t, tg, config.Defaults(), nil, handlers.Hooks{
				ConfigFor:   func(*http.Request) (config.Config, error) { return b, nil },
				IdleTimeout: 30 * time.Minute,
				ConfirmTTL:  20 * time.Minute,
				Now: func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return time.Now().Add(offset)
				},
			})
			c := newTenantClient(base, "b")
			c.login("admin@localhost", false, 200)
			c.expect("POST", "/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword}, 200, "")
			mu.Lock()
			offset = 10 * time.Minute
			mu.Unlock()
			if out := c.expect("GET", "/api/auth/confirm", nil, 200, ""); out["confirmed"] != true {
				t.Fatalf("hook overrides did not apply: %v", out)
			}
		})
	}
}

func TestNilConfigForKeepsMountTimeGating(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			_, disabled := tenantConfigs()
			base := newTestApp(t, tg, disabled, nil, handlers.Hooks{})
			c := newTenantClient(base, "b")
			for _, d := range []struct{ method, path string }{
				{"POST", "/api/auth/two-factor-challenge"},
				{"POST", "/api/auth/forgot-password"},
				{"POST", "/api/auth/email/verification-notification"},
				{"GET", "/reset-password/token"},
			} {
				c.expect(d.method, d.path, nil, http.StatusNotFound, "")
			}
			users := base.users
			h := handlers.New(users, disabled, nil, "/admin", handlers.Hooks{})
			mux := h.Handler()
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest("POST", "/admin/api/auth/forgot-password", nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("static Handler mounted disabled route: %d", rec.Code)
			}

			dynamic := handlers.New(users, disabled, nil, "/admin", handlers.Hooks{
				ConfigFor: func(*http.Request) (config.Config, error) { return disabled, nil },
			}).Handler()
			rec = httptest.NewRecorder()
			dynamic.ServeHTTP(rec, httptest.NewRequest("POST", "/admin/api/auth/forgot-password", nil))
			var out map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if rec.Code != http.StatusNotImplemented || errCode(out) != "password_reset_unavailable" {
				t.Fatalf("dynamic Handler: %d %s", rec.Code, rec.Body)
			}
		})
	}
}
