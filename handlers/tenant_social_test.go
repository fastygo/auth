package handlers_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/handlers"
)

type hostClient struct {
	base    *testClient
	host    string
	tenant  string
	cookies map[string]*http.Cookie
	csrf    string
}

func newHostClient(base *testClient, host, tenant string) *hostClient {
	return &hostClient{base: base, host: host, tenant: tenant, cookies: map[string]*http.Cookie{}}
}

func (c *hostClient) do(method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, "http://"+c.host+path, &buf)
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

func providerNames(out map[string]any, field string) string {
	list, _ := out[field].([]any)
	names := []string{}
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			names = append(names, fmt.Sprint(m["name"]))
		}
	}
	return strings.Join(names, ",")
}

type tenantSocialFixture struct {
	base      *testClient
	mu        sync.Mutex
	configs   map[string]config.Config
	exchanges atomic.Int64
	clients   []string
}

func (f *tenantSocialFixture) set(name string, cfg config.Config) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs[name] = cfg
}

func (f *tenantSocialFixture) get(name string) config.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.configs[name]
}

func newTenantSocialFixture(t *testing.T, tg target, explicitTenant bool) *tenantSocialFixture {
	t.Helper()
	f := &tenantSocialFixture{configs: map[string]config.Config{}}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = r.ParseForm()
			f.exchanges.Add(1)
			f.mu.Lock()
			f.clients = append(f.clients, r.Form.Get("client_id"))
			f.mu.Unlock()
			_, _ = w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer"}`))
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"sub": fmt.Sprintf("social-user-%d", f.exchanges.Load()), "email": fmt.Sprintf("social-%d@example.com", f.exchanges.Load()), "email_verified": true, "name": "Social"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)

	custom := func(prefix string) config.SocialProvider {
		return config.SocialProvider{
			Name: "authfly", Kind: "oidc",
			ClientIDEnv: "FASTYGO_AUTH_SOCIAL_" + prefix + "_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_" + prefix + "_SECRET",
			Scopes:       []string{"openid", "email", "profile"},
			AuthorizeURL: idp.URL + "/authorize", TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo",
		}
	}
	builtin := func(name, prefix string) config.SocialProvider {
		return config.SocialProvider{Name: name, Kind: "builtin", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_" + prefix + "_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_" + prefix + "_SECRET"}
	}
	a, b := config.Defaults(), config.Defaults()
	a.Throttle.LoginPerMinute = 100
	b.Throttle.LoginPerMinute = 100
	a.Social.Providers = []config.SocialProvider{builtin("google", "A"), custom("A")}
	gh := builtin("github", "B")
	gh.RedirectURL = "/admin/api/auth/social/github/callback"
	gh.Scopes = []string{"repo"}
	b.Social.Providers = []config.SocialProvider{gh, custom("B")}
	f.configs["a"] = a
	f.configs["b"] = b

	static := config.Defaults()
	static.Social.Providers = []config.SocialProvider{custom("A")}
	env := map[string]string{
		"FASTYGO_AUTH_SOCIAL_A_ID": "client-a", "FASTYGO_AUTH_SOCIAL_A_SECRET": "secret-a",
		"FASTYGO_AUTH_SOCIAL_B_ID": "client-b", "FASTYGO_AUTH_SOCIAL_B_SECRET": "secret-b",
	}
	hooks := handlers.Hooks{
		AllowSocialRegistration: true,
		SocialEnv:               func(k string) string { return env[k] },
		ConfigFor: func(r *http.Request) (config.Config, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			name := strings.Split(r.Host, ".")[0]
			if explicitTenant {
				name = r.Header.Get("X-Tenant")
			}
			cfg, ok := f.configs[name]
			if !ok {
				return config.Config{}, errors.New("unknown tenant")
			}
			return cfg, nil
		},
	}
	if explicitTenant {
		hooks.TenantFor = func(r *http.Request) (string, error) {
			return r.Header.Get("X-Tenant"), nil
		}
	}
	f.base = newTestApp(t, tg, static, env, hooks)
	return f
}

func (f *tenantSocialFixture) client(name string) *hostClient {
	return newHostClient(f.base, name+".example.com", name)
}

func redirectURL(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound || u.Host == "" {
		t.Fatalf("redirect: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	return u
}

func expectLocation(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
		t.Fatalf("got %d location %q body %s, want %q", rec.Code, rec.Header().Get("Location"), rec.Body, want)
	}
}

func callbackPath(provider string, u *url.URL) string {
	return "/auth/" + provider + "/callback?code=code&state=" + url.QueryEscape(u.Query().Get("state"))
}

func TestPerTenantSocialProviders(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			f := newTenantSocialFixture(t, tg, false)
			a, b := f.client("a"), f.client("b")

			for _, tc := range []struct {
				c    *hostClient
				want string
			}{{a, "google,authfly"}, {b, "github,authfly"}} {
				rec, out := tc.c.do("GET", "/admin/api/auth/options", nil)
				if rec.Code != 200 || providerNames(out, "social") != tc.want {
					t.Fatalf("%s options: %d %s", tc.c.tenant, rec.Code, rec.Body)
				}
				if strings.Contains(rec.Body.String(), "secret-") {
					t.Fatalf("options expose a secret: %s", rec.Body)
				}
			}

			rec, _ := a.do("GET", "/admin/api/auth/social/google/redirect", nil)
			u := redirectURL(t, rec)
			if u.Host != "accounts.google.com" || u.Query().Get("client_id") != "client-a" {
				t.Fatalf("tenant a redirect: %s", u)
			}
			rec, _ = b.do("GET", "/admin/api/auth/social/github/redirect", nil)
			u = redirectURL(t, rec)
			if u.Host != "github.com" || u.Query().Get("client_id") != "client-b" ||
				!strings.Contains(u.Query().Get("scope"), "repo") ||
				u.Query().Get("redirect_uri") != "http://b.example.com/admin/api/auth/social/github/callback" {
				t.Fatalf("tenant b redirect: %s", u)
			}
			rec, _ = a.do("GET", "/admin/api/auth/social/github/redirect", nil)
			expectLocation(t, rec, "/admin/login?socialError=social_not_configured")
			rec, _ = b.do("GET", "/admin/api/auth/social/google/redirect", nil)
			expectLocation(t, rec, "/admin/login?socialError=social_not_configured")

			// The default callback of a builtin provider is mounted for tenants,
			// even when the static configuration has no builtin providers.
			rec, _ = b.do("GET", "/auth/google/callback?code=code&state=x", nil)
			expectLocation(t, rec, "/admin/login?socialError=social_not_configured")

			// Complete a login in each tenant through the tenant's own client.
			a.do("GET", "/admin/api/auth/social/authfly/redirect", nil)
			rec, _ = b.do("GET", "/admin/api/auth/social/authfly/redirect", nil)
			u = redirectURL(t, rec)
			if u.Query().Get("client_id") != "client-b" {
				t.Fatalf("tenant b custom redirect: %s", u)
			}
			rec, _ = b.do("GET", callbackPath("authfly", u), nil)
			expectLocation(t, rec, "/admin/")
			f.mu.Lock()
			gotClients := strings.Join(f.clients, ",")
			f.mu.Unlock()
			if gotClients != "client-b" {
				t.Fatalf("token exchange clients: %s", gotClients)
			}

			// Profile status and connect use the current tenant.
			c := f.client("a")
			rec, _ = c.do("POST", "/admin/api/auth/login", map[string]any{"username": "admin", "password": fgauth.DevAdminPassword})
			if rec.Code != 200 {
				t.Fatalf("login: %d %s", rec.Code, rec.Body)
			}
			rec, out := c.do("GET", "/admin/api/profile/social", nil)
			if rec.Code != 200 || providerNames(out, "providers") != "google,authfly" {
				t.Fatalf("tenant a status: %d %s", rec.Code, rec.Body)
			}
			c.host = "b.example.com"
			rec, out = c.do("GET", "/admin/api/profile/social", nil)
			if rec.Code != 200 || providerNames(out, "providers") != "github,authfly" {
				t.Fatalf("tenant b status: %d %s", rec.Code, rec.Body)
			}
			rec, _ = c.do("POST", "/admin/api/auth/confirm", map[string]string{"password": fgauth.DevAdminPassword})
			if rec.Code != 200 {
				t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/google/connect", nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("connect to another tenant's provider: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/github/connect", nil)
			if rec.Code != 200 || !strings.Contains(fmt.Sprint(out["url"]), "client_id=client-b") {
				t.Fatalf("tenant b connect: %d %s", rec.Code, rec.Body)
			}
			rec, out = c.do("POST", "/admin/api/profile/social/authfly/connect", nil)
			if rec.Code != 200 {
				t.Fatalf("link connect: %d %s", rec.Code, rec.Body)
			}
			link, _ := url.Parse(fmt.Sprint(out["url"]))

			// A link callback in another tenant is rejected before token exchange.
			before := f.exchanges.Load()
			c.host = "a.example.com"
			rec, _ = c.do("GET", callbackPath("authfly", link), nil)
			expectLocation(t, rec, "/admin/profile?socialError=social_invalid_state")
			if f.exchanges.Load() != before {
				t.Fatal("cross-tenant link callback exchanged the code")
			}

			// The same tenant can still start and complete a new link.
			rec, out = c.do("POST", "/admin/api/profile/social/authfly/connect", nil)
			if rec.Code != 200 {
				t.Fatalf("restart link: %d %s", rec.Code, rec.Body)
			}
			link, _ = url.Parse(fmt.Sprint(out["url"]))

			rec, _ = c.do("GET", callbackPath("authfly", link), nil)
			expectLocation(t, rec, "/admin/profile?socialLinked=1")

			// A custom provider with different endpoints cannot use the endpoints
			// registered at startup, so it is not offered to that tenant.
			changed := f.get("b")
			changed.Social.Providers = append([]config.SocialProvider(nil), changed.Social.Providers...)
			changed.Social.Providers[1].TokenURL = "https://other.example.com/token"
			changed.Social.Providers = changed.Social.Providers[1:]
			f.set("b", changed)
			rec, out = b.do("GET", "/admin/api/auth/options", nil)
			if rec.Code != 200 || providerNames(out, "social") != "" {
				t.Fatalf("unsupported custom provider listed: %d %s", rec.Code, rec.Body)
			}
			rec, _ = b.do("GET", "/admin/api/auth/social/authfly/redirect", nil)
			expectLocation(t, rec, "/admin/login?socialError=social_not_configured")
		})
	}
}

func TestPerTenantSocialCallbackBinding(t *testing.T) {
	for _, tg := range targets(t) {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tenant-hook=%v", tg.name, explicit), func(t *testing.T) {
				f := newTenantSocialFixture(t, tg, explicit)
				// Identical configurations still identify different tenants.
				f.set("b", f.get("a"))
				c := f.client("a")
				switchTo := func(name string) {
					c.tenant = name
					if !explicit {
						c.host = name + ".example.com"
					}
				}
				start := func() *url.URL {
					t.Helper()
					rec, _ := c.do("GET", "/admin/api/auth/social/authfly/redirect", nil)
					return redirectURL(t, rec)
				}

				u := start()
				switchTo("b")
				rec, _ := c.do("GET", callbackPath("authfly", u), nil)
				expectLocation(t, rec, "/admin/login?socialError=social_invalid_state")
				if f.exchanges.Load() != 0 {
					t.Fatal("cross-tenant callback exchanged the code")
				}

				// The rejected callback cannot be replayed in the original tenant.
				switchTo("a")
				rec, _ = c.do("GET", callbackPath("authfly", u), nil)
				expectLocation(t, rec, "/admin/login?socialError=social_invalid_state")

				// A callback on the API route is checked as well.
				u = start()
				other := f.get("b")
				other.Social.Providers = []config.SocialProvider{{Name: "github", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_B_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_B_SECRET"}}
				f.set("b", other)
				switchTo("b")
				rec, _ = c.do("GET", "/admin/api/auth/social/authfly/callback?code=code&state="+url.QueryEscape(u.Query().Get("state")), nil)
				expectLocation(t, rec, "/admin/login?socialError=social_invalid_state")
				if f.exchanges.Load() != 0 {
					t.Fatal("cross-tenant callback exchanged the code")
				}

				// Changing the configuration invalidates a pending callback.
				switchTo("a")
				u = start()
				original := f.get("a")
				changed := original
				changed.Social.LinkByVerifiedEmail = true
				f.set("a", changed)
				rec, _ = c.do("GET", callbackPath("authfly", u), nil)
				expectLocation(t, rec, "/admin/login?socialError=social_invalid_state")
				f.set("a", original)

				// A wrong state is rejected and does not consume the pending login.
				u = start()
				rec, _ = c.do("GET", "/auth/authfly/callback?code=code&state=wrong", nil)
				expectLocation(t, rec, "/admin/login?socialError=social_invalid_state")
				rec, _ = c.do("GET", callbackPath("authfly", u), nil)
				expectLocation(t, rec, "/admin/")
				if f.exchanges.Load() != 1 {
					t.Fatalf("token exchanges: %d", f.exchanges.Load())
				}
				rec, _ = c.do("GET", "/admin/api/auth/me", nil)
				if rec.Code != 200 {
					t.Fatalf("me: %d %s", rec.Code, rec.Body)
				}
			})
		}
	}
}

func TestPerTenantSocialCache(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			f := newTenantSocialFixture(t, tg, false)
			options := func(name string) {
				t.Helper()
				rec, _ := f.client(name).do("GET", "/admin/api/auth/options", nil)
				if rec.Code != 200 {
					t.Fatalf("%s options: %d %s", name, rec.Code, rec.Body)
				}
			}
			if n, _ := handlers.CachedSocialForTest(f.base.auth); n != 0 {
				t.Fatalf("cache built before any social request: %d", n)
			}
			options("a")
			_, first := handlers.CachedSocialForTest(f.base.auth)
			if len(first) != 1 {
				t.Fatalf("cache entries: %d", len(first))
			}
			var keyA string
			var valueA any
			for k, v := range first {
				keyA, valueA = k, v
			}
			options("b")
			options("a")
			c := f.client("a")
			rec, _ := c.do("GET", "/admin/api/auth/social/google/redirect", nil)
			redirectURL(t, rec)

			n, cached := handlers.CachedSocialForTest(f.base.auth)
			if n != 2 || cached[keyA] != valueA {
				t.Fatalf("cache not reused: %d entries", n)
			}

			// An equivalent configuration with nil instead of empty slices has the
			// same canonical hash.
			b := f.get("b")
			b.Social.Providers = append([]config.SocialProvider(nil), b.Social.Providers...)
			b.Social.Providers[0].Scopes = nil
			f.set("b", b)
			options("b")
			n, _ = handlers.CachedSocialForTest(f.base.auth)
			if n != 3 {
				t.Fatalf("changed scopes: %d entries", n)
			}
			b.Social.Providers = append([]config.SocialProvider(nil), b.Social.Providers...)
			b.Social.Providers[0].Scopes = []string{}
			f.set("b", b)
			options("b")
			b.Social.Providers = append([]config.SocialProvider(nil), b.Social.Providers...)
			b.Social.Providers[0].Scopes = nil
			f.set("b", b)
			options("b")
			if n, _ := handlers.CachedSocialForTest(f.base.auth); n != 3 {
				t.Fatalf("equivalent configuration created a new entry: %d", n)
			}
			if f.get("b").Social.Providers[0].Scopes != nil {
				t.Fatal("hashing changed the host configuration")
			}

			a := f.get("a")
			a.Social.Providers = a.Social.Providers[:1]
			f.set("a", a)
			options("a")
			if n, cached := handlers.CachedSocialForTest(f.base.auth); n != 4 || cached[keyA] != valueA {
				t.Fatalf("changed configuration: %d entries", n)
			}

			// The cache is bounded and evicts the least recently used entry.
			for i := 0; i < 70; i++ {
				cfg := config.Defaults()
				cfg.IdleTimeout.Minutes = i + 1
				cfg.Social.Providers = []config.SocialProvider{{Name: "google", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_A_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_A_SECRET"}}
				f.set("many", cfg)
				options("many")
				if i%10 == 0 {
					options("a")
				}
			}
			n, cached = handlers.CachedSocialForTest(f.base.auth)
			if n != 64 {
				t.Fatalf("cache size %d, want 64", n)
			}
			if _, ok := cached[keyA]; ok {
				t.Fatal("least recently used entry was not evicted")
			}
		})
	}
}

func TestPerTenantSocialConcurrent(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			f := newTenantSocialFixture(t, tg, false)
			var wg sync.WaitGroup
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					name, provider, client := "a", "google", "client-a"
					if g%2 == 1 {
						name, provider, client = "b", "github", "client-b"
					}
					c := f.client(name)
					for i := 0; i < 5; i++ {
						rec, out := c.do("GET", "/admin/api/auth/options", nil)
						if rec.Code != 200 || providerNames(out, "social") != provider+",authfly" {
							t.Errorf("%s options: %d %s", name, rec.Code, rec.Body)
							return
						}
						rec, _ = c.do("GET", "/admin/api/auth/social/"+provider+"/redirect", nil)
						u, err := url.Parse(rec.Header().Get("Location"))
						if err != nil || u.Query().Get("client_id") != client {
							t.Errorf("%s redirect: %d %q", name, rec.Code, rec.Header().Get("Location"))
							return
						}
					}
				}(g)
			}
			wg.Wait()
			if n, _ := handlers.CachedSocialForTest(f.base.auth); n != 2 {
				t.Fatalf("cache entries after concurrent requests: %d", n)
			}
		})
	}
}

func TestPreLoginConfigByHost(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			nameTenant, emailTenant := tenantConfigs()
			emailTenant.Throttle.LoginPerMinute = 100
			static := config.Defaults()
			static.Remember.Enabled = false
			byHost := map[string]config.Config{
				"names.example.com":  nameTenant,
				"emails.example.com": emailTenant,
			}
			var initial atomic.Int64
			base := newTestApp(t, tg, static, nil, handlers.Hooks{
				ConfigFor: func(r *http.Request) (config.Config, error) {
					if r.URL.Path == "/admin/api/auth/login" && r.Header.Get("Cookie") == "" {
						initial.Add(1)
					}
					cfg, ok := byHost[r.Host]
					if !ok {
						return config.Config{}, errors.New("unknown host")
					}
					return cfg, nil
				},
			})
			login := func(c *hostClient, identifier string, want int) {
				t.Helper()
				rec, _ := c.do("POST", "/admin/api/auth/login", map[string]any{
					"username": identifier, "password": fgauth.DevAdminPassword, "remember": true,
				})
				if rec.Code != want {
					t.Fatalf("%s login as %s: %d %s, want %d", c.host, identifier, rec.Code, rec.Body, want)
				}
			}
			remembered := func(c *hostClient) bool {
				for name := range c.cookies {
					if strings.HasPrefix(name, "remember_web") {
						return true
					}
				}
				return false
			}

			// Each first request is a login, with no previous session.
			emails := newHostClient(base, "emails.example.com", "")
			login(emails, "admin", http.StatusUnauthorized)
			if remembered(emails) {
				t.Fatal("failed login set a remember cookie")
			}

			names := newHostClient(base, "names.example.com", "")
			login(names, "admin", http.StatusOK)
			if !remembered(names) {
				t.Fatal("first login on names.example.com did not set a remember cookie")
			}

			emails = newHostClient(base, "emails.example.com", "")
			login(emails, "admin@localhost", http.StatusOK)
			if remembered(emails) {
				t.Fatal("first login on emails.example.com set a remember cookie")
			}
			if initial.Load() != 3 {
				t.Fatalf("ConfigFor resolved %d pre-login requests, want 3", initial.Load())
			}
		})
	}
}

func TestNilConfigForUsesStaticSocialProviders(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Social.Providers = []config.SocialProvider{{Name: "google", ClientIDEnv: "FASTYGO_AUTH_SOCIAL_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_SECRET"}}
			base := newTestApp(t, tg, cfg, map[string]string{"FASTYGO_AUTH_SOCIAL_ID": "static-client", "FASTYGO_AUTH_SOCIAL_SECRET": "static-secret"}, handlers.Hooks{})
			c := newHostClient(base, "example.com", "")
			rec, out := c.do("GET", "/admin/api/auth/options", nil)
			if rec.Code != 200 || providerNames(out, "social") != "google" {
				t.Fatalf("static options: %d %s", rec.Code, rec.Body)
			}
			rec, _ = c.do("GET", "/admin/api/auth/social/google/redirect", nil)
			u := redirectURL(t, rec)
			if u.Query().Get("client_id") != "static-client" {
				t.Fatalf("static redirect: %s", u)
			}
			if n, _ := handlers.CachedSocialForTest(base.auth); n != 0 {
				t.Fatalf("static handlers used the cache: %d", n)
			}
		})
	}
}
