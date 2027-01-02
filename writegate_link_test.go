package auth_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	laravel "go.laravel.com"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	_ "modernc.org/sqlite"

	auth "github.com/fastygo/auth"
	authconfig "github.com/fastygo/auth/config"
)

// linkGate is an open gate that counts Enter calls and active leases.
type linkGate struct {
	mu     sync.Mutex
	active int
	enters int
}

func (g *linkGate) Enter(context.Context) (func(), error) {
	g.mu.Lock()
	g.active++
	g.enters++
	g.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.active--
			g.mu.Unlock()
		})
	}, nil
}

func (g *linkGate) snapshot() (active, enters int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active, g.enters
}

type linkGuardDriver struct {
	base driver.Driver
	gate *linkGate
	mu   *sync.Mutex
	bad  *[]string
}

func (d linkGuardDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return linkGuardConn{Conn: c, d: d}, nil
}

type linkGuardConn struct {
	driver.Conn
	d linkGuardDriver
}

func (c linkGuardConn) check(q string) {
	i := 0
	for i < len(q) && (q[i] == ' ' || q[i] == '\n' || q[i] == '\t') {
		i++
	}
	q2 := q[i:]
	if len(q2) < 6 || (q2[:6] != "UPDATE" && q2[:6] != "INSERT") {
		return
	}
	active, _ := c.d.gate.snapshot()
	if active == 0 {
		c.d.mu.Lock()
		*c.d.bad = append(*c.d.bad, q2)
		c.d.mu.Unlock()
	}
}

func (c linkGuardConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.check(q)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c linkGuardConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.check(q)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

var linkGuardSeq atomic.Int64

func TestWriteGateGuardSocialLinkAndUnlink(t *testing.T) {
	tg := target{"sqlite", "sqlite://" + t.TempDir() + "/app.db", auth.SQLite}
	raw := prepare(t, tg)
	path := dsn(tg)
	plain, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	gate := &linkGate{}
	var mu sync.Mutex
	var bad []string
	name := fmt.Sprintf("sqlite-link-guard-%d", linkGuardSeq.Add(1))
	sql.Register(name, linkGuardDriver{base: plain.Driver(), gate: gate, mu: &mu, bad: &bad})
	guarded, err := sql.Open(name, "file:"+path+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	defer guarded.Close()
	users := auth.NewUsers(guarded, auth.SQLite)
	users.WriteGate = gate

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "expires_in": 3600})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"sub": "admin-sub", "name": "Provider User", "email": "admin@localhost", "email_verified": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	_ = sha256.Sum256
	_ = base64.RawURLEncoding
	t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_WG_ID", "client")
	t.Setenv("FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_WG_SECRET", "secret")
	providers, err := auth.BuildSocialProvidersWithOptions([]authconfig.SocialProvider{{Name: "authfly", Kind: "oidc",
		ClientIDEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_WG_ID", ClientSecretEnv: "FASTYGO_AUTH_SOCIAL_FASTYGO_TEST_WG_SECRET",
		AuthorizeURL: srv.URL + "/authorize", TokenURL: srv.URL + "/token", UserinfoURL: srv.URL + "/userinfo"}}, nil, authconfig.Options{AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	custom, err := providers.Custom()
	if err != nil {
		t.Fatal(err)
	}
	var lastErr error
	opts := app(tg)
	opts.Users = []laravel.UserProvider{laravel.Users[auth.User](users)}
	opts.SocialProviders = custom
	base := opts.Routes.Web
	opts.Routes.Web = func(route *routing.Router, cfg *config.Config) {
		base(route, cfg)
		route.Get("/auth/{provider}/connect", func(r *web.Request) *web.Response {
			return users.LinkSocialRedirect(r, providers, social.Provider(r.PathValue("provider")))
		})
		route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
			u, err := users.LinkSocial(r, providers, social.Provider(r.PathValue("provider")))
			lastErr = err
			if err != nil {
				return web.Fail(err)
			}
			return web.Text(u.ID)
		})
		route.Post("/profile/disconnect", func(r *web.Request) *web.Response {
			u := lgauth.User[auth.User](r)
			lastErr = users.UnlinkSocial(r, u)
			if lastErr != nil {
				return web.Fail(lastErr)
			}
			return web.Text("disconnected")
		})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"SESSION_DRIVER": "database", "DATABASE_URL": tg.url}))
	c.Post("/login", url.Values{"login": {"admin"}, "password": {auth.DevAdminPassword}}).AssertOK()
	c.Post("/confirm", url.Values{"password": {auth.DevAdminPassword}}).AssertOK()

	_, before := gate.snapshot()
	location := c.Get("/auth/authfly/connect").AssertStatus(http.StatusFound).Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	cb := "/auth/authfly/callback?" + url.Values{"state": {u.Query().Get("state")}, "code": {"good-code"}}.Encode()
	c.Get(cb).AssertOK()
	if lastErr != nil {
		t.Fatalf("link: %v", lastErr)
	}
	_, afterLink := gate.snapshot()
	if afterLink-before != 1 {
		t.Errorf("LinkSocial: %d Enter calls, want 1", afterLink-before)
	}
	admin, err := users.FindByEmail(t.Context(), auth.DevAdminEmail)
	if err != nil || admin == nil || admin.Provider != "authfly" {
		t.Fatalf("admin not linked: %+v %v", admin, err)
	}

	c.Post("/profile/disconnect", nil).AssertOK()
	if lastErr != nil {
		t.Fatalf("unlink: %v", lastErr)
	}
	_, afterUnlink := gate.snapshot()
	if afterUnlink-afterLink != 1 {
		t.Errorf("UnlinkSocial: %d Enter calls, want 1", afterUnlink-afterLink)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, q := range bad {
		t.Errorf("write without an active Enter: %s", q)
	}
	_ = raw
}
