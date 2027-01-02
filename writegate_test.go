package auth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/hash"
	_ "modernc.org/sqlite"
)

// gateState is shared by the test gate and the guarding driver.
type gateState struct {
	mu         sync.Mutex
	active     int
	enters     int
	paused     bool
	changed    chan struct{}
	violations []string
	writes     int
}

func newGateState() *gateState { return &gateState{changed: make(chan struct{})} }

func (s *gateState) broadcast() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *gateState) setPaused(p bool) {
	s.mu.Lock()
	s.paused = p
	s.broadcast()
	s.mu.Unlock()
}

func (s *gateState) snapshot() (active, enters, writes int, violations []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active, s.enters, s.writes, append([]string(nil), s.violations...)
}

// testGate waits while paused, like sqlstore.PauseGate with a long maxWait.
type testGate struct{ s *gateState }

func (g testGate) Enter(ctx context.Context) (func(), error) {
	s := g.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !s.paused {
			s.active++
			s.enters++
			var once sync.Once
			return func() {
				once.Do(func() {
					s.mu.Lock()
					s.active--
					s.broadcast()
					s.mu.Unlock()
				})
			}, nil
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		s.mu.Lock()
	}
}

// rejectingGate always rejects, like a paused gate whose wait expired.
type rejectingGate struct{ err error }

func (g rejectingGate) Enter(context.Context) (func(), error) { return nil, g.err }

var errPausedForTest = errors.New("server: writes are temporarily paused")

func pausedError() error { return fmt.Errorf("%w: write gate wait timed out", errPausedForTest) }

var guardSeq atomic.Int64

type guardDriver struct {
	base  driver.Driver
	state *gateState
}

func (d guardDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &guardConn{Conn: c, state: d.state}, nil
}

// guardConn records write statements that run while no Enter is active or
// while the gate is paused.
type guardConn struct {
	driver.Conn
	state *gateState
}

func (c *guardConn) check(query string) {
	q := stringsUpperTrim(query)
	write := false
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP"} {
		if len(q) >= len(kw) && q[:len(kw)] == kw {
			write = true
		}
	}
	if !write {
		return
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	short := query
	if len(short) > 80 {
		short = short[:80]
	}
	if s.active == 0 {
		s.violations = append(s.violations, "write without an active Enter: "+short)
	}
	if s.paused {
		s.violations = append(s.violations, "write while the gate is paused: "+short)
	}
}

func stringsUpperTrim(q string) string {
	out := make([]byte, 0, len(q))
	start := 0
	for start < len(q) && (q[start] == ' ' || q[start] == '\n' || q[start] == '\t' || q[start] == '\r') {
		start++
	}
	for i := start; i < len(q); i++ {
		c := q[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

func (c *guardConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.check(query)
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *guardConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.check(query)
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *guardConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func (c *guardConn) Prepare(query string) (driver.Stmt, error) {
	st, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &guardStmt{Stmt: st, conn: c, query: query}, nil
}

type guardStmt struct {
	driver.Stmt
	conn  *guardConn
	query string
}

func (s *guardStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.conn.check(s.query)
	return s.Stmt.Exec(args)
}

// guardedDB opens one SQLite file twice: guarded goes through the guarding
// driver, setup is a plain connection for fixtures.
func guardedDB(t *testing.T, state *gateState, schema bool) (guarded, setup *sql.DB) {
	t.Helper()
	path := "file:" + t.TempDir() + "/guard.db?_pragma=busy_timeout(10000)"
	setup, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setup.Close() })
	name := fmt.Sprintf("sqlite-write-gate-guard-%d", guardSeq.Add(1))
	sql.Register(name, guardDriver{base: setup.Driver(), state: state})
	guarded, err = sql.Open(name, path)
	if err != nil {
		t.Fatal(err)
	}
	guarded.SetMaxOpenConns(1)
	t.Cleanup(func() { guarded.Close() })
	if schema {
		for _, ddl := range []string{SystemTablesDDL, RememberTokenDDL, AuthColumnsDDL, APITokensColumnsDDL} {
			if _, err := setup.Exec(ddl); err != nil {
				t.Fatal(err)
			}
		}
	}
	return guarded, setup
}

func bearerRequest(token string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://example.test/api", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func disableTwoFactorUpdate() lgauth.TwoFactorUpdate {
	var u lgauth.TwoFactorUpdate
	f := reflect.ValueOf(&u).Elem().FieldByName("disable")
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().SetBool(true)
	return u
}

func TestWriteGateGuardCoversEveryWrite(t *testing.T) {
	ctx := context.Background()
	state := newGateState()
	db, _ := guardedDB(t, state, true)
	gate := testGate{state}
	users := NewUsers(db, SQLite)
	users.WriteGate = gate
	guard := NewTokenGuard(db, SQLite, users, TokenGuardOptions{TenantColumn: true, RevokedColumn: true, WriteGate: gate})
	plain := NewTokenGuard(db, SQLite, users, TokenGuardOptions{WriteGate: gate})

	writesNow := func() int { _, _, w, _ := state.snapshot(); return w }
	expectWrites := func(name string, fn func() error) {
		t.Helper()
		before := writesNow()
		_, entersBefore, _, _ := state.snapshot()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		active, entersAfter, writes, violations := state.snapshot()
		if writes <= before {
			t.Errorf("%s: no write statement observed", name)
		}
		if entersAfter-entersBefore != 1 {
			t.Errorf("%s: %d Enter calls, want exactly 1", name, entersAfter-entersBefore)
		}
		if active != 0 {
			t.Errorf("%s: gate not released", name)
		}
		for _, v := range violations {
			t.Errorf("%s: %s", name, v)
		}
	}

	var user *User
	expectWrites("CreateUser", func() error {
		var err error
		user, err = users.CreateUser(ctx, "ann@example.com", "Ann", "admin", "password-1")
		return err
	})
	expectWrites("UpsertUser create", func() error {
		_, err := users.UpsertUser(ctx, "cat@example.com", "Cat", "editor", "password-3")
		return err
	})
	expectWrites("UpsertUser update with password", func() error {
		_, err := users.UpsertUser(ctx, "cat@example.com", "Cat C", "editor", "password-4")
		return err
	})
	expectWrites("UpsertUser update", func() error { _, err := users.UpsertUser(ctx, "cat@example.com", "Cat D", "editor", ""); return err })
	expectWrites("UpdatePassword", func() error {
		h, err := hash.Hasher{}.Make("password-5")
		if err != nil {
			return err
		}
		return users.UpdatePassword(ctx, user, h)
	})
	expectWrites("UpdateEmail", func() error { return users.UpdateEmail(ctx, user, "ann2@example.com") })
	expectWrites("UpdateRememberToken first", func() error {
		fresh, _ := users.Find(ctx, user.ID)
		return users.UpdateRememberToken(ctx, fresh, "remember-1")
	})
	expectWrites("UpdateRememberToken rotate", func() error {
		fresh, _ := users.Find(ctx, user.ID)
		return users.UpdateRememberToken(ctx, fresh, "remember-2")
	})
	expectWrites("MarkEmailAsVerified", func() error {
		fresh, _ := users.Find(ctx, user.ID)
		return users.MarkEmailAsVerified(ctx, fresh)
	})
	expectWrites("UpdateTwoFactor disable", func() error {
		fresh, _ := users.Find(ctx, user.ID)
		_, err := users.UpdateTwoFactor(ctx, fresh, disableTwoFactorUpdate())
		return err
	})
	expectWrites("SeedDevAdmin", func() error {
		created, err := users.SeedDevAdmin(ctx, func(k string) string {
			return map[string]string{DevSeedEnv: "1", "APP_ENV": "local"}[k]
		})
		if err == nil && !created {
			return errors.New("dev admin not created")
		}
		return err
	})
	expectWrites("ResolveSocialUser create", func() error {
		_, err := users.ResolveSocialUser(ctx, &social.Profile{Provider: "github", ID: "gh-1", Email: "soc@example.com", EmailVerified: true, Name: "Soc"}, SocialLoginOptions{})
		return err
	})
	if _, err := users.CreateUser(ctx, "link@example.com", "Link", "editor", "password-6"); err != nil {
		t.Fatal(err)
	}
	expectWrites("ResolveSocialUser link by email", func() error {
		_, err := users.ResolveSocialUser(ctx, &social.Profile{Provider: "github", ID: "gh-2", Email: "link@example.com", EmailVerified: true, Name: "Link"}, SocialLoginOptions{LinkByVerifiedEmail: true})
		return err
	})
	other, err := users.CreateUser(ctx, "prof@example.com", "Prof", "editor", "password-7")
	if err != nil {
		t.Fatal(err)
	}
	expectWrites("linkSocialProfile", func() error {
		_, err = users.linkSocialProfile(ctx, other.ID, &social.Profile{Provider: "github", ID: "gh-3", Email: "prof@example.com", EmailVerified: true})
		return err
	})

	var rec TokenRecord
	var issued IssuedToken
	expectWrites("CreateToken", func() error {
		var err error
		rec, issued, err = guard.CreateToken(ctx, "tenant-a", user.ID, "key", nil, time.Time{})
		return err
	})
	expectWrites("Authenticate last_used_at", func() error {
		_, err := guard.Authenticate(bearerRequest(issued.Raw))
		return err
	})
	expectWrites("AuthenticateRecord last_used_at", func() error {
		_, _, err := guard.AuthenticateRecord(bearerRequest(issued.Raw))
		return err
	})
	expectWrites("RevokeToken revoked_at", func() error { return guard.RevokeToken(ctx, "tenant-a", rec.ID) })
	var plainRec TokenRecord
	expectWrites("CreateToken without tenant column", func() error {
		var err error
		plainRec, _, err = plain.CreateToken(ctx, "", user.ID, "key2", nil, time.Time{})
		return err
	})
	expectWrites("RevokeToken delete", func() error { return plain.RevokeToken(ctx, "", plainRec.ID) })

	schemaState := newGateState()
	schemaDB, setup := guardedDB(t, schemaState, false)
	_, entersBefore, _, _ := schemaState.snapshot()
	if err := EnsureSystemTablesWithWriteGate(ctx, schemaDB, SQLite, testGate{schemaState}); err != nil {
		t.Fatal(err)
	}
	active, entersAfter, writes, violations := schemaState.snapshot()
	if writes < 4 || entersAfter-entersBefore != 1 || active != 0 {
		t.Errorf("EnsureSystemTablesWithWriteGate: writes %d, enters %d, active %d", writes, entersAfter-entersBefore, active)
	}
	for _, v := range violations {
		t.Errorf("EnsureSystemTablesWithWriteGate: %s", v)
	}
	var n int
	if err := setup.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatal(err)
	}
}

func TestWriteGateRejectsWritesAndPreservesError(t *testing.T) {
	ctx := context.Background()
	state := newGateState()
	db, _ := guardedDB(t, state, true)
	users := NewUsers(db, SQLite)
	user, err := users.CreateUser(ctx, "ann@example.com", "Ann", "admin", "password-1")
	if err != nil {
		t.Fatal(err)
	}
	users.WriteGate = rejectingGate{pausedError()}
	guard := NewTokenGuard(db, SQLite, users, TokenGuardOptions{WriteGate: rejectingGate{pausedError()}})

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, errPausedForTest) {
			t.Errorf("%s: error %v does not wrap errPausedForTest", name, err)
		}
		var gateErr *WriteGateError
		if !errors.As(err, &gateErr) {
			t.Errorf("%s: error %v is not a *WriteGateError", name, err)
		}
	}
	_, err = users.CreateUser(ctx, "bob@example.com", "Bob", "editor", "x")
	check("CreateUser", err)
	check("UpdatePassword", users.UpdatePassword(ctx, user, "hash"))
	_, err = users.ResolveSocialUser(ctx, &social.Profile{Provider: "github", ID: "gh-1", Email: "soc@example.com", EmailVerified: true}, SocialLoginOptions{})
	check("ResolveSocialUser", err)
	_, _, err = guard.CreateToken(ctx, "", user.ID, "k", nil, time.Time{})
	check("CreateToken", err)
	check("RevokeToken", guard.RevokeToken(ctx, "", "missing"))
	check("EnsureSystemTablesWithWriteGate", EnsureSystemTablesWithWriteGate(ctx, db, SQLite, rejectingGate{pausedError()}))

	// The best-effort last_used_at update never fails authentication.
	users.WriteGate = nil
	open := NewTokenGuard(db, SQLite, users, TokenGuardOptions{})
	_, issued, err := open.CreateToken(ctx, "", user.ID, "k", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.Authenticate(bearerRequest(issued.Raw)); err != nil {
		t.Fatalf("Authenticate with rejecting gate: %v", err)
	}
	if _, _, err := guard.AuthenticateRecord(bearerRequest(issued.Raw)); err != nil {
		t.Fatalf("AuthenticateRecord with rejecting gate: %v", err)
	}
}

func TestWriteGateLastUsedSkippedWhilePaused(t *testing.T) {
	ctx := context.Background()
	state := newGateState()
	db, setup := guardedDB(t, state, true)
	users := NewUsers(db, SQLite)
	users.WriteGate = testGate{state}
	user, err := users.CreateUser(ctx, "ann@example.com", "Ann", "admin", "password-1")
	if err != nil {
		t.Fatal(err)
	}
	guard := NewTokenGuard(db, SQLite, users, TokenGuardOptions{WriteGate: testGate{state}})
	rec, issued, err := guard.CreateToken(ctx, "", user.ID, "k", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	state.setPaused(true)
	start := time.Now()
	if _, err := guard.Authenticate(bearerRequest(issued.Raw)); err != nil {
		t.Fatalf("Authenticate while paused: %v", err)
	}
	if _, _, err := guard.AuthenticateRecord(bearerRequest(issued.Raw)); err != nil {
		t.Fatalf("AuthenticateRecord while paused: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("authentication waited %v while paused", d)
	}
	var last sql.NullString
	if err := setup.QueryRow("SELECT last_used_at FROM api_tokens WHERE id = ?", rec.ID).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last.Valid && last.String != "" {
		t.Fatalf("last_used_at updated during pause: %q", last.String)
	}
	_, _, _, violations := state.snapshot()
	for _, v := range violations {
		t.Error(v)
	}
	state.setPaused(false)
	if _, err := guard.Authenticate(bearerRequest(issued.Raw)); err != nil {
		t.Fatal(err)
	}
	if err := setup.QueryRow("SELECT last_used_at FROM api_tokens WHERE id = ?", rec.ID).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if !last.Valid || last.String == "" {
		t.Fatal("last_used_at not updated after resume")
	}
}

func TestWriteGateConcurrencyPause(t *testing.T) {
	ctx := context.Background()
	state := newGateState()
	db, _ := guardedDB(t, state, true)
	db.SetMaxOpenConns(4)
	gate := testGate{state}
	users := NewUsers(db, SQLite)
	users.WriteGate = gate
	guard := NewTokenGuard(db, SQLite, users, TokenGuardOptions{WriteGate: gate})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var failures atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				n++
				email := fmt.Sprintf("w%d-%d@example.com", i, n)
				if _, err := users.CreateUser(ctx, email, "W", "editor", "pw"); err != nil {
					failures.Add(1)
					t.Errorf("CreateUser: %v", err)
				}
				if _, _, err := guard.CreateToken(ctx, "", "", "k", nil, time.Time{}); err != nil {
					failures.Add(1)
					t.Errorf("CreateToken: %v", err)
				}
			}
		}(i)
	}
	time.Sleep(50 * time.Millisecond)
	for round := 0; round < 5; round++ {
		// Pause: stop admitting and wait for in-flight writes to drain.
		state.mu.Lock()
		state.paused = true
		state.broadcast()
		for state.active > 0 {
			changed := state.changed
			state.mu.Unlock()
			<-changed
			state.mu.Lock()
		}
		state.mu.Unlock()
		_, _, before, _ := state.snapshot()
		time.Sleep(30 * time.Millisecond)
		_, _, during, violations := state.snapshot()
		if during != before {
			t.Errorf("round %d: %d writes landed during the pause", round, during-before)
		}
		for _, v := range violations {
			t.Errorf("round %d: %s", round, v)
		}
		state.setPaused(false)
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d writes failed", failures.Load())
	}
	_, _, writes, violations := state.snapshot()
	if writes == 0 {
		t.Fatal("no writes observed")
	}
	for _, v := range violations {
		t.Error(v)
	}
}
