package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"go.laravel.com/hash"
	_ "modernc.org/sqlite"
)

var _ = stdlib.GetDefaultDriver

type store struct {
	name    string
	db      *sql.DB
	dialect Dialect
}

// stores opens SQLite always, and PostgreSQL when TEST_POSTGRES_URL is set.
func stores(t *testing.T) []store {
	t.Helper()
	sqliteDB, err := sql.Open("sqlite", "file:"+t.TempDir()+"/auth.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqliteDB.Close() })
	out := []store{{"sqlite", sqliteDB, SQLite}}
	if url := os.Getenv("TEST_POSTGRES_URL"); url != "" {
		pg, err := sql.Open("pgx", url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pg.Close() })
		for _, s := range []string{"DROP TABLE IF EXISTS sessions, users, api_tokens"} {
			if _, err := pg.Exec(s); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, store{"postgres", pg, Postgres})
	}
	for _, s := range out {
		if _, err := s.db.Exec(SystemTablesDDL); err != nil {
			t.Fatalf("%s: create system tables: %v", s.name, err)
		}
		if _, err := s.db.Exec(RememberTokenDDL); err != nil {
			t.Fatalf("%s: add remember_token: %v", s.name, err)
		}
		if _, err := s.db.Exec(AuthColumnsDDL); err != nil {
			t.Fatalf("%s: add auth columns: %v", s.name, err)
		}
	}
	return out
}

func insertUser(t *testing.T, s store, u User, password string) User {
	t.Helper()
	var hashed any
	if password != "" {
		h, err := hash.Hasher{Rounds: 4}.Make(password)
		if err != nil {
			t.Fatal(err)
		}
		hashed = h
	}
	if u.ID == "" {
		u.ID = NewULID()
	}
	p := NewUsers(s.db, s.dialect)
	_, err := s.db.Exec(p.bind(`INSERT INTO users (id, email, name, role, provider, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, 'local', ?, ?, ?)`),
		u.ID, u.Email, u.Name, u.Role, hashed, now(), now())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestULID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := NewULID()
		if len(id) != 26 || strings.Trim(id, crockford) != "" {
			t.Fatalf("bad ULID %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate ULID %q", id)
		}
		seen[id] = true
	}
}

func TestProviderContract(t *testing.T) {
	for _, s := range stores(t) {
		t.Run(s.name, func(t *testing.T) {
			ctx := context.Background()
			p := NewUsers(s.db, s.dialect)
			u := insertUser(t, s, User{Email: "ann@example.com", Name: "ann", Role: "admin"}, "secret-pass")

			got, err := p.Find(ctx, u.ID)
			if err != nil || got == nil || got.Email != "ann@example.com" || got.Role != "admin" {
				t.Fatalf("Find = %+v, %v", got, err)
			}
			if !hash.Check("secret-pass", got.AuthPassword()) || got.AuthIdentifier() != u.ID {
				t.Fatal("password hash or identifier mismatch")
			}
			if b, err := json.Marshal(got); err != nil || strings.Contains(string(b), "password") || strings.Contains(string(b), got.AuthPassword()) {
				t.Fatalf("password hash exposed in JSON: %s %v", b, err)
			}

			for _, login := range []string{"ann@example.com", "ann"} {
				if g, err := p.FindForLogin(ctx, login); err != nil || g == nil || g.ID != u.ID {
					t.Fatalf("FindForLogin(%q) = %+v, %v", login, g, err)
				}
			}
			if g, err := p.FindByEmail(ctx, "ann@example.com"); err != nil || g == nil {
				t.Fatalf("FindByEmail = %+v, %v", g, err)
			}
			for _, miss := range []func() (*User, error){
				func() (*User, error) { return p.Find(ctx, NewULID()) },
				func() (*User, error) { return p.FindForLogin(ctx, "nobody") },
				func() (*User, error) { return p.FindByEmail(ctx, "nobody@example.com") },
			} {
				if g, err := miss(); g != nil || err != nil {
					t.Fatalf("missing user = %+v, %v; want nil, nil", g, err)
				}
			}

			newHash, _ := hash.Hasher{Rounds: 4}.Make("new-pass")
			if err := p.UpdatePassword(ctx, got, newHash); err != nil {
				t.Fatal(err)
			}
			if again, _ := p.Find(ctx, u.ID); !hash.Check("new-pass", again.AuthPassword()) || got.AuthPassword() != newHash {
				t.Fatal("UpdatePassword did not persist password_hash")
			}

			// remember token: stored, and compare-and-swap on the loaded value.
			fresh, _ := p.Find(ctx, u.ID)
			if fresh.AuthRememberToken() != "" {
				t.Fatal("new user should have no remember token")
			}
			if err := p.UpdateRememberToken(ctx, fresh, "tok-1"); err != nil {
				t.Fatal(err)
			}
			stale, _ := p.Find(ctx, u.ID)
			if stale.AuthRememberToken() != HashRememberToken("tok-1") || fresh.AuthRememberToken() != HashRememberToken("tok-1") || stale.AuthRememberToken() == "tok-1" {
				t.Fatalf("remember token not stored: %q", stale.AuthRememberToken())
			}
			if err := p.UpdateRememberToken(ctx, fresh, "tok-2"); err != nil {
				t.Fatal(err)
			}
			stale.RememberToken = nil // loaded before tok-1... simulate stale nil
			if err := p.UpdateRememberToken(ctx, stale, "tok-stale"); err != nil {
				t.Fatal(err)
			}
			if cur, _ := p.Find(ctx, u.ID); cur.AuthRememberToken() != HashRememberToken("tok-2") {
				t.Fatalf("stale write overwrote remember token: %q", cur.AuthRememberToken())
			}

			if got.HasVerifiedEmail() || got.TwoFactorCredentials() != nil || got.TwoFactorAccount() != got.Email || got.EmailForVerification() != got.Email {
				t.Fatal("initial verification/2FA accessors")
			}
			if err := p.MarkEmailAsVerified(ctx, got); err != nil {
				t.Fatalf("MarkEmailAsVerified = %v", err)
			}
			if !got.HasVerifiedEmail() {
				t.Fatal("expected HasVerifiedEmail true after MarkEmailAsVerified")
			}
			if reloaded, err := p.Find(ctx, u.ID); err != nil || !reloaded.HasVerifiedEmail() {
				t.Fatalf("reloaded HasVerifiedEmail = %v, %v", reloaded, err)
			}
			if err := p.UpdateEmail(ctx, got, "ann2@example.com"); err != nil {
				t.Fatalf("UpdateEmail = %v", err)
			}
			if got.Email != "ann2@example.com" || got.HasVerifiedEmail() {
				t.Fatalf("UpdateEmail did not update email or clear verification: %+v", got)
			}
			// CreateUser & UpsertUser
			created, err := p.CreateUser(ctx, "bob@example.com", "Bob", "editor", "bob-pass-123")
			if err != nil || created == nil || !hash.Check("bob-pass-123", created.AuthPassword()) || created.Role != "editor" {
				t.Fatalf("CreateUser = %+v, %v", created, err)
			}
			upserted, err := p.UpsertUser(ctx, "bob@example.com", "Robert", "admin", "bob-pass-456")
			if err != nil || upserted.ID != created.ID || upserted.Role != "admin" || !hash.Check("bob-pass-456", upserted.AuthPassword()) {
				t.Fatalf("UpsertUser = %+v, %v", upserted, err)
			}

			p.TenantOf = func(context.Context, *User) (string, error) { return "acme", nil }
			withTenant, _ := p.Find(ctx, u.ID)
			id := withTenant.Identity("")
			if id.UserID != u.ID || id.TenantID != "acme" || !id.HasRole("admin") || id.HasRole("editor") {
				t.Fatalf("Identity = %+v", id)
			}
			if withTenant.Identity("other").TenantID != "other" {
				t.Fatal("tenant override")
			}
		})
	}
}

func TestDevSeed(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	for _, s := range stores(t) {
		t.Run(s.name, func(t *testing.T) {
			ctx := context.Background()
			p := NewUsers(s.db, s.dialect)
			count := func() int {
				var n int
				if err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			for _, m := range []map[string]string{
				{},
				{"APP_ENV": "local"},
				{"APP_ENV": "production"},
				{DevSeedEnv: "0", "APP_ENV": "local"},
			} {
				if created, err := p.SeedDevAdmin(ctx, env(m)); created || err != nil || count() != 0 {
					t.Fatalf("seed with %v: created=%v err=%v count=%d", m, created, err, count())
				}
			}
			if _, err := p.SeedDevAdmin(ctx, env(map[string]string{DevSeedEnv: "1", "APP_ENV": "production"})); !errors.Is(err, ErrDevSeedInProduction) || count() != 0 {
				t.Fatalf("production seed: err=%v count=%d", err, count())
			}
			created, err := p.SeedDevAdmin(ctx, env(map[string]string{DevSeedEnv: "true", "APP_ENV": "local"}))
			if !created || err != nil {
				t.Fatalf("dev seed: %v %v", created, err)
			}
			u, err := p.FindForLogin(ctx, DevAdminLogin)
			if err != nil || u == nil || u.Role != "admin" || !hash.Check(DevAdminPassword, u.AuthPassword()) || len(u.ID) != 26 {
				t.Fatalf("seeded user = %+v, %v", u, err)
			}
			if created, err := p.SeedDevAdmin(ctx, env(map[string]string{DevSeedEnv: "1"})); created || err != nil || count() != 1 {
				t.Fatalf("second seed: %v %v %d", created, err, count())
			}
		})
	}
}
