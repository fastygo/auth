package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastygo/server/pkg/domain"
	"github.com/fastygo/server/pkg/httpapi"
	"github.com/fastygo/server/pkg/service"
	"github.com/fastygo/server/pkg/store/memory"
)

// proposed api_tokens columns, see ADR-0001 section A2.
const proposedTokensDDL = `
ALTER TABLE api_tokens ADD COLUMN tenant_id TEXT NULL;
CREATE INDEX api_tokens_tenant_id_index ON api_tokens (tenant_id);
ALTER TABLE api_tokens ADD COLUMN revoked_at TEXT NULL;
`

func insertToken(t *testing.T, s store, hash, scopes, expires string, extra map[string]string) string {
	t.Helper()
	id := NewULID()
	p := NewUsers(s.db, s.dialect)
	cols := []string{"id", "name", "token_hash", "scopes", "expires_at", "created_at"}
	args := []any{id, "test", hash, scopes, nil, "2027-01-01T00:00:00Z"}
	if expires != "" {
		args[4] = expires
	}
	for k, v := range extra {
		cols = append(cols, k)
		args = append(args, v)
	}
	q := "INSERT INTO api_tokens (" + strings.Join(cols, ", ") + ") VALUES (" + strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",") + ")"
	if s.dialect == Postgres {
		for i := range cols {
			q = strings.Replace(q, "?", "$"+string(rune('1'+i)), 1)
		}
	}
	if _, err := s.db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
	_ = p
	return id
}

func bearer(token string) *http.Request {
	r := httptest.NewRequest("GET", "/api/v1/datasets", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestIssueToken(t *testing.T) {
	a, err := IssueToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := IssueToken()
	if a.Raw == b.Raw || !strings.HasPrefix(a.Raw, "fgk_") || len(a.Raw) != 4+64 || a.Hash != HashAPIToken(a.Raw) || len(a.Hash) != 64 {
		t.Fatalf("bad token shape: len=%d", len(a.Raw))
	}
	if a.DisplayPrefix != a.Raw[:12] || len(a.DisplayPrefix) != 12 {
		t.Fatalf("display prefix %q", a.DisplayPrefix)
	}
}

func TestTokenGuardContract(t *testing.T) {
	for _, proposed := range []bool{false, true} {
		for _, s := range stores(t) {
			name := s.name + "/current"
			if proposed {
				name = s.name + "/proposed"
				if _, err := s.db.Exec(proposedTokensDDL); err != nil {
					t.Fatal(err)
				}
			}
			t.Run(name, func(t *testing.T) {
				opts := TokenGuardOptions{}
				if proposed {
					opts.TenantColumn, opts.RevokedColumn = true, true
				} else {
					opts.TenantOf = func(_ context.Context, tok TokenRecord) (string, error) {
						if tok.Name == "test" {
							return "acme", nil
						}
						return "", nil
					}
				}
				g := NewTokenGuard(s.db, s.dialect, NewUsers(s.db, s.dialect), opts)

				issue := func(scopes, expires string, extra map[string]string) IssuedToken {
					tok, err := IssueToken()
					if err != nil {
						t.Fatal(err)
					}
					if proposed && extra == nil {
						extra = map[string]string{"tenant_id": "acme"}
					}
					insertToken(t, s, tok.Hash, scopes, expires, extra)
					var stored string
					if err := s.db.QueryRow(func() string {
						if s.dialect == Postgres {
							return "SELECT token_hash FROM api_tokens WHERE token_hash = $1"
						}
						return "SELECT token_hash FROM api_tokens WHERE token_hash = ?"
					}(), tok.Hash).Scan(&stored); err != nil || stored == tok.Raw {
						t.Fatalf("raw token stored or missing: %v", err)
					}
					return tok
				}

				// missing
				if _, err := g.Authenticate(bearer("")); !errors.Is(err, domain.ErrUnauthenticated) {
					t.Fatalf("missing: %v", err)
				}
				// invalid
				if _, err := g.Authenticate(bearer("fgk_" + strings.Repeat("0", 64))); !errors.Is(err, domain.ErrInvalidCredentials) {
					t.Fatalf("invalid: %v", err)
				}

				// valid, read only, explicit dataset
				read := issue("records.read,dataset:app", "", nil)
				p, err := g.Authenticate(bearer(read.Raw))
				if err != nil || p == nil {
					t.Fatalf("valid: %v", err)
				}
				if !domain.CanOn(p, "app", domain.CapRecordsRead) || domain.CanOn(p, "other", domain.CapRecordsRead) {
					t.Fatal("dataset scope not enforced")
				}
				if domain.CanOn(p, "app", domain.CapRecordsWrite) || domain.CanOn(p, "app", domain.CapPIIRead) || p.Has(domain.CapPIIRead) {
					t.Fatal("read token got write or pii")
				}
				if domain.PrincipalTenant(p) != "acme" {
					t.Fatalf("tenant = %q", domain.PrincipalTenant(p))
				}

				// empty scopes: default records.read, no pii, all datasets
				empty := issue("", "", nil)
				p, err = g.Authenticate(bearer(empty.Raw))
				if err != nil || !domain.CanOn(p, "other", domain.CapRecordsRead) || p.Has(domain.CapPIIRead) || domain.CanOn(p, "app", domain.CapRecordsWrite) {
					t.Fatalf("default scopes: %v", err)
				}

				// pii only explicit; JSON array form as core stores scopes
				pii := issue(`["records.read","pii.read"]`, "", nil)
				p, err = g.Authenticate(bearer(pii.Raw))
				if err != nil || !domain.CanOn(p, "app", domain.CapPIIRead) {
					t.Fatalf("explicit pii: %v", err)
				}

				// write
				w := issue("records.read,records.write", "", nil)
				p, _ = g.Authenticate(bearer(w.Raw))
				if !domain.CanOn(p, "app", domain.CapRecordsWrite) || p.Has(domain.CapPIIRead) {
					t.Fatal("write scopes")
				}

				// modules.call without write
				m := issue("modules.call,dataset:app", "", nil)
				p, _ = g.Authenticate(bearer(m.Raw))
				if !domain.CanOn(p, "app", domain.CapActionsExecute) || domain.CanOn(p, "other", domain.CapActionsExecute) || domain.CanOn(p, "app", domain.CapRecordsWrite) {
					t.Fatal("modules.call scopes")
				}

				// expired
				exp := issue("records.read", time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05Z"), nil)
				if _, err := g.Authenticate(bearer(exp.Raw)); !errors.Is(err, domain.ErrInvalidCredentials) {
					t.Fatalf("expired: %v", err)
				}
				future := issue("records.read", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), nil)
				if _, err := g.Authenticate(bearer(future.Raw)); err != nil {
					t.Fatalf("unexpired: %v", err)
				}

				// revoked only in proposed schema
				if proposed {
					rev := issue("records.read", "", map[string]string{"revoked_at": "2027-01-01T00:00:00Z"})
					if _, err := g.Authenticate(bearer(rev.Raw)); !errors.Is(err, domain.ErrInvalidCredentials) {
						t.Fatalf("revoked: %v", err)
					}
				}

				// last_used_at touched
				var last sql.NullString
				q := "SELECT last_used_at FROM api_tokens WHERE token_hash = ?"
				if s.dialect == Postgres {
					q = "SELECT last_used_at FROM api_tokens WHERE token_hash = $1"
				}
				if err := s.db.QueryRow(q, read.Hash).Scan(&last); err != nil || !last.Valid {
					t.Fatalf("last_used_at not set: %v", err)
				}
			})
		}
	}
}

func TestTokenGuardHTTPIntegration(t *testing.T) {
	for _, s := range stores(t) {
		t.Run(s.name, func(t *testing.T) {
			st := memory.NewStore()
			t.Cleanup(func() { st.Close() })
			svc := service.NewCoreService(st, st, st, st, st)
			ctx := context.Background()
			admin := domain.OfflinePrincipal{}
			model := json.RawMessage(`{"$schema":"urn:smarty-cab:entity:3","version":3,"name":"app","collections":[{"name":"items","fields":[{"name":"t","type":"string"}]}]}`)
			for _, ds := range []string{"app", "other"} {
				if _, err := svc.CreateDataset(ctx, admin, domain.Dataset{ID: ds, Name: ds, EntityModel: model}); err != nil {
					t.Fatal(err)
				}
			}
			g := NewTokenGuard(s.db, s.dialect, nil, TokenGuardOptions{})
			h := httpapi.NewHandler(svc, httpapi.Config{BearerToken: "static-should-not-work"}, httpapi.WithAuthenticator(g))

			read, _ := IssueToken()
			insertToken(t, s, read.Hash, "records.read,dataset:app", "", nil)
			write, _ := IssueToken()
			insertToken(t, s, write.Hash, "records.read,records.write,dataset:app", "", nil)

			call := func(method, path, token, body string) int {
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec.Code
			}
			items := func(ds string) string { return "/api/v1/datasets/" + ds + "/collections/items/records" }
			check := func(what string, got, want int) {
				if got != want {
					t.Errorf("%s: status %d, want %d", what, got, want)
				}
			}
			check("missing", call("GET", items("app"), "", ""), 401)
			check("invalid", call("GET", items("app"), "fgk_"+strings.Repeat("1", 64), ""), 401)
			check("static token replaced", call("GET", items("app"), "static-should-not-work", ""), 401)
			check("read own dataset", call("GET", items("app"), read.Raw, ""), 200)
			check("read foreign dataset", call("GET", items("other"), read.Raw, ""), 403)
			check("read token writes", call("POST", items("app"), read.Raw, `{"data":{"t":"x"}}`), 403)
			check("write token writes", call("POST", items("app"), write.Raw, `{"data":{"t":"x"}}`), 201)
		})
	}
}
