package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "github.com/fastygo/auth"
	"github.com/fastygo/server/pkg/domain"
	"github.com/fastygo/server/pkg/httpapi"
	"github.com/fastygo/server/pkg/mcp"
	"github.com/fastygo/server/pkg/service"
	"github.com/fastygo/server/pkg/store/memory"
)

func TestTokenGuardWithMCPAuthenticator(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			raw := prepare(t, tg)
			ctx := context.Background()
			guard := auth.NewTokenGuard(raw, tg.dialect, auth.NewUsers(raw, tg.dialect), auth.TokenGuardOptions{
				TenantColumn:  true,
				RevokedColumn: true,
			})

			rec, issued, err := guard.CreateToken(ctx, "acme", "u1", "claude-bot", []string{auth.ScopeRecordsRead}, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatalf("CreateToken: %v", err)
			}
			list, err := guard.ListTokens(ctx, "acme")
			if err != nil || len(list) != 1 || list[0].ID != rec.ID {
				t.Fatalf("ListTokens = %+v, %v", list, err)
			}

			mem := memory.NewStore()
			svc := service.NewCoreService(mem, mem, mem, mem, mem)
			h := mcp.NewHandler(svc, httpapi.PrincipalFunc(guard), mcp.WithAuthenticator(guard))

			callInit := func(token string) *httptest.ResponseRecorder {
				body := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
				req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				rw := httptest.NewRecorder()
				h.ServeHTTP(rw, req)
				return rw
			}

			// Missing token -> 401
			if rw := callInit(""); rw.Code != http.StatusUnauthorized {
				t.Fatalf("no token: status = %d, body = %s", rw.Code, rw.Body.String())
			}
			// Valid token -> 200 JSON-RPC result
			rw := callInit(issued.Raw)
			if rw.Code != http.StatusOK {
				t.Fatalf("valid token: status = %d, body = %s", rw.Code, rw.Body.String())
			}
			var rpcResp map[string]any
			if err := json.Unmarshal(rw.Body.Bytes(), &rpcResp); err != nil || rpcResp["result"] == nil {
				t.Fatalf("unexpected MCP response: %s (%v)", rw.Body.String(), err)
			}

			// AuthenticateRecord returns tenant and scopes without pii.read
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+issued.Raw)
			p, loaded, err := guard.AuthenticateRecord(req)
			if err != nil || loaded.TenantID != "acme" || domain.PrincipalTenant(p) != "acme" || p.Has(domain.CapPIIRead) {
				t.Fatalf("AuthenticateRecord = %+v, %+v, %v", p, loaded, err)
			}

			// Revoke token -> 401
			if err := guard.RevokeToken(ctx, "acme", rec.ID); err != nil {
				t.Fatalf("RevokeToken: %v", err)
			}
			if rw := callInit(issued.Raw); rw.Code != http.StatusUnauthorized {
				t.Fatalf("revoked token: status = %d, body = %s", rw.Code, rw.Body.String())
			}
		})
	}
}
