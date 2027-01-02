package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fastygo/server/pkg/domain"
	"github.com/fastygo/server/pkg/httpapi"
)

// TokenPrefix starts every token issued by [IssueToken]. It is not used for lookup.
const TokenPrefix = "fgk_"

// DisplayPrefixLen is the number of token characters shown after TokenPrefix in the UI.
const DisplayPrefixLen = 8

// Scope names stored in api_tokens.scopes, the same names fastygo/core accepts
// for MCP keys (panel/mcp_keys.go validMCPScopes).
const (
	ScopeRecordsRead  = "records.read"
	ScopeRecordsWrite = "records.write"
	ScopeModulesCall  = "modules.call"
	ScopePIIRead      = "pii.read"
	// ScopeDatasetPrefix limits a token to one dataset: "dataset:<id>".
	// fastygo/core has no per-key dataset scope; this syntax is specific to
	// fastygo/auth and maps to domain.ScopedPrincipal grants.
	ScopeDatasetPrefix = "dataset:"
)

// DefaultTokenScopes are used when api_tokens.scopes is empty, as key creation
// in fastygo/core does (records.read). pii.read is never a default.
var DefaultTokenScopes = []string{ScopeRecordsRead}

// IssuedToken is the result of [IssueToken]. Raw is shown once and never stored.
type IssuedToken struct {
	Raw string
	// Hash is the lowercase hex SHA-256 of Raw, stored in api_tokens.token_hash.
	Hash string
	// DisplayPrefix is "fgk_" plus the first 8 characters of the secret, for UI lists only.
	DisplayPrefix string
}

// HashAPIToken returns the lowercase hex SHA-256 of the whole raw token.
func HashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// DisplayPrefix returns the UI prefix of a raw token: "fgk_" plus 8 characters.
func DisplayPrefix(raw string) string {
	body := strings.TrimPrefix(raw, TokenPrefix)
	if len(body) > DisplayPrefixLen {
		body = body[:DisplayPrefixLen]
	}
	return TokenPrefix + body
}

// IssueToken creates a 256-bit token "fgk_" + 64 lowercase hex characters.
// It stores nothing: the caller writes Hash into api_tokens.token_hash.
func IssueToken() (IssuedToken, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return IssuedToken{}, err
	}
	raw := TokenPrefix + hex.EncodeToString(b[:])
	return IssuedToken{Raw: raw, Hash: HashAPIToken(raw), DisplayPrefix: DisplayPrefix(raw)}, nil
}

// TokenRecord is the api_tokens row a guard loaded, without the hash.
type TokenRecord struct {
	ID         string
	Name       string
	UserID     string
	Scopes     []string
	ExpiresAt  string
	LastUsedAt string
	CreatedAt  string
	TenantID   string
	RevokedAt  string
}

// TokenGuardOptions configures [TokenGuard].
type TokenGuardOptions struct {
	// TenantOf resolves the tenant of a token. Used when TenantColumn is false.
	// The hook may load the token's user, as Users.TenantOf does.
	TenantOf func(ctx context.Context, tok TokenRecord) (string, error)
	// TenantColumn reads api_tokens.tenant_id. The column does not exist in the
	// current starter schema; see the ADR proposal.
	TenantColumn bool
	// RevokedColumn reads api_tokens.revoked_at and rejects tokens where it is
	// not NULL. The column does not exist in the current starter schema.
	RevokedColumn bool
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
	// WriteGate optionally admits every write of this guard: creating,
	// revoking and deleting tokens. The best-effort last_used_at update also
	// enters the gate, but waits at most [LastUsedUpdateTimeout] and is
	// skipped when the gate does not admit it. Nil means no gate.
	WriteGate WriteGate
}

// TokenGuard authenticates Authorization: Bearer tokens against api_tokens.
// It implements httpapi.Authenticator.
type TokenGuard struct {
	db      *sql.DB
	dialect Dialect
	users   *Users
	opts    TokenGuardOptions
}

var _ httpapi.Authenticator = (*TokenGuard)(nil)

// NewTokenGuard returns a guard reading api_tokens from db. users may be nil;
// it is passed for hosts whose TenantOf hook loads the token owner.
func NewTokenGuard(db *sql.DB, dialect Dialect, users *Users, opts TokenGuardOptions) *TokenGuard {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &TokenGuard{db: db, dialect: dialect, users: users, opts: opts}
}

// Users returns the user provider given to NewTokenGuard.
func (g *TokenGuard) Users() *Users { return g.users }

func (g *TokenGuard) bind(q string) string {
	if g.dialect != Postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, c := range q {
		if c == '?' {
			n++
			b.WriteString(fmt.Sprintf("$%d", n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

func bearerToken(r *http.Request) (string, bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return "", false
	}
	t := strings.TrimSpace(h[7:])
	return t, t != ""
}

// ParseScopes splits api_tokens.scopes: a JSON array or a comma-separated list
// (the laravel-starter format). An empty value gives DefaultTokenScopes.
func ParseScopes(s string) []string {
	s = strings.TrimSpace(s)
	var out []string
	if strings.HasPrefix(s, "[") {
		_ = json.Unmarshal([]byte(s), &out)
	} else {
		for _, p := range strings.Split(s, ",") {
			out = append(out, p)
		}
	}
	clean := out[:0]
	for _, p := range out {
		if p = strings.TrimSpace(p); p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return append([]string(nil), DefaultTokenScopes...)
	}
	return clean
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Authenticate implements httpapi.Authenticator. It reads only the
// Authorization header, never the body.
func (g *TokenGuard) Authenticate(r *http.Request) (domain.Principal, error) {
	raw, ok := bearerToken(r)
	if !ok {
		return nil, domain.ErrUnauthenticated
	}
	ctx := r.Context()
	hash := HashAPIToken(raw)

	cols := "id, name, token_hash, scopes, user_id, expires_at"
	if g.opts.TenantColumn {
		cols += ", tenant_id"
	}
	if g.opts.RevokedColumn {
		cols += ", revoked_at"
	}
	row := g.db.QueryRowContext(ctx, g.bind("SELECT "+cols+" FROM api_tokens WHERE token_hash = ?"), hash)
	var (
		rec     TokenRecord
		stored  string
		scopes  string
		userID  sql.NullString
		expires sql.NullString
		tenant  sql.NullString
		revoked sql.NullString
	)
	dest := []any{&rec.ID, &rec.Name, &stored, &scopes, &userID, &expires}
	if g.opts.TenantColumn {
		dest = append(dest, &tenant)
	}
	if g.opts.RevokedColumn {
		dest = append(dest, &revoked)
	}
	if err := row.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_ = subtle.ConstantTimeCompare([]byte(hash), []byte(HashAPIToken("")))
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(stored)) != 1 {
		return nil, domain.ErrInvalidCredentials
	}
	rec.UserID, rec.ExpiresAt, rec.TenantID, rec.RevokedAt = userID.String, expires.String, tenant.String, revoked.String
	if g.opts.RevokedColumn && rec.RevokedAt != "" {
		return nil, domain.ErrInvalidCredentials
	}
	if rec.ExpiresAt != "" {
		exp, ok := parseTime(rec.ExpiresAt)
		if !ok || !g.opts.Now().UTC().Before(exp) {
			return nil, domain.ErrInvalidCredentials
		}
	}
	rec.Scopes = ParseScopes(scopes)

	tenantID := rec.TenantID
	if !g.opts.TenantColumn && g.opts.TenantOf != nil {
		var err error
		if tenantID, err = g.opts.TenantOf(ctx, rec); err != nil {
			return nil, err
		}
	}

	p, err := PrincipalForScopes(rec.ID, rec.Scopes)
	if err != nil {
		return nil, err
	}
	g.touchLastUsed(ctx, rec.ID, g.opts.Now().UTC().Format(time.RFC3339Nano))
	return domain.WithTenant(p, tenantID), nil
}

// PrincipalForScopes maps token scopes to a principal whose ID is the token ID.
//
//   - records.read: schema.read, records.read
//   - records.write: adds records.write, actions.execute, mutation.intake
//   - modules.call: actions.execute (core lets modules.call or records.write call modules)
//   - pii.read: pii.read, only when listed explicitly
//   - dataset:<id>: limits the grants to that dataset; without it the grants cover every dataset
//
// Unknown scopes grant nothing.
func PrincipalForScopes(id string, scopes []string) (domain.Principal, error) {
	has := func(s string) bool {
		for _, x := range scopes {
			if x == s {
				return true
			}
		}
		return false
	}
	var datasets []string
	for _, s := range scopes {
		if d, ok := strings.CutPrefix(s, ScopeDatasetPrefix); ok && d != "" {
			datasets = append(datasets, d)
		}
	}
	if len(datasets) == 0 {
		datasets = []string{domain.AllDatasets}
	}
	role := domain.RoleRead
	if has(ScopeRecordsWrite) {
		role = domain.RoleWrite
	}
	var grants []domain.Grant
	for _, d := range datasets {
		if has(ScopeRecordsRead) || has(ScopeRecordsWrite) {
			grants = append(grants, domain.Grant{Dataset: d, Role: role, PII: has(ScopePIIRead)})
		}
	}
	p, err := domain.NewScopedPrincipal(id, grants...)
	if err != nil {
		return nil, err
	}
	if has(ScopeModulesCall) && !has(ScopeRecordsWrite) {
		return modulePrincipal{ScopedPrincipal: p, datasets: datasets}, nil
	}
	return p, nil
}

// modulePrincipal adds actions.execute for modules.call on top of a scoped principal.
type modulePrincipal struct {
	domain.ScopedPrincipal

	datasets []string
}

func (m modulePrincipal) inDataset(datasetID string) bool {
	for _, d := range m.datasets {
		if d == domain.AllDatasets || d == datasetID {
			return true
		}
	}
	return false
}

func (m modulePrincipal) Has(cap domain.Capability) bool {
	return cap == domain.CapActionsExecute || m.ScopedPrincipal.Has(cap)
}

func (m modulePrincipal) HasOn(datasetID string, cap domain.Capability) bool {
	if cap == domain.CapActionsExecute && m.inDataset(datasetID) {
		return true
	}
	return m.ScopedPrincipal.HasOn(datasetID, cap)
}

// ErrTokenNotFound is returned when a token ID does not exist or was already revoked.
var ErrTokenNotFound = errors.New("auth: token not found")

// AuthenticateRecord authenticates the bearer token and also returns the loaded TokenRecord.
func (g *TokenGuard) AuthenticateRecord(r *http.Request) (domain.Principal, TokenRecord, error) {
	raw, ok := bearerToken(r)
	if !ok {
		return nil, TokenRecord{}, domain.ErrUnauthenticated
	}
	ctx := r.Context()
	hash := HashAPIToken(raw)

	cols := "id, name, token_hash, scopes, user_id, expires_at, last_used_at, created_at"
	if g.opts.TenantColumn {
		cols += ", tenant_id"
	}
	if g.opts.RevokedColumn {
		cols += ", revoked_at"
	}
	row := g.db.QueryRowContext(ctx, g.bind("SELECT "+cols+" FROM api_tokens WHERE token_hash = ?"), hash)
	var (
		rec      TokenRecord
		stored   string
		scopes   string
		userID   sql.NullString
		expires  sql.NullString
		lastUsed sql.NullString
		created  sql.NullString
		tenant   sql.NullString
		revoked  sql.NullString
	)
	dest := []any{&rec.ID, &rec.Name, &stored, &scopes, &userID, &expires, &lastUsed, &created}
	if g.opts.TenantColumn {
		dest = append(dest, &tenant)
	}
	if g.opts.RevokedColumn {
		dest = append(dest, &revoked)
	}
	if err := row.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_ = subtle.ConstantTimeCompare([]byte(hash), []byte(HashAPIToken("")))
			return nil, TokenRecord{}, domain.ErrInvalidCredentials
		}
		return nil, TokenRecord{}, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(stored)) != 1 {
		return nil, TokenRecord{}, domain.ErrInvalidCredentials
	}
	rec.UserID = userID.String
	rec.ExpiresAt = expires.String
	rec.LastUsedAt = lastUsed.String
	rec.CreatedAt = created.String
	rec.TenantID = tenant.String
	rec.RevokedAt = revoked.String
	if g.opts.RevokedColumn && rec.RevokedAt != "" {
		return nil, TokenRecord{}, domain.ErrInvalidCredentials
	}
	if rec.ExpiresAt != "" {
		exp, ok := parseTime(rec.ExpiresAt)
		if !ok || !g.opts.Now().UTC().Before(exp) {
			return nil, TokenRecord{}, domain.ErrInvalidCredentials
		}
	}
	rec.Scopes = ParseScopes(scopes)

	tenantID := rec.TenantID
	if !g.opts.TenantColumn && g.opts.TenantOf != nil {
		var err error
		if tenantID, err = g.opts.TenantOf(ctx, rec); err != nil {
			return nil, TokenRecord{}, err
		}
	}
	rec.TenantID = tenantID

	p, err := PrincipalForScopes(rec.ID, rec.Scopes)
	if err != nil {
		return nil, TokenRecord{}, err
	}
	nowStr := g.opts.Now().UTC().Format(time.RFC3339Nano)
	g.touchLastUsed(ctx, rec.ID, nowStr)
	rec.LastUsedAt = nowStr
	return domain.WithTenant(p, tenantID), rec, nil
}

// CreateToken issues a new API token and inserts it into api_tokens.
// Requires api_tokens.tenant_id and api_tokens.revoked_at columns when TenantColumn is enabled.
func (g *TokenGuard) CreateToken(ctx context.Context, tenantID, userID, name string, scopes []string, expiresAt time.Time) (TokenRecord, IssuedToken, error) {
	issued, err := IssueToken()
	if err != nil {
		return TokenRecord{}, IssuedToken{}, err
	}
	if len(scopes) == 0 {
		scopes = append([]string(nil), DefaultTokenScopes...)
	}
	scJSON, err := json.Marshal(scopes)
	if err != nil {
		return TokenRecord{}, IssuedToken{}, err
	}
	id := NewULID()
	created := g.opts.Now().UTC().Format(time.RFC3339Nano)
	var expStr any
	var expOut string
	if !expiresAt.IsZero() {
		expOut = expiresAt.UTC().Format(time.RFC3339Nano)
		expStr = expOut
	}
	var uid any
	if userID != "" {
		uid = userID
	}
	if g.opts.TenantColumn {
		var tid any
		if tenantID != "" {
			tid = tenantID
		}
		_, err = g.execWrite(ctx, g.bind(`INSERT INTO api_tokens (id, name, token_hash, scopes, user_id, tenant_id, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`), id, name, issued.Hash, string(scJSON), uid, tid, expStr, created)
	} else {
		_, err = g.execWrite(ctx, g.bind(`INSERT INTO api_tokens (id, name, token_hash, scopes, user_id, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`), id, name, issued.Hash, string(scJSON), uid, expStr, created)
	}
	if err != nil {
		return TokenRecord{}, IssuedToken{}, err
	}
	rec := TokenRecord{
		ID:        id,
		Name:      name,
		UserID:    userID,
		Scopes:    append([]string(nil), scopes...),
		ExpiresAt: expOut,
		CreatedAt: created,
		TenantID:  tenantID,
	}
	return rec, issued, nil
}

// ListTokens returns all tokens for tenantID (or all tokens when TenantColumn is false), newest first.
func (g *TokenGuard) ListTokens(ctx context.Context, tenantID string) ([]TokenRecord, error) {
	cols := "id, name, scopes, user_id, expires_at, last_used_at, created_at"
	if g.opts.TenantColumn {
		cols += ", tenant_id"
	}
	if g.opts.RevokedColumn {
		cols += ", revoked_at"
	}
	query := "SELECT " + cols + " FROM api_tokens"
	var args []any
	if g.opts.TenantColumn {
		if tenantID == "" {
			query += " WHERE (tenant_id IS NULL OR tenant_id = '')"
		} else {
			query += " WHERE tenant_id = ?"
			args = append(args, tenantID)
		}
	}
	query += " ORDER BY created_at DESC, id DESC"
	rows, err := g.db.QueryContext(ctx, g.bind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenRecord{}
	for rows.Next() {
		var (
			rec      TokenRecord
			scopes   string
			userID   sql.NullString
			expires  sql.NullString
			lastUsed sql.NullString
			created  sql.NullString
			tenant   sql.NullString
			revoked  sql.NullString
		)
		dest := []any{&rec.ID, &rec.Name, &scopes, &userID, &expires, &lastUsed, &created}
		if g.opts.TenantColumn {
			dest = append(dest, &tenant)
		}
		if g.opts.RevokedColumn {
			dest = append(dest, &revoked)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		rec.UserID = userID.String
		rec.ExpiresAt = expires.String
		rec.LastUsedAt = lastUsed.String
		rec.CreatedAt = created.String
		rec.TenantID = tenant.String
		rec.RevokedAt = revoked.String
		rec.Scopes = ParseScopes(scopes)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RevokeToken marks a token revoked (when RevokedColumn is true) or deletes it.
func (g *TokenGuard) RevokeToken(ctx context.Context, tenantID, id string) error {
	var res sql.Result
	var err error
	if g.opts.RevokedColumn {
		revAt := g.opts.Now().UTC().Format(time.RFC3339Nano)
		if g.opts.TenantColumn {
			if tenantID == "" {
				res, err = g.execWrite(ctx, g.bind("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND (tenant_id IS NULL OR tenant_id = '') AND revoked_at IS NULL"), revAt, id)
			} else {
				res, err = g.execWrite(ctx, g.bind("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL"), revAt, id, tenantID)
			}
		} else {
			res, err = g.execWrite(ctx, g.bind("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL"), revAt, id)
		}
	} else {
		if g.opts.TenantColumn {
			res, err = g.execWrite(ctx, g.bind("DELETE FROM api_tokens WHERE id = ? AND tenant_id = ?"), id, tenantID)
		} else {
			res, err = g.execWrite(ctx, g.bind("DELETE FROM api_tokens WHERE id = ?"), id)
		}
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTokenNotFound
	}
	return nil
}
