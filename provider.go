package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	lgauth "go.laravel.com/auth"
)

// ErrTwoFactorNotStored is returned by [Users.UpdateTwoFactor]: the Entity v3
// users table has no two_factor column, so two-factor credentials cannot be
// persisted. Where they live is a decision for smarty-cab/entity.
var ErrTwoFactorNotStored = errors.New("auth: two-factor credentials are not stored: the Entity v3 users table has no two_factor column")

// ErrEmailVerificationNotStored is returned by [Users.MarkEmailAsVerified]:
// the Entity v3 users table has no email_verified_at column.
var ErrEmailVerificationNotStored = errors.New("auth: email verification is not stored: the Entity v3 users table has no email_verified_at column")

// Dialect selects placeholder syntax.
type Dialect int

const (
	// SQLite uses ? placeholders.
	SQLite Dialect = iota
	// Postgres uses $1, $2, ... placeholders.
	Postgres
)

// Users implements [lgauth.Users], [lgauth.EmailVerifier] and
// [lgauth.TwoFactorUpdater] for [User] over the Entity v3 system table users,
// through database/sql. It does not use lgauth.ModelUsers, which writes the
// password column instead of password_hash.
//
// Register it with laravel.Users[auth.User](users) in laravel.Options.Users.
type Users struct {
	db      *sql.DB
	dialect Dialect
	// TenantOf optionally resolves the tenant of a loaded user. The users
	// table has no tenant column.
	TenantOf func(ctx context.Context, u *User) (string, error)
}

var (
	_ lgauth.Users[User]            = (*Users)(nil)
	_ lgauth.EmailVerifier[User]    = (*Users)(nil)
	_ lgauth.TwoFactorUpdater[User] = (*Users)(nil)
)

// NewUsers returns a provider reading db.
func NewUsers(db *sql.DB, dialect Dialect) *Users {
	return &Users{db: db, dialect: dialect}
}

const userColumns = "id, email, name, role, provider, external_id, password_hash, remember_token, created_at, updated_at"

func (p *Users) bind(query string) string {
	if p.dialect != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (p *Users) one(ctx context.Context, where string, args ...any) (*User, error) {
	row := p.db.QueryRowContext(ctx, p.bind("SELECT "+userColumns+" FROM users WHERE "+where+" LIMIT 1"), args...)
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Provider, &u.ExternalID, &u.PasswordHash, &u.RememberToken, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.TenantOf != nil {
		if u.TenantID, err = p.TenantOf(ctx, &u); err != nil {
			return nil, err
		}
	}
	return &u, nil
}

// Find returns the user with ULID id, or nil, nil.
func (p *Users) Find(ctx context.Context, id string) (*User, error) {
	return p.one(ctx, "id = ?", id)
}

// FindForLogin returns the user whose email equals login or, failing that,
// whose name equals login. The name match lets the dev seed user sign in as
// "admin". Email wins when both match different rows.
func (p *Users) FindForLogin(ctx context.Context, login string) (*User, error) {
	u, err := p.one(ctx, "email = ?", login)
	if err != nil || u != nil {
		return u, err
	}
	return p.one(ctx, "name = ?", login)
}

// FindByEmail returns the user with the given email, or nil, nil.
func (p *Users) FindByEmail(ctx context.Context, email string) (*User, error) {
	return p.one(ctx, "email = ?", email)
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// UpdatePassword stores hash in password_hash and updates user.
func (p *Users) UpdatePassword(ctx context.Context, user *User, hash string) error {
	_, err := p.db.ExecContext(ctx, p.bind("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"), hash, now(), user.ID)
	if err != nil {
		return err
	}
	h := hash
	user.PasswordHash = &h
	return nil
}

// HashRememberToken returns the lowercase hex SHA-256 of a remember token.
func HashRememberToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// UpdateRememberToken stores the hex SHA-256 of token in remember_token, never
// the raw token, only while the stored hash still equals the one loaded into
// user, like lgauth.ModelUsers, so a stale request cannot overwrite a newer
// token. It does not touch updated_at. An empty token clears the column.
//
// Laravel Go v0.7.0 compares the cookie token with AuthRememberToken() as raw
// strings (auth/guard.go rememberedBy), so routes must run [RememberHash]
// before auth.Session: it replaces the incoming cookie token with its hash.
func (p *Users) UpdateRememberToken(ctx context.Context, user *User, token string) error {
	var stored any
	if token != "" {
		stored = HashRememberToken(token)
	}
	var (
		res sql.Result
		err error
	)
	if old := user.AuthRememberToken(); old == "" {
		res, err = p.db.ExecContext(ctx, p.bind("UPDATE users SET remember_token = ? WHERE id = ? AND remember_token IS NULL"), stored, user.ID)
	} else {
		res, err = p.db.ExecContext(ctx, p.bind("UPDATE users SET remember_token = ? WHERE id = ? AND remember_token = ?"), stored, user.ID, old)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 1 {
		if token == "" {
			user.RememberToken = nil
		} else {
			t := stored.(string)
			user.RememberToken = &t
		}
	}
	return nil
}

// MarkEmailAsVerified reports [ErrEmailVerificationNotStored].
func (p *Users) MarkEmailAsVerified(context.Context, *User) error {
	return ErrEmailVerificationNotStored
}

// UpdateTwoFactor reports [ErrTwoFactorNotStored]. It never reports success,
// so two-factor authentication cannot appear enabled without being stored.
func (p *Users) UpdateTwoFactor(context.Context, *User, lgauth.TwoFactorUpdate) (*User, error) {
	return nil, fmt.Errorf("%w", ErrTwoFactorNotStored)
}
