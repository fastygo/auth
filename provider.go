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
	"go.laravel.com/crypt"
	"go.laravel.com/hash"
)

// ErrTwoFactorNotStored is kept for A1 API compatibility.
var ErrTwoFactorNotStored = errors.New("auth: two-factor credentials are not stored: the Entity v3 users table has no two_factor column")

// ErrEmailVerificationNotStored is kept for A1 API compatibility.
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
	// Encrypter optionally supplies the crypt.Encrypter used for users.two_factor.
	// When nil, crypt.From(ctx) is used.
	Encrypter *crypt.Encrypter
	// PasswordConfirmationWithin is how long a password confirmation allows
	// linking and unlinking social identities, corresponding to
	// passwordConfirmation.withinMinutes. Zero uses the default three hours.
	PasswordConfirmationWithin time.Duration
	// LoginIdentifier controls how FindForLogin looks up a user: "emailOrName"
	// (the default, when empty) matches email first and then name; "email"
	// matches only email.
	LoginIdentifier string
	// TenantOf optionally resolves the tenant of a loaded user. The users
	// table has no tenant column.
	TenantOf func(ctx context.Context, u *User) (string, error)
	// WriteGate optionally admits every write of this provider, including
	// social login, linking, unlinking and the dev seed. Nil means no gate.
	// Set it before the provider is used concurrently. See [WriteGate].
	WriteGate WriteGate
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

const userColumns = "id, email, name, role, provider, external_id, password_hash, remember_token, email_verified_at, two_factor, created_at, updated_at"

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

func (p *Users) encrypter(ctx context.Context) (*crypt.Encrypter, error) {
	if p.Encrypter != nil {
		return p.Encrypter, nil
	}
	return crypt.From(ctx)
}

func (p *Users) scanUser(ctx context.Context, scanner interface{ Scan(...any) error }) (*User, error) {
	var u User
	var tfRaw sql.NullString
	err := scanner.Scan(
		&u.ID, &u.Email, &u.Name, &u.Role, &u.Provider, &u.ExternalID,
		&u.PasswordHash, &u.RememberToken, &u.EmailVerifiedAt, &tfRaw,
		&u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if tfRaw.Valid && tfRaw.String != "" {
		raw := tfRaw.String
		u.twoFactorRaw = &raw
		enc, err := p.encrypter(ctx)
		if err != nil {
			return nil, fmt.Errorf("auth: decrypt two_factor: %w", err)
		}
		var dec crypt.Encrypted[lgauth.TwoFactorCredentials]
		if err := dec.Decrypt(enc, raw); err != nil {
			return nil, fmt.Errorf("auth: decrypt two_factor: %w", err)
		}
		u.TwoFactor = &dec
	}
	if p.TenantOf != nil {
		if u.TenantID, err = p.TenantOf(ctx, &u); err != nil {
			return nil, err
		}
	}
	return &u, nil
}

func (p *Users) one(ctx context.Context, where string, args ...any) (*User, error) {
	row := p.db.QueryRowContext(ctx, p.bind("SELECT "+userColumns+" FROM users WHERE "+where+" LIMIT 1"), args...)
	return p.scanUser(ctx, row)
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
	identifier := p.LoginIdentifier
	if override, ok := ctx.Value(loginIdentifierKey{}).(string); ok {
		identifier = override
	}
	if identifier == "email" {
		return nil, nil
	}
	return p.one(ctx, "name = ?", login)
}

// FindByEmail returns the user with the given email, or nil, nil.
func (p *Users) FindByEmail(ctx context.Context, email string) (*User, error) {
	return p.one(ctx, "email = ?", email)
}

// ListUsers returns all users ordered by email.
func (p *Users) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := p.db.QueryContext(ctx, p.bind("SELECT "+userColumns+" FROM users ORDER BY email"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := p.scanUser(ctx, rows)
		if err != nil {
			return nil, err
		}
		if u != nil {
			out = append(out, *u)
		}
	}
	return out, rows.Err()
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// CreateUser inserts a new local user with a hashed password.
func (p *Users) CreateUser(ctx context.Context, email, name, role, password string) (*User, error) {
	email = strings.TrimSpace(email)
	name = strings.TrimSpace(name)
	role = strings.TrimSpace(role)
	if email == "" {
		return nil, errors.New("auth: email is required")
	}
	if role == "" {
		role = "editor"
	}
	if name == "" {
		name = email
	}
	var hashed *string
	if password != "" {
		h, err := hash.Hasher{}.Make(password)
		if err != nil {
			return nil, err
		}
		hashed = &h
	}
	id := NewULID()
	ts := now()
	_, err := p.execWrite(ctx, p.bind(`INSERT INTO users (id, email, name, role, provider, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'local', ?, ?, ?)`), id, email, name, role, hashed, ts, ts)
	if err != nil {
		return nil, err
	}
	return p.Find(ctx, id)
}

// UpsertUser creates a local user or updates name, role, and (when non-empty)
// password for an existing user matching email.
func (p *Users) UpsertUser(ctx context.Context, email, name, role, password string) (*User, error) {
	email = strings.TrimSpace(email)
	existing, err := p.FindByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return p.CreateUser(ctx, email, name, role, password)
	}
	if name == "" {
		name = existing.Name
	}
	if role == "" {
		role = existing.Role
	}
	ts := now()
	if password != "" {
		h, err := hash.Hasher{}.Make(password)
		if err != nil {
			return nil, err
		}
		_, err = p.execWrite(ctx, p.bind("UPDATE users SET name = ?, role = ?, password_hash = ?, updated_at = ? WHERE id = ?"),
			name, role, h, ts, existing.ID)
		if err != nil {
			return nil, err
		}
	} else {
		_, err = p.execWrite(ctx, p.bind("UPDATE users SET name = ?, role = ?, updated_at = ? WHERE id = ?"),
			name, role, ts, existing.ID)
		if err != nil {
			return nil, err
		}
	}
	return p.Find(ctx, existing.ID)
}

// UpdatePassword stores hash in password_hash and updates user.
func (p *Users) UpdatePassword(ctx context.Context, user *User, hashed string) error {
	ts := now()
	_, err := p.execWrite(ctx, p.bind("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"), hashed, ts, user.ID)
	if err != nil {
		return err
	}
	user.PasswordHash = &hashed
	user.UpdatedAt = ts
	return nil
}

// UpdateEmail updates the user's email address and clears email_verified_at.
func (p *Users) UpdateEmail(ctx context.Context, user *User, email string) error {
	email = strings.TrimSpace(email)
	if email == "" {
		return errors.New("auth: email is required")
	}
	ts := now()
	_, err := p.execWrite(ctx, p.bind("UPDATE users SET email = ?, email_verified_at = NULL, updated_at = ? WHERE id = ?"), email, ts, user.ID)
	if err != nil {
		return err
	}
	user.Email = email
	user.EmailVerifiedAt = nil
	user.UpdatedAt = ts
	return nil
}

// UpdateRememberToken stores the hex SHA-256 of token in remember_token
// conditionally on the previous stored value, without touching updated_at.
func (p *Users) UpdateRememberToken(ctx context.Context, user *User, token string) error {
	stored := HashRememberToken(token)
	var err error
	if old := user.AuthRememberToken(); old == "" {
		_, err = p.execWrite(ctx, p.bind("UPDATE users SET remember_token = ? WHERE id = ? AND (remember_token IS NULL OR remember_token = '')"), stored, user.ID)
	} else {
		_, err = p.execWrite(ctx, p.bind("UPDATE users SET remember_token = ? WHERE id = ? AND remember_token = ?"), stored, user.ID, old)
	}
	if err != nil {
		return err
	}
	user.RememberToken = &stored
	return nil
}

// HashRememberToken returns the hex SHA-256 of raw, or "" when raw is empty.
func HashRememberToken(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// MarkEmailAsVerified sets email_verified_at to the current UTC timestamp.
func (p *Users) MarkEmailAsVerified(ctx context.Context, user *User) error {
	ts := now()
	_, err := p.execWrite(ctx, p.bind("UPDATE users SET email_verified_at = ?, updated_at = ? WHERE id = ?"), ts, ts, user.ID)
	if err != nil {
		return err
	}
	user.EmailVerifiedAt = &ts
	user.UpdatedAt = ts
	return nil
}

// UpdateTwoFactor atomically writes update only when user's password_hash and
// two_factor column still match the loaded values, without modifying updated_at.
func (p *Users) UpdateTwoFactor(ctx context.Context, user *User, update lgauth.TwoFactorUpdate) (*User, error) {
	var setClause string
	var args []any

	if update.IsDisable() {
		rem := HashRememberToken(update.RememberToken())
		setClause = "two_factor = NULL, remember_token = ?"
		args = append(args, rem)
	} else {
		enc, err := p.encrypter(ctx)
		if err != nil {
			return nil, fmt.Errorf("auth: encrypt two_factor: %w", err)
		}
		payload, err := crypt.NewEncrypted(*update.Credentials()).Encrypt(enc)
		if err != nil {
			return nil, fmt.Errorf("auth: encrypt two_factor: %w", err)
		}
		setClause = "two_factor = ?"
		args = append(args, payload)
	}

	var where strings.Builder
	where.WriteString("id = ?")
	args = append(args, user.ID)

	if pw := user.AuthPassword(); pw == "" {
		where.WriteString(" AND (password_hash IS NULL OR password_hash = '')")
	} else {
		where.WriteString(" AND password_hash = ?")
		args = append(args, pw)
	}

	if user.twoFactorRaw == nil {
		where.WriteString(" AND two_factor IS NULL")
	} else {
		where.WriteString(" AND two_factor = ?")
		args = append(args, *user.twoFactorRaw)
	}

	res, err := p.execWrite(ctx, p.bind("UPDATE users SET "+setClause+" WHERE "+where.String()), args...)
	if err != nil {
		return nil, err
	}
	changed, err := res.RowsAffected()
	if err != nil || changed == 0 {
		return nil, err
	}
	return p.Find(ctx, user.ID)
}
