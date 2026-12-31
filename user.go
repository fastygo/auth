// Package auth is the thin authentication glue of the fastygo stack on top of
// Laravel Go (go.laravel.com). It does not reimplement sessions, sign-in,
// hashing, password reset, email verification, two-factor authentication or
// password confirmation: those stay in go.laravel.com/auth. It adds a user
// provider over the Entity v3 system table users, a dev-only seed user and a
// password-confirmation helper for handlers that own their own routing.
package auth

import (
	"slices"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/mail"
)

// User is a row of the Entity v3 system table users, as an account that
// Laravel Go can sign in. PasswordHash, RememberToken and TwoFactor are never
// encoded to JSON.
type User struct {
	ID              string                                        `db:"id" json:"id"`
	Email           string                                        `db:"email" json:"email"`
	Name            string                                        `db:"name" json:"name"`
	Role            string                                        `db:"role" json:"role"`
	Provider        string                                        `db:"provider" json:"provider"`
	ExternalID      *string                                       `db:"external_id" json:"externalId,omitempty"`
	PasswordHash    *string                                       `db:"password_hash" json:"-"`
	RememberToken   *string                                       `db:"remember_token" json:"-"`
	EmailVerifiedAt *string                                       `db:"email_verified_at" json:"emailVerifiedAt,omitempty"`
	TwoFactor       *crypt.Encrypted[lgauth.TwoFactorCredentials] `db:"two_factor" json:"-"`
	CreatedAt       string                                        `db:"created_at" json:"createdAt"`
	UpdatedAt       string                                        `db:"updated_at" json:"updatedAt"`

	// TenantID is not a column of users. A host that keeps tenants elsewhere
	// (fastygo/core keeps the tenant on its session) sets it through
	// Users.TenantOf before mapping the user to a principal.
	TenantID string `db:"-" json:"-"`

	// twoFactorRaw holds the scanned ciphertext for compare-and-swap updates.
	twoFactorRaw *string
}

var (
	_ lgauth.Authenticatable          = User{}
	_ lgauth.MustVerifyEmail          = User{}
	_ lgauth.TwoFactorAuthenticatable = User{}
	_ mail.Recipient                  = User{}
	_ mail.Recipient                  = (*User)(nil)
)

// AuthIdentifier returns the ULID primary key.
func (u User) AuthIdentifier() string { return u.ID }

// AuthPassword returns the stored password hash, or "" for an account without
// a local password (for example an external provider).
func (u User) AuthPassword() string {
	if u.PasswordHash == nil {
		return ""
	}
	return *u.PasswordHash
}

// AuthRememberToken returns the remember token, or "".
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}
	return *u.RememberToken
}

// HasVerifiedEmail reports whether email_verified_at is set.
func (u User) HasVerifiedEmail() bool {
	return u.EmailVerifiedAt != nil && *u.EmailVerifiedAt != ""
}

// EmailForVerification returns the user's email address.
func (u User) EmailForVerification() string { return u.Email }

// MailAddress implements mail.Recipient so auth.SendResetLink and verification
// emails can address the user directly.
func (u User) MailAddress() mail.Address {
	return mail.Address{Name: u.Name, Email: u.Email}
}

// TwoFactorCredentials returns the user's confirmed two-factor credentials, or
// nil when two-factor authentication is not enabled.
func (u User) TwoFactorCredentials() *lgauth.TwoFactorCredentials {
	if u.TwoFactor == nil {
		return nil
	}
	return &u.TwoFactor.Value
}

// TwoFactorAccount returns the label shown in authenticator apps.
func (u User) TwoFactorAccount() string { return u.Email }

// Roles returns the user's roles. The Entity v3 users table stores one role.
func (u User) Roles() []string {
	if u.Role == "" {
		return nil
	}
	return []string{u.Role}
}

// Identity is the signed-in user reduced to what fastygo/server needs to build
// a domain.Principal: the user ID, tenant and roles. fastygo/auth does not
// import fastygo/server here, so the host maps Identity to its principal, for
// example domain.WithTenant(domain.NewTokenPrincipal(id.UserID, caps...), id.TenantID).
type Identity struct {
	UserID   string
	TenantID string
	Roles    []string
}

// Identity maps the user. tenantID overrides User.TenantID when not empty.
func (u User) Identity(tenantID string) Identity {
	if tenantID == "" {
		tenantID = u.TenantID
	}
	return Identity{UserID: u.ID, TenantID: tenantID, Roles: slices.Clone(u.Roles())}
}

// HasRole reports whether the user has role.
func (u User) HasRole(role string) bool { return u.Role == role }

// HasRole reports whether the identity carries role.
func (id Identity) HasRole(role string) bool { return slices.Contains(id.Roles, role) }
