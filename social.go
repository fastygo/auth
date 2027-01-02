package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

type socialError struct {
	message string
	status  int
}

func (e *socialError) Error() string   { return "auth: " + e.message }
func (e *socialError) StatusCode() int { return e.status }

// Errors returned when a social profile cannot be resolved to a local user.
var (
	// ErrSocialDifferentProvider means the external id belongs to another
	// provider, or the email belongs to an account of another provider.
	ErrSocialDifferentProvider error = &socialError{"account is linked to a different sign-in provider", http.StatusConflict}
	// ErrSocialEmailTaken means an existing account already uses the email and
	// it cannot be linked.
	ErrSocialEmailTaken error = &socialError{"email address is already used by another account", http.StatusConflict}
	// ErrSocialEmailNotVerified means email linking needs an email that the
	// provider reports as verified.
	ErrSocialEmailNotVerified error = &socialError{"email address is not verified by the sign-in provider", http.StatusForbidden}
	// ErrSocialProfile means the profile has no provider or no user id, or
	// names the reserved provider "local".
	ErrSocialProfile error = &socialError{"sign-in provider returned an invalid profile", http.StatusBadGateway}
	// ErrSocialEmailRequired means a new social user has no email address.
	ErrSocialEmailRequired error = &socialError{"sign-in provider returned no email address", http.StatusForbidden}
	// ErrSocialRegistrationDisabled means the profile matches no existing user
	// and creating users is disabled.
	ErrSocialRegistrationDisabled error = &socialError{"no account exists for this sign-in and registration is disabled", http.StatusForbidden}
)

// SocialLoginOptions controls how a social profile is resolved and signed in.
// The zero value never links accounts by email.
type SocialLoginOptions struct {
	// LinkByVerifiedEmail links a profile to an existing local account with the
	// same email, only when the provider reports the email as verified. It is
	// disabled by default. auth.config.json stores it as
	// social.linkByVerifiedEmail.
	LinkByVerifiedEmail bool
	// DisableRegistration refuses profiles that match no existing user instead
	// of creating one.
	DisableRegistration bool
	// DefaultRole is the role of a new user. Empty uses "editor", the starter
	// default.
	DefaultRole string
	// Remember is passed to the framework login.
	Remember bool
}

// ResolveSocialUser finds, links or creates the users row for profile, which
// must come from social.User or social.UserWith. It matches (provider,
// external_id) first. It does not sign the user in.
func (p *Users) ResolveSocialUser(ctx context.Context, profile *social.Profile, opts SocialLoginOptions) (*User, error) {
	if profile == nil || profile.Provider == "" || profile.ID == "" || profile.Provider == "local" {
		return nil, ErrSocialProfile
	}
	provider := string(profile.Provider)
	existing, err := p.one(ctx, "provider = ? AND external_id = ?", provider, profile.ID)
	if err != nil || existing != nil {
		return existing, err
	}

	// users.external_id is unique across all providers in the starter schema.
	other, err := p.one(ctx, "external_id = ?", profile.ID)
	if err != nil {
		return nil, err
	}
	if other != nil {
		return nil, fmt.Errorf("%w (existing provider %q, requested provider %q)", ErrSocialDifferentProvider, other.Provider, provider)
	}

	email := strings.TrimSpace(profile.Email)
	if email == "" {
		return nil, ErrSocialEmailRequired
	}
	ts := now()
	verified := profile.EmailVerified

	matches, err := p.socialEmailMatches(ctx, email)
	if err != nil {
		return nil, err
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("%w: several accounts use this email", ErrSocialEmailTaken)
	}
	if len(matches) == 1 {
		u := matches[0]
		if u.provider != "local" {
			if u.provider != provider {
				return nil, fmt.Errorf("%w (existing provider %q, requested provider %q)", ErrSocialDifferentProvider, u.provider, provider)
			}
			return nil, fmt.Errorf("%w: it belongs to another account of provider %q", ErrSocialEmailTaken, provider)
		}
		if u.externalID != nil && *u.externalID != "" {
			return nil, ErrSocialEmailTaken
		}
		if !opts.LinkByVerifiedEmail {
			return nil, fmt.Errorf("%w: linking by email is disabled", ErrSocialEmailTaken)
		}
		if !verified {
			return nil, ErrSocialEmailNotVerified
		}
		res, err := p.execWrite(ctx, p.bind("UPDATE users SET provider = ?, external_id = ?, email_verified_at = COALESCE(NULLIF(email_verified_at, ''), ?), updated_at = ? WHERE id = ? AND provider = 'local' AND (external_id IS NULL OR external_id = '')"),
			provider, profile.ID, ts, ts, u.id)
		if err != nil {
			if isWriteGateError(err) {
				return nil, err
			}
			return p.socialWriteFailed(ctx, profile, err)
		}
		changed, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if changed == 0 {
			return p.socialWriteFailed(ctx, profile, ErrSocialEmailTaken)
		}
		return p.socialFound(ctx, u.id)
	}

	if opts.DisableRegistration {
		return nil, ErrSocialRegistrationDisabled
	}
	name := strings.TrimSpace(profile.Name)
	if name == "" {
		name = strings.TrimSpace(profile.Nickname)
	}
	if name == "" {
		name = email
	}
	role := strings.TrimSpace(opts.DefaultRole)
	if role == "" {
		role = "editor"
	}
	var verifiedAt any
	if verified {
		verifiedAt = ts
	}
	id := NewULID()
	// password_hash NULL is the starter convention for an account without a
	// local password; the framework rejects every password for such an account.
	_, err = p.execWrite(ctx, p.bind("INSERT INTO users (id, email, name, role, provider, external_id, password_hash, email_verified_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)"),
		id, email, name, role, provider, profile.ID, verifiedAt, ts, ts)
	if err != nil {
		if isWriteGateError(err) {
			return nil, err
		}
		return p.socialWriteFailed(ctx, profile, err)
	}
	return p.socialFound(ctx, id)
}

type socialMatch struct {
	id, provider string
	externalID   *string
}

func (p *Users) socialEmailMatches(ctx context.Context, email string) ([]socialMatch, error) {
	rows, err := p.db.QueryContext(ctx, p.bind("SELECT id, provider, external_id FROM users WHERE LOWER(email) = LOWER(?) LIMIT 2"), email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []socialMatch
	for rows.Next() {
		var m socialMatch
		var provider sql.NullString
		if err := rows.Scan(&m.id, &provider, &m.externalID); err != nil {
			return nil, err
		}
		// The starter column defaults to 'local'.
		m.provider = provider.String
		if !provider.Valid || provider.String == "" {
			m.provider = "local"
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *Users) socialFound(ctx context.Context, id string) (*User, error) {
	u, err := p.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, fmt.Errorf("auth: social user %s disappeared", id)
	}
	return u, nil
}

// socialWriteFailed handles a concurrent callback. If the same identity now
// exists, it returns that user; otherwise it reports the conflict.
func (p *Users) socialWriteFailed(ctx context.Context, profile *social.Profile, cause error) (*User, error) {
	u, err := p.one(ctx, "provider = ? AND external_id = ?", string(profile.Provider), profile.ID)
	if err != nil {
		return nil, errors.Join(cause, err)
	}
	if u != nil {
		return u, nil
	}
	other, err := p.one(ctx, "external_id = ?", profile.ID)
	if err != nil {
		return nil, errors.Join(cause, err)
	}
	if other != nil {
		return nil, ErrSocialDifferentProvider
	}
	matches, err := p.socialEmailMatches(ctx, strings.TrimSpace(profile.Email))
	if err != nil {
		return nil, errors.Join(cause, err)
	}
	for _, m := range matches {
		if m.provider != "local" && m.provider != string(profile.Provider) {
			return nil, ErrSocialDifferentProvider
		}
		return nil, ErrSocialEmailTaken
	}
	return nil, cause
}

// SocialLogin validates the callback through the framework (session state,
// PKCE code exchange and provider profile), resolves the local user and signs
// that user in with lgauth.LoginWithTwoFactor, which regenerates the session.
// Users enrolled in two-factor authentication are not signed in: it returns the
// user and lgauth.ErrTwoFactorRequired, and the caller sends them to the
// framework's two-factor challenge.
func (p *Users) SocialLogin(r *web.Request, providers *SocialProviders, provider social.Provider, opts SocialLoginOptions) (*User, error) {
	if providers == nil {
		return nil, errors.New("auth: social providers are not configured")
	}
	if IsSocialLinkCallback(r, provider) {
		return nil, ErrSocialCallbackMode
	}
	options, err := providers.Options(provider)
	if err != nil {
		return nil, err
	}
	profile, err := social.UserWith(r, provider, options)
	if err != nil {
		return nil, err
	}
	u, err := p.ResolveSocialUser(r, profile, opts)
	if err != nil {
		return nil, err
	}
	if err := lgauth.LoginWithTwoFactor(r, u, opts.Remember); err != nil {
		return u, err
	}
	return u, nil
}
