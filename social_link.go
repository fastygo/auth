package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

var (
	// ErrSocialAlreadyLinked means the current user is already linked to
	// another external identity. users stores one provider/external_id pair.
	ErrSocialAlreadyLinked error = &socialError{"user is already linked to another external identity; disconnect it first", http.StatusConflict}
	// ErrSocialIdentityInUse means another user already holds this external
	// identity. users.external_id is unique across providers.
	ErrSocialIdentityInUse error = &socialError{"external identity is already linked to another user", http.StatusConflict}
	// ErrSocialUnlinkNoPassword means disconnecting would leave the user
	// without a usable local password.
	ErrSocialUnlinkNoPassword error = &socialError{"cannot disconnect the provider: the user has no usable local password", http.StatusConflict}
	// ErrSocialCallbackMode means the callback was handled in the wrong mode,
	// for example a link callback passed to SocialLogin.
	ErrSocialCallbackMode error = &socialError{"social callback does not match the mode in which it was started", http.StatusForbidden}
	// ErrPasswordNotConfirmed is the existing password confirmation error.
	ErrPasswordNotConfirmed = ErrPasswordConfirmationRequired
	// ErrNotAuthenticated is the framework's error for a guest.
	ErrNotAuthenticated error = lgauth.ErrUnauthenticated
)

// confirmedRequiredError keeps the existing error and gives it the framework's
// HTTP 423 status.
type confirmedRequiredError struct{}

func (confirmedRequiredError) Error() string   { return ErrPasswordConfirmationRequired.Error() }
func (confirmedRequiredError) Unwrap() error   { return ErrPasswordConfirmationRequired }
func (confirmedRequiredError) StatusCode() int { return http.StatusLocked }

var bcryptPattern = regexp.MustCompile("^[$]2[aby][$][0-9]{2}[$][./A-Za-z0-9]{53}$")

const socialLinkKeyPrefix = "fastygo_social_link_"

// socialLinkIntent is stored in the session under fastygo_social_link_<provider>.
type socialLinkIntent struct {
	UserID string `json:"user_id"`
}

func socialLinkContext(ctx context.Context) context.Context {
	if r, ok := ctx.(*web.Request); ok {
		out := r.Context()
		if r.HasSession() {
			out = context.WithValue(out, sessionKey{}, r.Session())
		}
		return out
	}
	return ctx
}

func (p *Users) requireSocialConfirmation(ctx context.Context) (*User, error) {
	ctx = socialLinkContext(ctx)
	if sessionFrom(ctx) == nil {
		return nil, ErrNoSession
	}
	within := p.PasswordConfirmationWithin
	if override, ok := ctx.Value(confirmationWindowKey{}).(confirmationWindow); ok {
		within = override.within
	}
	if err := RequirePasswordConfirmed[User](ctx, within, time.Now()); err != nil {
		if errors.Is(err, ErrPasswordConfirmationRequired) {
			return nil, confirmedRequiredError{}
		}
		return nil, err
	}
	current := lgauth.User[User](ctx)
	if current == nil {
		return nil, ErrNotAuthenticated
	}
	u, err := p.Find(ctx, current.ID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, ErrNotAuthenticated
	}
	return u, nil
}

func isLocal(u *User) bool {
	return (u.Provider == "local" || u.Provider == "") && (u.ExternalID == nil || *u.ExternalID == "")
}

// IsSocialLinkCallback reports whether the pending callback for provider was
// started by Users.LinkSocialRedirect. Call it before handling the callback.
// Laravel Go v0.7.0 keeps only the state, PKCE verifier and callback URL for a
// pending social login, so the mode is stored in a separate session value.
func IsSocialLinkCallback(r *web.Request, provider social.Provider) bool {
	return r.HasSession() && r.Session().Has(socialLinkKeyPrefix+string(provider))
}

// LinkSocialRedirect starts connecting provider to the signed-in user. It
// requires the user to be signed in and to have confirmed the password within
// p.PasswordConfirmationWithin. Users.LinkSocial checks both again.
func (p *Users) LinkSocialRedirect(r *web.Request, providers *SocialProviders, provider social.Provider) *web.Response {
	if providers == nil {
		return web.Fail(errors.New("auth: social providers are not configured"))
	}
	if !r.HasSession() {
		return web.Fail(ErrNoSession)
	}
	u, err := p.requireSocialConfirmation(r)
	if err != nil {
		return web.Fail(err)
	}
	options, err := providers.Options(provider)
	if err != nil {
		return web.Fail(err)
	}
	if !isLocal(u) && u.Provider != string(provider) {
		return web.Fail(fmt.Errorf("%w (current provider %q)", ErrSocialAlreadyLinked, u.Provider))
	}
	r.Session().Put(socialLinkKeyPrefix+string(provider), socialLinkIntent{UserID: u.ID})
	return social.RedirectWith(r, provider, options)
}

// LinkSocial completes a callback started by LinkSocialRedirect and connects
// the provider identity to the signed-in user. It requires password
// confirmation and does not change the session user or the session id.
//
// Limit: users has a single provider/external_id pair, so a user can have only
// one external identity. To connect another one, disconnect the current one
// first.
func (p *Users) LinkSocial(r *web.Request, providers *SocialProviders, provider social.Provider) (*User, error) {
	if !r.HasSession() {
		return nil, ErrNoSession
	}
	u, err := p.requireSocialConfirmation(r)
	if err != nil {
		return nil, err
	}
	if providers == nil {
		return nil, errors.New("auth: social providers are not configured")
	}
	key := socialLinkKeyPrefix + string(provider)
	intent, ok := r.Session().Value[socialLinkIntent](key)
	if !ok {
		return nil, ErrSocialCallbackMode
	}
	if intent.UserID != u.ID {
		return nil, fmt.Errorf("%w: it was started by another user", ErrSocialCallbackMode)
	}
	options, err := providers.Options(provider)
	if err != nil {
		return nil, err
	}
	profile, err := social.UserWith(r, provider, options)
	if err != nil {
		// Keep link mode while the framework still holds the pending callback,
		// such as after a callback with a wrong state.
		if !errors.Is(err, social.ErrInvalidState) {
			r.Session().Forget(key)
		}
		return nil, err
	}
	r.Session().Forget(key)
	if profile == nil || profile.ID == "" || profile.Provider != provider || provider == "" || provider == "local" {
		return nil, ErrSocialProfile
	}
	return p.linkSocialProfile(r, u.ID, profile)
}

func (p *Users) linkSocialProfile(ctx context.Context, userID string, profile *social.Profile) (*User, error) {
	u, err := p.socialFound(ctx, userID)
	if err != nil {
		return nil, err
	}
	owner, err := p.one(ctx, "external_id = ?", profile.ID)
	if err != nil {
		return nil, err
	}
	if owner != nil && owner.ID != u.ID {
		return nil, ErrSocialIdentityInUse
	}
	provider := string(profile.Provider)
	if !isLocal(u) {
		if u.Provider == provider && u.ExternalID != nil && *u.ExternalID == profile.ID {
			return u, nil
		}
		return nil, fmt.Errorf("%w (current provider %q)", ErrSocialAlreadyLinked, u.Provider)
	}
	res, err := p.db.ExecContext(ctx, p.bind("UPDATE users SET provider = ?, external_id = ?, updated_at = ? WHERE id = ? AND COALESCE(provider, 'local') IN ('local', '') AND (external_id IS NULL OR external_id = '')"),
		provider, profile.ID, now(), u.ID)
	if err != nil {
		owner, readErr := p.one(ctx, "external_id = ?", profile.ID)
		if readErr != nil {
			return nil, errors.Join(err, readErr)
		}
		if owner != nil && owner.ID != u.ID {
			return nil, ErrSocialIdentityInUse
		}
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrSocialAlreadyLinked
	}
	return p.socialFound(ctx, u.ID)
}

// SocialCallback handles a callback in the mode recorded when it was started:
// LinkSocial for a link, SocialLogin otherwise. A failed link never falls back
// to signing in.
func (p *Users) SocialCallback(r *web.Request, providers *SocialProviders, provider social.Provider, opts SocialLoginOptions) (*User, error) {
	if IsSocialLinkCallback(r, provider) {
		return p.LinkSocial(r, providers, provider)
	}
	return p.SocialLogin(r, providers, provider, opts)
}

// UnlinkSocial disconnects the external identity of the signed-in user,
// resetting provider to 'local' and external_id to NULL. It requires password
// confirmation and a usable local password. Pass the *web.Request itself, or a
// context through which SessionBridge provides the session. On success, user
// is updated to the new provider values.
func (p *Users) UnlinkSocial(ctx context.Context, user *User) error {
	if user == nil {
		return ErrNotAuthenticated
	}
	ctx = socialLinkContext(ctx)
	if sessionFrom(ctx) == nil {
		return ErrNoSession
	}
	current := lgauth.User[User](ctx)
	if current == nil {
		return ErrNotAuthenticated
	}
	if current.ID != user.ID {
		return &socialError{"cannot disconnect the provider of another user", http.StatusForbidden}
	}
	u, err := p.requireSocialConfirmation(ctx)
	if err != nil {
		return err
	}
	if !bcryptPattern.MatchString(u.AuthPassword()) {
		return ErrSocialUnlinkNoPassword
	}
	ts := now()
	res, err := p.db.ExecContext(ctx, p.bind("UPDATE users SET provider = 'local', external_id = NULL, updated_at = ? WHERE id = ? AND password_hash = ?"),
		ts, u.ID, u.AuthPassword())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		fresh, err := p.Find(ctx, u.ID)
		if err != nil {
			return err
		}
		if fresh == nil {
			return ErrNotAuthenticated
		}
		return errors.New("auth: user changed while disconnecting the provider; try again")
	}
	user.Provider = "local"
	user.ExternalID = nil
	user.UpdatedAt = ts
	return nil
}
