package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	fgauth "github.com/fastygo/auth"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

// SocialFailure describes the HTTP status, JSON error code, and message for a
// social authentication failure.
type SocialFailure struct {
	Err     error
	Code    string
	Key     string
	Status  int
	Message string
}

var (
	// ErrSocialImpersonation is returned when a user tries to connect or
	// disconnect a social provider while impersonating another user.
	ErrSocialImpersonation = errors.New("social account changes are disabled while impersonating")
	socialBcrypt           = regexp.MustCompile("^[$]2[aby][$][0-9]{2}[$][./A-Za-z0-9]{53}$")
)

var socialFailures = []SocialFailure{
	{fgauth.ErrSocialDifferentProvider, "social_different_provider", "socialErrDifferentProvider", http.StatusConflict, "This account is linked to a different sign-in provider."},
	{fgauth.ErrSocialEmailTaken, "social_email_taken", "socialErrEmailTaken", http.StatusConflict, "An account already uses this email address. Sign in with your password and connect the provider in your profile."},
	{fgauth.ErrSocialEmailNotVerified, "social_email_not_verified", "socialErrEmailNotVerified", http.StatusForbidden, "The sign-in provider has not verified this email address."},
	{fgauth.ErrSocialProfile, "social_profile", "socialErrProfile", http.StatusBadGateway, "The sign-in provider returned an invalid profile."},
	{fgauth.ErrSocialEmailRequired, "social_email_required", "socialErrEmailRequired", http.StatusForbidden, "The sign-in provider returned no email address."},
	{fgauth.ErrSocialRegistrationDisabled, "social_registration_disabled", "socialErrRegistrationDisabled", http.StatusForbidden, "No account is connected to this sign-in. Ask an administrator for an account, then connect the provider in your profile."},
	{fgauth.ErrSocialAlreadyLinked, "social_already_linked", "socialErrAlreadyLinked", http.StatusConflict, "Your account is already connected to another provider identity. Disconnect it first."},
	{fgauth.ErrSocialIdentityInUse, "social_identity_in_use", "socialErrIdentityInUse", http.StatusConflict, "This provider identity is already connected to another account."},
	{fgauth.ErrSocialUnlinkNoPassword, "social_unlink_no_password", "socialErrUnlinkNoPassword", http.StatusConflict, "You cannot disconnect this provider because your account has no local password. Set a password first."},
	{fgauth.ErrSocialCallbackMode, "social_callback_mode", "socialErrCallbackMode", http.StatusForbidden, "This sign-in request does not match the one you started. Start again."},
	{fgauth.ErrPasswordNotConfirmed, "password_confirmation_required", "socialErrPasswordNotConfirmed", http.StatusForbidden, "Confirm your password to continue."},
	{fgauth.ErrNotAuthenticated, "social_unauthenticated", "socialErrNotAuthenticated", http.StatusUnauthorized, "Sign in to continue."},
	{fgauth.ErrNoSession, "social_no_session", "socialErrNoSession", http.StatusInternalServerError, "Your session is unavailable. Start again."},
	{social.ErrNotConfigured, "social_not_configured", "socialErrNotConfigured", http.StatusNotFound, "This sign-in provider is not configured."},
	{social.ErrDenied, "social_denied", "socialErrDenied", http.StatusForbidden, "Sign-in was cancelled at the provider."},
	{social.ErrInvalidState, "social_invalid_state", "socialErrInvalidState", http.StatusForbidden, "The sign-in request expired or is invalid. Start again."},
	{ErrSocialImpersonation, "social_impersonation", "socialErrImpersonation", http.StatusForbidden, "Connected accounts cannot be changed while impersonating another user."},
	{fgauth.ErrTwoFactorNotStored, "two_factor_not_stored", "socialErrTwoFactorNotStored", http.StatusInternalServerError, "Two-factor settings could not be saved. Try again."},
	{fgauth.ErrEmailVerificationNotStored, "email_verification_not_stored", "socialErrEmailVerificationNotStored", http.StatusInternalServerError, "Email verification could not be saved. Try again."},
	{fgauth.ErrDevSeedInProduction, "dev_seed_in_production", "socialErrDevSeedInProduction", http.StatusForbidden, "The development account cannot be created in production."},
	{fgauth.ErrTokenNotFound, "token_not_found", "socialErrTokenNotFound", http.StatusNotFound, "The API key was not found."},
}

var socialGenericFailure = SocialFailure{nil, "social_failed", "socialErrFailed", http.StatusBadGateway, "The sign-in provider could not complete the request. Try again."}

// MapSocialError maps an error from a social flow to its HTTP status, code,
// and user-facing message. If err is an *HTTPError, its values are preserved.
func MapSocialError(err error) SocialFailure {
	var he *HTTPError
	if errors.As(err, &he) && he.Code != "" {
		status := he.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		return SocialFailure{Err: err, Code: he.Code, Status: status, Message: he.Message}
	}
	for _, f := range socialFailures {
		if errors.Is(err, f.Err) {
			return f
		}
	}
	var se interface{ StatusCode() int }
	if errors.As(err, &se) && se.StatusCode() == http.StatusNotFound {
		for _, f := range socialFailures {
			if f.Code == "social_not_configured" {
				return f
			}
		}
	}
	return socialGenericFailure
}

// ProviderLabel returns the display label for a social provider name.
func ProviderLabel(name string) string {
	switch name {
	case "google":
		return "Google"
	case "github":
		return "GitHub"
	case "microsoft":
		return "Microsoft"
	case "authfly":
		return "Authfly"
	}
	r := []rune(strings.ReplaceAll(strings.ReplaceAll(name, "-", " "), "_", " "))
	if len(r) > 0 {
		r[0] = unicode.ToUpper(r[0])
	}
	return string(r)
}

// SocialEnabled reports whether at least one social provider is configured.
func (h *Handlers) SocialEnabled() bool {
	return h != nil && h.social != nil && len(h.cfg.Social.Providers) > 0
}

// SocialProviders returns the public provider list (always non-nil).
func (h *Handlers) SocialProviders() []SocialProviderInfo {
	out := []SocialProviderInfo{}
	if h.SocialEnabled() {
		for _, p := range h.cfg.Social.Providers {
			out = append(out, SocialProviderInfo{Name: p.Name, Label: ProviderLabel(p.Name)})
		}
	}
	return out
}

// HasSocialProvider reports whether name is a configured social provider.
func (h *Handlers) HasSocialProvider(name string) bool {
	if h.SocialEnabled() {
		for _, p := range h.cfg.Social.Providers {
			if p.Name == name {
				return true
			}
		}
	}
	return false
}

func linkedProvider(u *fgauth.User) string {
	if u == nil || u.Provider == "" || u.Provider == "local" {
		return ""
	}
	return u.Provider
}

func writeSocialError(w http.ResponseWriter, err error) {
	f := MapSocialError(err)
	writeErr(w, f.Status, f.Code, f.Message)
}

func (h *Handlers) socialRedirect(w http.ResponseWriter, r *http.Request, page string, query url.Values) {
	target := h.prefix + page
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *Handlers) socialRedirectError(w http.ResponseWriter, r *http.Request, link bool, err error) {
	f := MapSocialError(err)
	if f.Status >= 500 {
		h.logError("social sign-in failed", err)
	}
	page := "/login"
	if link {
		page = "/profile"
	}
	h.socialRedirect(w, r, page, url.Values{"socialError": {f.Code}})
}

func finishSocialResponse(wr *web.Request, res *web.Response) (string, error) {
	if res == nil {
		return "", errors.New("auth: empty social redirect response")
	}
	if err := res.Cause(); err != nil {
		return "", err
	}
	done := web.Handler(func(*web.Request) *web.Response { return res }).Respond(wr)
	if err := done.Cause(); err != nil {
		return "", err
	}
	location := done.Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("auth: social provider did not return a redirect (status %d)", done.Status)
	}
	return location, nil
}

// SocialRedirect handles GET /api/auth/social/{provider}/redirect.
func (h *Handlers) SocialRedirect() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		provider := r.PathValue("provider")
		wr := fgauth.WebRequest(r.Context())
		sp, ok := h.requireSocial(w, r)
		if !ok {
			return
		}
		if !sp.has(provider) || h.users == nil {
			h.socialRedirectError(w, r, false, social.ErrNotConfigured)
			return
		}
		if wr == nil || !wr.HasSession() {
			h.socialRedirectError(w, r, false, fgauth.ErrNoSession)
			return
		}
		if _, err := sp.providers.Options(social.Provider(provider)); err != nil {
			h.logError("social provider credentials", err)
			h.socialRedirectError(w, r, false, social.ErrNotConfigured)
			return
		}
		var binding string
		if h.dynamicConfig() {
			wr.Session().Forget(socialBindingKey(provider))
			var err error
			binding, err = h.socialBindingFor(r, sp)
			if err != nil {
				h.logError("resolve social tenant", err)
				writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
				return
			}
		}
		location, err := finishSocialResponse(wr, sp.providers.Redirect(wr, social.Provider(provider)))
		if err != nil {
			h.socialRedirectError(w, r, false, err)
			return
		}
		h.bindSocial(wr, provider, binding, location)
		http.Redirect(w, r, location, http.StatusFound)
	}, nil)
}

// SocialCallback handles GET /api/auth/social/{provider}/callback.
func (h *Handlers) SocialCallback() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		h.finishSocialCallback(w, r, r.PathValue("provider"))
	}, nil)
}

// SocialCallbackFor handles a custom callback path bound to a fixed provider
// name (for example /auth/{provider}/callback).
func (h *Handlers) SocialCallbackFor(name string) http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		h.finishSocialCallback(w, r, name)
	}, nil)
}

func (h *Handlers) finishSocialCallback(w http.ResponseWriter, r *http.Request, name string) {
	w.Header().Set("Cache-Control", "no-store")
	wr := fgauth.WebRequest(r.Context())
	sp, ok := h.requireSocial(w, r)
	if !ok {
		return
	}
	if h.dynamicConfig() && wr != nil && wr.HasSession() && !sp.has(name) && wr.Session().Has(socialBindingKey(name)) {
		link := fgauth.IsSocialLinkCallback(wr, social.Provider(name))
		h.checkSocialBinding(r, wr, name, sp, false)
		wr.Session().Forget(socialBindingKey(name))
		fgauth.ForgetSocialLink(wr, social.Provider(name))
		h.socialRedirectError(w, r, link, social.ErrInvalidState)
		return
	}
	if !sp.has(name) || h.users == nil {
		h.socialRedirectError(w, r, false, social.ErrNotConfigured)
		return
	}
	if wr == nil || !wr.HasSession() {
		h.socialRedirectError(w, r, false, fgauth.ErrNoSession)
		return
	}
	provider := social.Provider(name)
	link := fgauth.IsSocialLinkCallback(wr, provider)
	if h.dynamicConfig() {
		if err := h.checkSocialBinding(r, wr, name, sp, false); err != nil {
			h.socialRedirectError(w, r, link, err)
			return
		}
	}
	if link {
		sess, u, ok := h.currentSession(r)
		if !ok {
			h.socialRedirectError(w, r, false, fgauth.ErrNotAuthenticated)
			return
		}
		if h.hooks.IsImpersonating != nil && h.hooks.IsImpersonating(r.Context(), sess, u) {
			h.socialRedirectError(w, r, true, ErrSocialImpersonation)
			return
		}
		if _, ok, err := h.confirmation(r.Context()); err != nil || !ok {
			if err == nil {
				err = fgauth.ErrPasswordNotConfirmed
			}
			h.socialRedirectError(w, r, true, err)
			return
		}
	}
	if err := h.checkSocialBinding(r, wr, name, sp, true); err != nil {
		h.socialRedirectError(w, r, link, err)
		return
	}
	u, err := h.users.SocialCallback(wr, sp.providers, provider, fgauth.SocialLoginOptions{
		DisableRegistration: !h.hooks.AllowSocialRegistration,
		LinkByVerifiedEmail: h.requestConfig(r.Context()).Social.LinkByVerifiedEmail,
	})
	if link {
		if err != nil {
			h.socialRedirectError(w, r, true, err)
			return
		}
		h.socialRedirect(w, r, "/profile", url.Values{"socialLinked": {"1"}})
		return
	}
	if errors.Is(err, lgauth.ErrTwoFactorRequired) {
		fgauth.ClearPasswordConfirmation(wr.Context())
		h.socialRedirect(w, r, "/two-factor-challenge", nil)
		return
	}
	if err != nil {
		h.socialRedirectError(w, r, false, err)
		return
	}
	if u == nil {
		h.socialRedirectError(w, r, false, fgauth.ErrSocialProfile)
		return
	}
	sess := wr.Session()
	fgauth.ClearPasswordConfirmation(wr.Context())
	fgauth.TouchIdle(sess, h.now())
	signedIn := lgauth.User[fgauth.User](wr.Context())
	if signedIn == nil {
		_ = lgauth.Logout(wr)
		h.socialRedirectError(w, r, false, fgauth.ErrNotAuthenticated)
		return
	}
	if h.hooks.AfterLogin != nil {
		if _, err := h.hooks.AfterLogin(r.WithContext(wr.Context()), sess, signedIn); err != nil {
			_ = lgauth.Logout(wr)
			h.socialRedirectError(w, r, false, err)
			return
		}
	}
	h.socialRedirect(w, r, "/", nil)
}

// SocialStatus handles GET /api/profile/social.
func (h *Handlers) SocialStatus() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, false)
		if !ok {
			return
		}
		if h.users == nil {
			writeSocialError(w, fgauth.ErrNotAuthenticated)
			return
		}
		sp, ok := h.requireSocial(w, r)
		if !ok {
			return
		}
		fresh, err := h.users.Find(r.Context(), u.ID)
		if err != nil {
			h.logError("find user for social status", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		if fresh == nil {
			writeSocialError(w, fgauth.ErrNotAuthenticated)
			return
		}
		linked := linkedProvider(fresh)
		label := ""
		if linked != "" {
			label = ProviderLabel(linked)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"linked":    linked,
			"label":     label,
			"providers": sp.list(),
		})
	}, nil)
}

// SocialConnect handles POST /api/profile/social/{provider}/connect.
func (h *Handlers) SocialConnect() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		sess, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		if h.hooks.IsImpersonating != nil && h.hooks.IsImpersonating(r.Context(), sess, u) {
			writeSocialError(w, ErrSocialImpersonation)
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || !wr.HasSession() {
			writeSocialError(w, fgauth.ErrNoSession)
			return
		}
		name := r.PathValue("provider")
		sp, ok := h.requireSocial(w, r)
		if !ok {
			return
		}
		if !sp.has(name) || h.users == nil {
			writeSocialError(w, social.ErrNotConfigured)
			return
		}
		if !h.RequireConfirmation(w, r) {
			return
		}
		provider := social.Provider(name)
		if _, err := sp.providers.Options(provider); err != nil {
			h.logError("social provider credentials", err)
			writeSocialError(w, social.ErrNotConfigured)
			return
		}
		var binding string
		if h.dynamicConfig() {
			wr.Session().Forget(socialBindingKey(name))
			var err error
			binding, err = h.socialBindingFor(r, sp)
			if err != nil {
				h.logError("resolve social tenant", err)
				writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
				return
			}
		}
		location, err := finishSocialResponse(wr, h.users.LinkSocialRedirect(wr, sp.providers, provider))
		if err != nil {
			if MapSocialError(err).Status >= 500 {
				h.logError("social link failed", err)
			}
			writeSocialError(w, err)
			return
		}
		h.bindSocial(wr, name, binding, location)
		writeJSON(w, http.StatusOK, map[string]string{"url": location})
	}, nil)
}

// SocialDisconnect handles POST /api/profile/social/disconnect.
func (h *Handlers) SocialDisconnect() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		sess, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		if h.hooks.IsImpersonating != nil && h.hooks.IsImpersonating(r.Context(), sess, u) {
			writeSocialError(w, ErrSocialImpersonation)
			return
		}
		if h.users == nil {
			writeSocialError(w, fgauth.ErrNotAuthenticated)
			return
		}
		fresh, err := h.users.Find(r.Context(), u.ID)
		if err != nil {
			h.logError("find user for social disconnect", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		if fresh == nil {
			writeSocialError(w, fgauth.ErrNotAuthenticated)
			return
		}
		// A user without a local password cannot confirm one. Report why the
		// provider must stay connected instead of asking for an impossible password.
		noPassword := !socialBcrypt.MatchString(fresh.AuthPassword())
		if !noPassword && !h.RequireConfirmation(w, r) {
			return
		}
		if err := h.users.UnlinkSocial(r.Context(), fresh); err != nil {
			if noPassword && errors.Is(err, fgauth.ErrPasswordNotConfirmed) {
				err = fgauth.ErrSocialUnlinkNoPassword
			}
			writeSocialError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "linked": ""})
	}, nil)
}
