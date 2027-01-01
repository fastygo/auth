// Package handlers provides reusable JSON-only HTTP authentication handlers
// built on github.com/fastygo/auth and Laravel Go (go.laravel.com).
//
// The request and response shapes, status codes, error payloads, CSRF checks,
// and route paths match fastygo/core's panel contract so a host application
// can switch over without changing its frontend.
package handlers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/rate"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// ErrInvalidCredentials is returned by custom ChangePassword or ChangeEmail
// hooks when the current password does not match.
var ErrInvalidCredentials = errors.New("handlers: invalid credentials")

// HTTPError is an error with an HTTP status and JSON error code that host hooks
// may return to produce a specific JSON error response.
type HTTPError struct {
	Status  int
	Code    string
	Message string
	Fields  map[string]string
}

func (e *HTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// SocialProviderInfo is the public description of a configured sign-in
// provider returned by /api/auth/options and /api/profile/social.
type SocialProviderInfo struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// AuditEvent is passed to Hooks.Audit for security-relevant events such as
// failed password confirmation attempts.
type AuditEvent struct {
	Level   string
	Message string
	Fields  map[string]any
}

// Hooks customizes host-specific behavior without importing fastygo/core.
// Every field is optional.
type Hooks struct {
	// ConfigFor optionally resolves the configuration for each request, for
	// example per tenant. When nil, the static configuration passed to New is
	// used. The host is responsible for caching. The host must resolve the
	// tenant before login, for example by Host, subdomain, path or header.
	ConfigFor func(r *http.Request) (config.Config, error)
	// TenantFor optionally returns the tenant identifier of a request. When
	// ConfigFor is set, social callbacks must come from the same tenant that
	// started the redirect. When TenantFor is nil, the callback is bound to the
	// request Host. Both modes also bind it to the canonical configuration.
	TenantFor func(r *http.Request) (string, error)
	// SocialEnv optionally looks up credentials for providers built from
	// per-request configurations. When nil, the lookup of the providers passed
	// to New is used, or os.Getenv.
	SocialEnv func(string) string
	// SocialEnvPrefix overrides config.DefaultSocialEnvPrefix for credential
	// references in per-request configurations. When empty, the prefix of the
	// providers passed to New is used, or the default prefix.
	SocialEnvPrefix string
	// AllowLoopbackHTTP allows plain HTTP custom provider endpoints on
	// localhost, 127.0.0.1 and ::1 for per-request configurations. The default
	// is false. Enable it only for development. Static providers passed to New
	// use the options with which they were built. Hooks.Dev does not enable it.
	AllowLoopbackHTTP bool
	// Dev is reported as "dev" in /api/auth/options. When false,
	// cfg.DevSeed.Enabled is used.
	Dev bool
	// Redirect is reported as "redirect" in /api/auth/options (for hosts that
	// also wire a standalone OIDC redirect provider).
	Redirect bool
	// IdleTimeout overrides cfg.IdleTimeout.Minutes when positive.
	IdleTimeout time.Duration
	// ConfirmTTL overrides cfg.PasswordConfirmation.WithinMinutes when
	// positive.
	ConfirmTTL time.Duration
	// Now optionally supplies the clock. When nil, time.Now is used.
	Now func() time.Time
	// AllowSocialRegistration permits social sign-in to create a new local
	// user. False by default, matching fastygo/core's panel.
	AllowSocialRegistration bool

	// AfterLogin runs after password login, two-factor challenge completion,
	// and social sign-in. Hosts can clear host-specific session keys or resolve
	// a tenant. Returning an *HTTPError aborts the response with that error.
	AfterLogin func(r *http.Request, s *session.Session, u *fgauth.User) (context.Context, error)
	// AfterLogout runs after a logout request.
	AfterLogout func(ctx context.Context)
	// BuildMe builds the JSON body returned by /api/auth/me, /api/auth/login,
	// and /api/auth/two-factor-challenge. When nil, a default payload with
	// "user" and "csrf" is returned.
	BuildMe func(r *http.Request, s *session.Session, u *fgauth.User) (map[string]any, error)

	// ActorUsername returns the username of the person at the keyboard for
	// password-confirmation rate limiting (for example, the impersonator when
	// impersonating). When nil, u.Name or u.Email is used.
	ActorUsername func(ctx context.Context, s *session.Session, u *fgauth.User) string
	// IsImpersonating reports whether the session is currently impersonating
	// another user, blocking social account connect and disconnect.
	IsImpersonating func(ctx context.Context, s *session.Session, u *fgauth.User) bool

	// ChangePassword optionally overrides password changes (for hosts with a
	// custom AccountProvider). Return ErrInvalidCredentials on a wrong current
	// password.
	ChangePassword func(ctx context.Context, u *fgauth.User, currentPassword, newPassword string) error
	// ChangeEmail optionally overrides email changes. Return
	// ErrInvalidCredentials on a wrong current password.
	ChangeEmail func(ctx context.Context, u *fgauth.User, currentPassword, newEmail string) error
	// AfterEmailChange runs after a successful email update (for example, to
	// sync host profile metadata).
	AfterEmailChange func(ctx context.Context, u *fgauth.User, newEmail string)

	// SendResetEmail optionally replaces Laravel Go's default queued
	// ResetPasswordEmail mailable.
	SendResetEmail func(ctx context.Context, u *fgauth.User, link string) error
	// SendVerificationEmail optionally replaces Laravel Go's default queued
	// VerificationEmail mailable.
	SendVerificationEmail func(ctx context.Context, u *fgauth.User, link string) error

	// Audit records security audit events.
	Audit func(ctx context.Context, ev AuditEvent)
	// LogError records internal errors.
	LogError func(msg string, err error)
}

// Handlers holds the configured auth HTTP handlers.
type Handlers struct {
	users  *fgauth.Users
	cfg    config.Config
	social *fgauth.SocialProviders
	prefix string
	hooks  Hooks

	socialCache *socialCache
}

// New constructs a Handlers set from users, cfg, optional social providers,
// URL prefix (such as "" or "/admin"), and optional host hooks.
func New(users *fgauth.Users, cfg config.Config, social *fgauth.SocialProviders, prefix string, hooks Hooks) *Handlers {
	cfg.Social.Providers = slices.Clone(cfg.Social.Providers)
	prefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
	if prefix != "" && !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	h := &Handlers{
		users:       users,
		cfg:         cfg,
		social:      social,
		prefix:      prefix,
		hooks:       hooks,
		socialCache: &socialCache{},
	}
	if users != nil {
		if users.LoginIdentifier == "" && cfg.Login.Identifier != "" {
			users.LoginIdentifier = cfg.Login.Identifier
		}
		if users.PasswordConfirmationWithin == 0 {
			users.PasswordConfirmationWithin = h.ConfirmTTL()
		}
	}
	return h
}

// Prefix returns the normalized route prefix ("" or "/...").
func (h *Handlers) Prefix() string { return h.prefix }

// Config returns a copy of the auth config used by h.
func (h *Handlers) Config() config.Config {
	c := h.cfg
	c.Social.Providers = slices.Clone(h.cfg.Social.Providers)
	return c
}

// IdleTimeout returns the effective idle timeout duration (0 means disabled).
func (h *Handlers) IdleTimeout() time.Duration {
	if h.hooks.IdleTimeout > 0 {
		return h.hooks.IdleTimeout
	}
	if h.cfg.IdleTimeout.Minutes > 0 {
		return time.Duration(h.cfg.IdleTimeout.Minutes) * time.Minute
	}
	return 0
}

// ConfirmTTL returns the effective password confirmation validity window.
func (h *Handlers) ConfirmTTL() time.Duration {
	if h.hooks.ConfirmTTL > 0 {
		return h.hooks.ConfirmTTL
	}
	if h.cfg.PasswordConfirmation.WithinMinutes > 0 {
		return time.Duration(h.cfg.PasswordConfirmation.WithinMinutes) * time.Minute
	}
	return fgauth.DefaultPasswordConfirmationLifetime
}

func (h *Handlers) now() time.Time {
	if h.hooks.Now != nil {
		return h.hooks.Now()
	}
	return time.Now()
}

func (h *Handlers) logError(msg string, err error) {
	if h.hooks.LogError != nil && err != nil {
		h.hooks.LogError(msg, err)
	}
}

func (h *Handlers) audit(ctx context.Context, level, msg string, fields map[string]any) {
	if h.hooks.Audit != nil {
		h.hooks.Audit(ctx, AuditEvent{Level: level, Message: msg, Fields: fields})
	}
}

func loginLimitFor(cfg config.Config) rate.Limit {
	n := cfg.Throttle.LoginPerMinute
	if n <= 0 {
		n = 5
	}
	return rate.PerMinute(n)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func writeFieldErrs(w http.ResponseWriter, errs map[string]string) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"error": map[string]any{
			"code":    "validation",
			"message": "Check the highlighted fields.",
			"fields":  errs,
		},
	})
}

func writeHookErr(w http.ResponseWriter, err error) {
	var he *HTTPError
	if errors.As(err, &he) {
		status := he.Status
		if status == 0 {
			status = http.StatusInternalServerError
		}
		if len(he.Fields) > 0 {
			writeFieldErrs(w, he.Fields)
			return
		}
		writeErr(w, status, he.Code, he.Message)
		return
	}
	writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	return dec.Decode(v)
}

func isRateLimitErr(err error) bool {
	if err == nil {
		return false
	}
	var we *web.Error
	if errors.As(err, &we) && we.Status == http.StatusTooManyRequests {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "too many")
}

func sessionCSRF(s *session.Session) string {
	if s == nil {
		return ""
	}
	tok := s.Token()
	if tok != "" {
		return tok
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	tok = hex.EncodeToString(b[:])
	s.Put("_token", tok)
	return tok
}

func (h *Handlers) currentSession(r *http.Request) (*session.Session, *fgauth.User, bool) {
	ctx := r.Context()
	sess := fgauth.Session(ctx)
	if sess == nil {
		return nil, nil, false
	}
	u := lgauth.User[fgauth.User](ctx)
	if u == nil {
		return nil, nil, false
	}
	if !fgauth.CheckIdle(sess, h.now(), h.idleTimeoutFor(h.requestConfig(ctx))) {
		if wr := fgauth.WebRequest(ctx); wr != nil {
			_ = lgauth.Logout(wr)
		}
		return nil, nil, false
	}
	return sess, u, true
}

func (h *Handlers) requireAuth(w http.ResponseWriter, r *http.Request, checkCSRF bool) (*session.Session, *fgauth.User, bool) {
	sess, u, ok := h.currentSession(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
		return nil, nil, false
	}
	if checkCSRF && r.Method != http.MethodGet && r.Method != http.MethodHead {
		token := r.Header.Get("X-CSRF-Token")
		if token == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			if err := r.ParseForm(); err == nil {
				token = r.PostForm.Get("csrf")
			}
		}
		if token == "" || token != sessionCSRF(sess) {
			writeErr(w, http.StatusForbidden, "csrf", "Missing or invalid CSRF token.")
			return nil, nil, false
		}
	}
	return sess, u, true
}

func (h *Handlers) buildMe(r *http.Request, sess *session.Session, u *fgauth.User) (map[string]any, error) {
	if h.hooks.BuildMe != nil {
		return h.hooks.BuildMe(r, sess, u)
	}
	username := u.Name
	if username == "" {
		username = u.Email
	}
	return map[string]any{
		"user": map[string]any{
			"id":               u.ID,
			"username":         username,
			"name":             username,
			"email":            u.Email,
			"role":             u.Role,
			"twoFactorEnabled": u.TwoFactorCredentials() != nil,
			"emailVerified":    u.HasVerifiedEmail(),
		},
		"csrf": sessionCSRF(sess),
	}, nil
}

// AuthOptions handles GET /api/auth/options.
func (h *Handlers) AuthOptions() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		sp, ok := h.requireSocial(w, r)
		if !ok {
			return
		}
		names := []string{}
		if h.users != nil {
			names = append(names, "local")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"password":      names,
			"redirect":      h.hooks.Redirect,
			"dev":           h.hooks.Dev || h.requestConfig(r.Context()).DevSeed.Enabled,
			"remember":      h.users != nil && h.requestConfig(r.Context()).Remember.Enabled,
			"twoFactor":     h.users != nil && h.requestConfig(r.Context()).TwoFactor.Enabled,
			"passwordReset": h.users != nil && h.requestConfig(r.Context()).PasswordReset.Enabled,
			"social":        sp.list(),
		})
	}, nil)
}

// Login handles POST /api/auth/login.
func (h *Handlers) Login() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil {
			writeErr(w, http.StatusForbidden, "disabled", "Sign-in is not configured.")
			return
		}
		var body struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
			Remember bool   `json:"remember"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		login := strings.TrimSpace(body.Username)
		if login == "" {
			login = strings.TrimSpace(body.Email)
		}
		remember := body.Remember && h.requestConfig(r.Context()).Remember.Enabled
		attempt := wr
		if h.dynamicConfig() {
			attempt = wr.WithContext(fgauth.WithLoginIdentifier(wr.Context(), h.requestConfig(r.Context()).Login.Identifier))
		}
		err := lgauth.AttemptThrottled(attempt, login, body.Password, remember, loginLimitFor(h.requestConfig(r.Context())))
		if err == nil || errors.Is(err, lgauth.ErrTwoFactorRequired) {
			wr = attempt
		}
		if err != nil {
			if errors.Is(err, lgauth.ErrTwoFactorRequired) {
				writeJSON(w, http.StatusAccepted, map[string]any{"twoFactorRequired": true})
				return
			}
			if isRateLimitErr(err) {
				writeErr(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Wait a minute.")
				return
			}
			writeErr(w, http.StatusUnauthorized, "invalid_credentials", "These credentials do not match.")
			return
		}
		h.finishSignedIn(w, r, wr, http.StatusUnauthorized, "invalid_credentials", "These credentials do not match.")
	}, nil)
}

func (h *Handlers) finishSignedIn(w http.ResponseWriter, r *http.Request, wr *web.Request, missingStatus int, missingCode, missingMsg string) {
	sess := wr.Session()
	fgauth.TouchIdle(sess, h.now())
	u := lgauth.User[fgauth.User](wr.Context())
	if u == nil {
		writeErr(w, missingStatus, missingCode, missingMsg)
		return
	}
	req := r.WithContext(wr.Context())
	if h.hooks.AfterLogin != nil {
		ctx, err := h.hooks.AfterLogin(req, sess, u)
		if err != nil {
			writeHookErr(w, err)
			return
		}
		if ctx != nil {
			req = req.WithContext(ctx)
		}
	}
	me, err := h.buildMe(req, sess, u)
	if err != nil {
		writeHookErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, me)
}

// Logout handles POST /api/auth/logout.
func (h *Handlers) Logout() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if wr := fgauth.WebRequest(r.Context()); wr != nil {
			_ = lgauth.Logout(wr)
		}
		if h.hooks.AfterLogout != nil {
			h.hooks.AfterLogout(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}, nil)
}

// Me handles GET /api/auth/me.
func (h *Handlers) Me() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		sess, u, ok := h.currentSession(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
			return
		}
		me, err := h.buildMe(r, sess, u)
		if err != nil {
			writeHookErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, me)
	}, nil)
}
