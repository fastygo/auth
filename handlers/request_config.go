package handlers

import (
	"context"
	"net/http"
	"time"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"go.laravel.com/web"
)

type requestConfigKey struct{}

type requestConfig struct {
	owner *Handlers
	cfg   config.Config
}

type featureGate struct {
	enabled func(config.Config) bool
	code    string
	message string
}

var (
	twoFactorGate = &featureGate{
		enabled: func(c config.Config) bool { return c.TwoFactor.Enabled },
		code:    "two_factor_unavailable",
		message: "Two-factor authentication is not available.",
	}
	passwordResetGate = &featureGate{
		enabled: func(c config.Config) bool { return c.PasswordReset.Enabled },
		code:    "password_reset_unavailable",
		message: "Password reset is not available.",
	}
	emailVerificationGate = &featureGate{
		enabled: func(c config.Config) bool { return c.EmailVerification.Enabled },
		code:    "email_verification_unavailable",
		message: "Email verification is not available.",
	}
)

func (h *Handlers) dynamicConfig() bool { return h.hooks.ConfigFor != nil }

func (h *Handlers) resolveConfig(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if h.hooks.ConfigFor == nil {
		return r, true
	}
	if rc, ok := r.Context().Value(requestConfigKey{}).(requestConfig); ok && rc.owner == h {
		return r, true
	}
	var cfg config.Config
	if cached, ok := r.Context().Value(idleConfigKey{}).(requestConfig); ok && cached.owner == h {
		cfg = cached.cfg
	} else {
		var err error
		cfg, err = h.hooks.ConfigFor(r)
		if err != nil {
			h.logError("resolve auth config", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return r, false
		}
	}
	// Social providers remain the ones configured in New.
	cfg.Social = h.cfg.Social
	ctx := context.WithValue(r.Context(), requestConfigKey{}, requestConfig{owner: h, cfg: cfg})
	ctx = fgauth.WithPasswordConfirmation(ctx, h.confirmTTLFor(cfg))
	if wr := fgauth.WebRequest(ctx); wr != nil {
		wctx := fgauth.WithPasswordConfirmation(wr.Context(), h.confirmTTLFor(cfg))
		ctx = fgauth.WithWebRequest(ctx, wr.WithContext(wctx))
	}
	return r.WithContext(ctx), true
}

func (h *Handlers) withConfig(next http.HandlerFunc, gate *featureGate) http.Handler {
	if h.hooks.ConfigFor == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, ok := h.resolveConfig(w, r)
		if !ok {
			return
		}
		if gate != nil && !gate.enabled(h.requestConfig(r.Context())) {
			writeErr(w, http.StatusNotImplemented, gate.code, gate.message)
			return
		}
		next(w, r)
	})
}

func (h *Handlers) webFeatureGate(next web.Handler, gate *featureGate) web.Handler {
	if h.hooks.ConfigFor == nil {
		return next
	}
	return func(r *web.Request) *web.Response {
		cached, ok := r.Context().Value(idleConfigKey{}).(requestConfig)
		cfg := cached.cfg
		var err error
		if !ok || cached.owner != h {
			cfg, err = h.hooks.ConfigFor(r.Request)
		}
		if err != nil {
			h.logError("resolve auth config", err)
			return web.JSON(map[string]any{"error": map[string]string{
				"code":    "internal",
				"message": "Something went wrong.",
			}}).WithStatus(http.StatusInternalServerError)
		}
		if !gate.enabled(cfg) {
			return web.JSON(map[string]any{"error": map[string]string{
				"code":    gate.code,
				"message": gate.message,
			}}).WithStatus(http.StatusNotImplemented)
		}
		return next(r)
	}
}

func (h *Handlers) requestConfig(ctx context.Context) config.Config {
	if rc, ok := ctx.Value(requestConfigKey{}).(requestConfig); ok && rc.owner == h {
		return rc.cfg
	}
	return h.cfg
}

func (h *Handlers) idleTimeoutFor(cfg config.Config) time.Duration {
	if h.hooks.IdleTimeout > 0 {
		return h.hooks.IdleTimeout
	}
	if cfg.IdleTimeout.Minutes > 0 {
		return time.Duration(cfg.IdleTimeout.Minutes) * time.Minute
	}
	return 0
}

func (h *Handlers) confirmTTLFor(cfg config.Config) time.Duration {
	if h.hooks.ConfirmTTL > 0 {
		return h.hooks.ConfirmTTL
	}
	if cfg.PasswordConfirmation.WithinMinutes > 0 {
		return time.Duration(cfg.PasswordConfirmation.WithinMinutes) * time.Minute
	}
	return fgauth.DefaultPasswordConfirmationLifetime
}

func (h *Handlers) requestConfirmTTL(ctx context.Context) time.Duration {
	return h.confirmTTLFor(h.requestConfig(ctx))
}

// IdleMiddleware enforces the idle timeout of each request's configuration.
// Use it after auth.Session and auth.SessionBridge when ConfigFor is set.
// Hooks.IdleTimeout still overrides the configuration when positive.
func (h *Handlers) IdleMiddleware() web.Middleware {
	return idleMiddleware{h: h}
}

type idleMiddleware struct{ h *Handlers }

func (m idleMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	h := m.h
	cfg := h.cfg
	if h.hooks.ConfigFor != nil {
		var err error
		if cached, ok := r.Context().Value(idleConfigKey{}).(requestConfig); ok && cached.owner == h {
			cfg = cached.cfg
		} else {
			cfg, err = h.hooks.ConfigFor(r.Request)
		}
		if err != nil {
			h.logError("resolve auth config", err)
			return web.JSON(map[string]any{"error": map[string]string{
				"code":    "internal",
				"message": "Something went wrong.",
			}}).WithStatus(http.StatusInternalServerError)
		}
	}
	if h.hooks.ConfigFor != nil {
		inner := next
		next = func(req *web.Request) *web.Response {
			return inner(req.WithContext(context.WithValue(req.Context(), idleConfigKey{}, requestConfig{owner: h, cfg: cfg})))
		}
	}
	return fgauth.IdleTimeout{Timeout: h.idleTimeoutFor(cfg), Now: h.hooks.Now}.Handle(r, next)
}

type idleConfigKey struct{}
