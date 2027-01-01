package handlers

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	fgauth "github.com/fastygo/auth"
	"github.com/fastygo/auth/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Mount registers all JSON auth endpoints, custom social callback paths, and
// Laravel Go named routes ("two-factor.challenge", "password.reset",
// "verification.verify") on r under h.Prefix().
func Mount(r *routing.Router, h *Handlers, mw ...web.Middleware) {
	base := h.Prefix()
	buf := func(hh http.Handler) web.Handler { return fgauth.BufferedHandler(hh) }

	r.Get(base+"/api/auth/options", buf(h.AuthOptions())).Middleware(mw...)
	r.Post(base+"/api/auth/login", buf(h.Login())).Middleware(mw...)
	r.Post(base+"/api/auth/logout", buf(h.Logout())).Middleware(mw...)
	r.Get(base+"/api/auth/me", buf(h.Me())).Middleware(mw...)
	r.Get(base+"/api/auth/confirm", buf(h.ConfirmStatus())).Middleware(mw...)
	r.Post(base+"/api/auth/confirm", buf(h.ConfirmPassword())).Middleware(mw...)

	r.Post(base+"/api/profile/password", buf(h.ProfilePassword())).Middleware(mw...)
	r.Post(base+"/api/profile/email", buf(h.ProfileEmail())).Middleware(mw...)

	// Laravel Go requires a route named "two-factor.challenge" at startup
	// whenever the registered user type implements TwoFactorAuthenticatable.
	if h.dynamicConfig() || h.cfg.TwoFactor.Enabled {
		r.Post(base+"/api/auth/two-factor-challenge", buf(h.TwoFactorChallenge())).Middleware(mw...)
		r.Post(base+"/api/profile/two-factor/enable", buf(h.TwoFactorEnable())).Middleware(mw...)
		r.Post(base+"/api/profile/two-factor/confirm", buf(h.TwoFactorConfirm())).Middleware(mw...)
		r.Post(base+"/api/profile/two-factor/disable", buf(h.TwoFactorDisable())).Middleware(mw...)
		r.Post(base+"/api/profile/two-factor/recovery-codes", buf(h.TwoFactorRecoveryCodes())).Middleware(mw...)
		r.Get(base+"/two-factor-challenge", h.webFeatureGate(func(_ *web.Request) *web.Response {
			return web.JSON(map[string]any{"twoFactorRequired": true}).WithStatus(http.StatusAccepted)
		}, twoFactorGate)).Name("two-factor.challenge").Middleware(mw...)
	} else {
		r.Get(base+"/two-factor-challenge", func(_ *web.Request) *web.Response {
			return web.JSON(map[string]any{"error": map[string]string{
				"code":    "two_factor_unavailable",
				"message": "Two-factor authentication is not available.",
			}}).WithStatus(http.StatusNotImplemented)
		}).Name("two-factor.challenge").Middleware(mw...)
	}

	if h.dynamicConfig() || h.cfg.PasswordReset.Enabled {
		r.Post(base+"/api/auth/forgot-password", buf(h.ForgotPassword())).Middleware(mw...)
		r.Post(base+"/api/auth/reset-password", buf(h.ResetPassword())).Middleware(mw...)
		r.Get(base+"/reset-password/{token}", h.webFeatureGate(func(req *web.Request) *web.Response {
			return web.JSON(map[string]any{
				"token": req.PathValue("token"),
				"email": req.URL.Query().Get("email"),
			})
		}, passwordResetGate)).Name("password.reset").Middleware(mw...)
	}

	if h.dynamicConfig() || h.cfg.EmailVerification.Enabled {
		r.Post(base+"/api/auth/email/verification-notification", buf(h.VerificationSend())).Middleware(mw...)
		r.Get(base+"/api/auth/email/verify/{id}/{hash}", buf(h.VerifyEmail())).Name("verification.verify").Middleware(mw...)
	}

	r.Get(base+"/api/auth/social/{provider}/redirect", buf(h.SocialRedirect())).Middleware(mw...)
	r.Get(base+"/api/auth/social/{provider}/callback", buf(h.SocialCallback())).Middleware(mw...)
	r.Get(base+"/api/profile/social", buf(h.SocialStatus())).Middleware(mw...)
	r.Post(base+"/api/profile/social/{provider}/connect", buf(h.SocialConnect())).Middleware(mw...)
	r.Post(base+"/api/profile/social/disconnect", buf(h.SocialDisconnect())).Middleware(mw...)

	if h.SocialEnabled() || h.dynamicConfig() {
		seen := []string{}
		mountProviders := []config.SocialProvider{}
		if h.SocialEnabled() {
			mountProviders = append(mountProviders, h.cfg.Social.Providers...)
		}
		if h.dynamicConfig() {
			// Builtin providers need no framework registration, so mount their
			// default callback paths for any tenant configuration.
			for _, name := range []string{"google", "github", "microsoft"} {
				mountProviders = append(mountProviders, config.SocialProvider{Name: name})
			}
		}
		for _, sp := range mountProviders {
			p := "/auth/" + sp.Name + "/callback"
			if sp.RedirectURL != "" {
				u, err := url.Parse(sp.RedirectURL)
				if err != nil || u.Path == "" {
					continue
				}
				p = u.Path
			}
			if p == base+"/api/auth/social/"+sp.Name+"/callback" || slices.Contains(seen, p) ||
				!strings.HasPrefix(p, "/") || strings.ContainsAny(p, "{}") {
				continue
			}
			if p == base || p == base+"/" || p == base+"/two-factor-challenge" {
				continue
			}
			seen = append(seen, p)
			r.Get(p, buf(h.SocialCallbackFor(sp.Name))).Middleware(mw...)
		}
	}
}

// Handler returns a standard http.ServeMux with every JSON auth endpoint
// mounted under h.Prefix(). Hosts with their own http.ServeMux can also mount
// individual handlers directly.
func (h *Handlers) Handler() http.Handler {
	base := h.Prefix()
	m := http.NewServeMux()
	m.Handle("GET "+base+"/api/auth/options", h.AuthOptions())
	m.Handle("POST "+base+"/api/auth/login", h.Login())
	m.Handle("POST "+base+"/api/auth/logout", h.Logout())
	m.Handle("GET "+base+"/api/auth/me", h.Me())
	m.Handle("GET "+base+"/api/auth/confirm", h.ConfirmStatus())
	m.Handle("POST "+base+"/api/auth/confirm", h.ConfirmPassword())
	m.Handle("POST "+base+"/api/profile/password", h.ProfilePassword())
	m.Handle("POST "+base+"/api/profile/email", h.ProfileEmail())
	if h.dynamicConfig() || h.cfg.TwoFactor.Enabled {
		m.Handle("POST "+base+"/api/auth/two-factor-challenge", h.TwoFactorChallenge())
		m.Handle("POST "+base+"/api/profile/two-factor/enable", h.TwoFactorEnable())
		m.Handle("POST "+base+"/api/profile/two-factor/confirm", h.TwoFactorConfirm())
		m.Handle("POST "+base+"/api/profile/two-factor/disable", h.TwoFactorDisable())
		m.Handle("POST "+base+"/api/profile/two-factor/recovery-codes", h.TwoFactorRecoveryCodes())
	}
	if h.dynamicConfig() || h.cfg.PasswordReset.Enabled {
		m.Handle("POST "+base+"/api/auth/forgot-password", h.ForgotPassword())
		m.Handle("POST "+base+"/api/auth/reset-password", h.ResetPassword())
	}
	if h.dynamicConfig() || h.cfg.EmailVerification.Enabled {
		m.Handle("POST "+base+"/api/auth/email/verification-notification", h.VerificationSend())
		m.Handle("GET "+base+"/api/auth/email/verify/{id}/{hash}", h.VerifyEmail())
	}
	m.Handle("GET "+base+"/api/auth/social/{provider}/redirect", h.SocialRedirect())
	m.Handle("GET "+base+"/api/auth/social/{provider}/callback", h.SocialCallback())
	m.Handle("GET "+base+"/api/profile/social", h.SocialStatus())
	m.Handle("POST "+base+"/api/profile/social/{provider}/connect", h.SocialConnect())
	m.Handle("POST "+base+"/api/profile/social/disconnect", h.SocialDisconnect())
	return m
}
