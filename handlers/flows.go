package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	fgauth "github.com/fastygo/auth"
	lgauth "go.laravel.com/auth"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
)

const (
	confirmationAttemptLimit  = 5
	confirmationAttemptWindow = 15 * time.Minute
)

func (h *Handlers) confirmation(ctx context.Context) (time.Time, bool, error) {
	ttl := h.requestConfirmTTL(ctx)
	now := h.now()
	err := fgauth.RequirePasswordConfirmed[fgauth.User](ctx, ttl, now)
	if err == nil {
		return now.Add(ttl), true, nil
	}
	if errors.Is(err, fgauth.ErrPasswordConfirmationRequired) || errors.Is(err, lgauth.ErrUnauthenticated) || errors.Is(err, fgauth.ErrNoSession) {
		return time.Time{}, false, nil
	}
	return time.Time{}, false, err
}

// IsConfirmed reports whether the session has recently re-confirmed its
// password.
func (h *Handlers) IsConfirmed(ctx context.Context) bool {
	_, ok, err := h.confirmation(ctx)
	return err == nil && ok
}

// RequireConfirmation enforces a recent password confirmation for a sensitive
// action. It writes the JSON error response and returns false when the action
// must not proceed.
func (h *Handlers) RequireConfirmation(w http.ResponseWriter, r *http.Request) bool {
	r, resolved := h.resolveConfig(w, r)
	if !resolved {
		return false
	}
	_, ok, err := h.confirmation(r.Context())
	if err != nil {
		h.logError("read password confirmation", err)
		writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
		return false
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "password_confirmation_required", "Confirm your password to continue.")
		return false
	}
	return true
}

// ConfirmStatus handles GET /api/auth/confirm.
func (h *Handlers) ConfirmStatus() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.requireAuth(w, r, false); !ok {
			return
		}
		exp, ok, err := h.confirmation(r.Context())
		if err != nil {
			h.logError("read password confirmation", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		resp := map[string]any{"confirmed": ok}
		if ok {
			resp["expiresAt"] = exp.UTC().Format(time.RFC3339)
		}
		writeJSON(w, http.StatusOK, resp)
	}, nil)
}

// ConfirmPassword handles POST /api/auth/confirm.
func (h *Handlers) ConfirmPassword() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		sess, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil {
			writeErr(w, http.StatusInternalServerError, "no_session", "Session middleware is not configured.")
			return
		}
		var body struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || body.Password == "" {
			writeErr(w, http.StatusBadRequest, "bad_request", "Password is required.")
			return
		}
		username := u.Name
		if username == "" {
			username = u.Email
		}
		if h.hooks.ActorUsername != nil {
			if actor := h.hooks.ActorUsername(r.Context(), sess, u); actor != "" {
				username = actor
			}
		}
		rateKey := "panel:confirm:" + strings.ToLower(strings.TrimSpace(username))
		if _, err := rate.Attempt(r.Context(), rateKey, rate.Per(confirmationAttemptLimit, confirmationAttemptWindow)); err != nil {
			w.Header().Set("Retry-After", strconv.Itoa(int(confirmationAttemptWindow.Seconds())))
			writeErr(w, http.StatusTooManyRequests, "confirmation_rate_limited", "Too many password confirmation attempts. Try again later.")
			return
		}
		if err := lgauth.ConfirmPassword(wr, body.Password); err != nil {
			fgauth.ClearPasswordConfirmation(r.Context())
			h.audit(context.WithoutCancel(r.Context()), "warning", "password confirmation failed", map[string]any{"username": username})
			writeErr(w, http.StatusUnauthorized, "invalid_credentials", "Invalid password.")
			return
		}
		_ = rate.Clear(r.Context(), rateKey)
		exp := h.now().Add(h.requestConfirmTTL(r.Context()))
		writeJSON(w, http.StatusOK, map[string]any{
			"confirmed": true,
			"expiresAt": exp.UTC().Format(time.RFC3339),
		})
	}, nil)
}

// TwoFactorChallenge handles POST /api/auth/two-factor-challenge.
func (h *Handlers) TwoFactorChallenge() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if !h.requestConfig(r.Context()).TwoFactor.Enabled {
			writeErr(w, http.StatusNotImplemented, "two_factor_unavailable", "Two-factor authentication is not available.")
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil {
			writeErr(w, http.StatusInternalServerError, "no_session", "Session middleware is not configured.")
			return
		}
		var body struct {
			Code         string `json:"code"`
			RecoveryCode string `json:"recoveryCode"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		code := strings.TrimSpace(body.Code)
		if code == "" {
			code = strings.TrimSpace(body.RecoveryCode)
		}
		if code == "" {
			writeErr(w, http.StatusBadRequest, "bad_request", "Verification code is required.")
			return
		}
		if err := lgauth.CompleteTwoFactorChallenge(wr, code); err != nil {
			if isRateLimitErr(err) {
				writeErr(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Wait a minute.")
				return
			}
			if errors.Is(err, lgauth.ErrUnauthenticated) {
				writeErr(w, http.StatusUnauthorized, "challenge_expired", "Your sign-in challenge expired. Sign in again.")
				return
			}
			writeErr(w, http.StatusUnprocessableEntity, "invalid_code", "The verification code is invalid.")
			return
		}
		h.finishSignedIn(w, r, wr, http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
	}, twoFactorGate)
}

// TwoFactorEnable handles POST /api/profile/two-factor/enable.
func (h *Handlers) TwoFactorEnable() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.requireAuth(w, r, true); !ok {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).TwoFactor.Enabled {
			writeErr(w, http.StatusNotImplemented, "two_factor_unavailable", "Two-factor authentication is not available.")
			return
		}
		if err := lgauth.EnableTwoFactor(wr); err != nil {
			h.logError("enable two-factor", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		setup, err := lgauth.PendingTwoFactorSetup(wr)
		if err != nil {
			h.logError("pending two-factor setup", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		if setup == nil {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": true})
			return
		}
		svg, err := setup.QRCodeSVG()
		if err != nil {
			h.logError("two-factor qr svg", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"secret":     setup.Secret(),
			"otpauthUrl": setup.OTPAuthURL(),
			"qrSvg":      svg,
		})
	}, twoFactorGate)
}

// TwoFactorConfirm handles POST /api/profile/two-factor/confirm.
func (h *Handlers) TwoFactorConfirm() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).TwoFactor.Enabled {
			writeErr(w, http.StatusNotImplemented, "two_factor_unavailable", "Two-factor authentication is not available.")
			return
		}
		var body struct {
			Code string `json:"code"`
		}
		if err := decodeJSON(r, &body); err != nil || strings.TrimSpace(body.Code) == "" {
			writeErr(w, http.StatusBadRequest, "bad_request", "Verification code is required.")
			return
		}
		if err := lgauth.ConfirmTwoFactor(wr, strings.TrimSpace(body.Code)); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "invalid_code", "The verification code is invalid.")
			return
		}
		codes := h.loadRecoveryCodes(r.Context(), u.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recoveryCodes": codes})
	}, twoFactorGate)
}

// TwoFactorDisable handles POST /api/profile/two-factor/disable.
func (h *Handlers) TwoFactorDisable() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.requireAuth(w, r, true); !ok {
			return
		}
		if !h.RequireConfirmation(w, r) {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).TwoFactor.Enabled {
			writeErr(w, http.StatusNotImplemented, "two_factor_unavailable", "Two-factor authentication is not available.")
			return
		}
		if err := lgauth.DisableTwoFactor(wr); err != nil {
			h.logError("disable two-factor", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}, twoFactorGate)
}

// TwoFactorRecoveryCodes handles POST /api/profile/two-factor/recovery-codes.
func (h *Handlers) TwoFactorRecoveryCodes() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		if !h.RequireConfirmation(w, r) {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).TwoFactor.Enabled {
			writeErr(w, http.StatusNotImplemented, "two_factor_unavailable", "Two-factor authentication is not available.")
			return
		}
		if err := lgauth.RegenerateRecoveryCodes(wr); err != nil {
			h.logError("regenerate recovery codes", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		codes := h.loadRecoveryCodes(r.Context(), u.ID)
		writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
	}, twoFactorGate)
}

func (h *Handlers) loadRecoveryCodes(ctx context.Context, userID string) []string {
	var codes []string
	if fresh, err := h.users.Find(ctx, userID); err == nil && fresh != nil && fresh.TwoFactorCredentials() != nil {
		codes = fresh.TwoFactorCredentials().RecoveryCodes()
	}
	if codes == nil {
		codes = []string{}
	}
	return codes
}

// ForgotPassword handles POST /api/auth/forgot-password.
func (h *Handlers) ForgotPassword() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).PasswordReset.Enabled {
			writeErr(w, http.StatusNotImplemented, "password_reset_unavailable", "Password reset is not available.")
			return
		}
		var body struct {
			Email string `json:"email"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		email := strings.TrimSpace(body.Email)
		if email == "" || !strings.Contains(email, "@") {
			writeFieldErrs(w, map[string]string{"email": "invalid"})
			return
		}
		var err error
		if h.hooks.SendResetEmail != nil {
			err = lgauth.SendResetLinkWith[fgauth.User](wr, email, h.hooks.SendResetEmail)
		} else {
			err = lgauth.SendResetLink[fgauth.User](wr, email)
		}
		if err != nil {
			h.logError("send password reset link", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": "If an account matches that email, a password reset link has been sent.",
		})
	}, passwordResetGate)
}

// ResetPassword handles POST /api/auth/reset-password.
func (h *Handlers) ResetPassword() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).PasswordReset.Enabled {
			writeErr(w, http.StatusNotImplemented, "password_reset_unavailable", "Password reset is not available.")
			return
		}
		var body struct {
			Email    string `json:"email"`
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		errs := map[string]string{}
		email := strings.TrimSpace(body.Email)
		token := strings.TrimSpace(body.Token)
		if email == "" || !strings.Contains(email, "@") {
			errs["email"] = "invalid"
		}
		if token == "" {
			errs["token"] = "required"
		}
		if len(body.Password) < 8 {
			errs["password"] = "min 8 characters"
		}
		if len(errs) > 0 {
			writeFieldErrs(w, errs)
			return
		}
		if _, err := lgauth.ResetPassword[fgauth.User](wr, email, token, body.Password); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "invalid_token", "This password reset token is invalid or has expired.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}, passwordResetGate)
}

// ProfilePassword handles POST /api/profile/password.
func (h *Handlers) ProfilePassword() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		if h.hooks.ChangePassword == nil && h.users == nil {
			writeErr(w, http.StatusNotImplemented, "auth_provider_unsupported", "Password changes are managed by your identity provider.")
			return
		}
		var body struct {
			CurrentPassword string `json:"currentPassword"`
			NewPassword     string `json:"newPassword"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		errs := map[string]string{}
		if strings.TrimSpace(body.CurrentPassword) == "" {
			errs["currentPassword"] = "required"
		}
		if len(body.NewPassword) < 8 {
			errs["newPassword"] = "min 8 characters"
		}
		if len(errs) > 0 {
			writeFieldErrs(w, errs)
			return
		}
		if h.hooks.ChangePassword != nil {
			if err := h.hooks.ChangePassword(r.Context(), u, body.CurrentPassword, body.NewPassword); err != nil {
				if errors.Is(err, ErrInvalidCredentials) {
					writeErr(w, http.StatusForbidden, "invalid_password", "Current password is incorrect.")
					return
				}
				writeHookErr(w, err)
				return
			}
		} else {
			wr := fgauth.WebRequest(r.Context())
			if wr == nil || !lgauth.CheckPassword(wr, body.CurrentPassword) {
				writeErr(w, http.StatusForbidden, "invalid_password", "Current password is incorrect.")
				return
			}
			if err := lgauth.UpdatePassword(wr, body.NewPassword); err != nil {
				h.logError("update password", err)
				writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
				return
			}
		}
		csrf := ""
		if sess := fgauth.Session(r.Context()); sess != nil {
			csrf = sess.Token()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf": csrf})
	}, nil)
}

// ProfileEmail handles POST /api/profile/email.
func (h *Handlers) ProfileEmail() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		if h.hooks.ChangeEmail == nil && h.users == nil {
			writeErr(w, http.StatusNotImplemented, "auth_provider_unsupported", "Email changes are managed by your identity provider.")
			return
		}
		var body struct {
			CurrentPassword string `json:"currentPassword"`
			Email           string `json:"email"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Invalid request.")
			return
		}
		errs := map[string]string{}
		if strings.TrimSpace(body.CurrentPassword) == "" {
			errs["currentPassword"] = "required"
		}
		email := strings.TrimSpace(body.Email)
		if email == "" || !strings.Contains(email, "@") {
			errs["email"] = "invalid"
		}
		if len(errs) > 0 {
			writeFieldErrs(w, errs)
			return
		}
		if h.hooks.ChangeEmail != nil {
			if err := h.hooks.ChangeEmail(r.Context(), u, body.CurrentPassword, email); err != nil {
				if errors.Is(err, ErrInvalidCredentials) {
					writeErr(w, http.StatusForbidden, "invalid_password", "Current password is incorrect.")
					return
				}
				writeHookErr(w, err)
				return
			}
		} else {
			wr := fgauth.WebRequest(r.Context())
			if wr == nil || !lgauth.CheckPassword(wr, body.CurrentPassword) {
				writeErr(w, http.StatusForbidden, "invalid_password", "Current password is incorrect.")
				return
			}
			if err := h.users.UpdateEmail(r.Context(), u, email); err != nil {
				h.logError("update email", err)
				writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
				return
			}
		}
		if h.hooks.AfterEmailChange != nil {
			h.hooks.AfterEmailChange(r.Context(), u, email)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email})
	}, nil)
}

// VerificationSend handles POST /api/auth/email/verification-notification.
func (h *Handlers) VerificationSend() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		_, u, ok := h.requireAuth(w, r, true)
		if !ok {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).EmailVerification.Enabled {
			writeErr(w, http.StatusNotImplemented, "email_verification_unavailable", "Email verification is not available.")
			return
		}
		var err error
		if h.hooks.SendVerificationEmail != nil {
			err = lgauth.SendVerificationLinkWith(wr, u, h.hooks.SendVerificationEmail)
		} else {
			err = lgauth.SendVerificationLink(wr, u)
		}
		if err != nil {
			h.logError("send verification email", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "verified": u.HasVerifiedEmail()})
	}, emailVerificationGate)
}

// VerifyEmail handles GET /api/auth/email/verify/{id}/{hash} (named
// "verification.verify").
func (h *Handlers) VerifyEmail() http.Handler {
	return h.withConfig(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.requireAuth(w, r, false); !ok {
			return
		}
		wr := fgauth.WebRequest(r.Context())
		if wr == nil || h.users == nil || !h.requestConfig(r.Context()).EmailVerification.Enabled {
			writeErr(w, http.StatusNotImplemented, "email_verification_unavailable", "Email verification is not available.")
			return
		}
		if _, err := lgauth.VerifyEmail[fgauth.User](wr); err != nil {
			if errors.Is(err, lgauth.ErrUnauthenticated) {
				writeErr(w, http.StatusUnauthorized, "unauthenticated", "Sign in to continue.")
				return
			}
			if errors.Is(err, lgauth.ErrInvalidVerificationLink) || errors.Is(err, urls.ErrExpired) || errors.Is(err, urls.ErrInvalidSignature) {
				writeErr(w, http.StatusForbidden, "invalid_verification_link", "This verification link is invalid or has expired.")
				return
			}
			h.logError("verify email", err)
			writeErr(w, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "verified": true})
	}, emailVerificationGate)
}
