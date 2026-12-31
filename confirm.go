package auth

import (
	"context"
	"errors"
	"time"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// passwordConfirmedAtKey is the session key Laravel Go writes in
// auth.ConfirmPassword and reads in auth.RequirePassword. It is unexported in
// v0.7.0; the value is the one laraveltest.Client.PasswordConfirmed writes.
const passwordConfirmedAtKey = "auth.password_confirmed_at"

// DefaultPasswordConfirmationLifetime is the lifetime auth.RequirePassword
// uses when RequirePassword.Within is not positive.
const DefaultPasswordConfirmationLifetime = 3 * time.Hour

var (
	// ErrPasswordConfirmationRequired means the user has not confirmed the
	// password recently. Laravel Go answers 423 Locked for JSON requests.
	ErrPasswordConfirmationRequired = errors.New("auth: password confirmation required")
	// ErrNoSession means the request did not pass through the Laravel Go
	// session and auth middleware, or [SessionBridge] is not installed on its
	// route.
	ErrNoSession = errors.New("auth: no Laravel Go session on this request")
)

type sessionKey struct{}

// SessionBridge is Laravel Go middleware for routes that mount a plain
// http.Handler (for example the fastygo/core panel through web.WrapHandler).
// It puts the request's Laravel Go session into the request context, so the
// wrapped handler can call [PasswordConfirmed] and [RequirePasswordConfirmed]
// with its *http.Request context. Put it after middleware.StartSession and
// auth.Session.
//
// Register the route with routing.Router.Handle so the body is not parsed and
// buffered by the framework.
type SessionBridge struct{}

// Handle implements web.Middleware.
func (SessionBridge) Handle(r *web.Request, next web.Next) *web.Response {
	if r.HasSession() {
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, r.Session()))
	}
	return next(r)
}

func sessionFrom(ctx context.Context) *session.Session {
	s, _ := ctx.Value(sessionKey{}).(*session.Session)
	return s
}

// PasswordConfirmed reports whether the signed-in user confirmed the password
// within the given duration, reading the same session value as
// auth.RequirePassword. A non-positive within means
// [DefaultPasswordConfirmationLifetime]. now is the current time; pass
// time.Now() unless testing.
func PasswordConfirmed(ctx context.Context, within time.Duration, now time.Time) (bool, error) {
	s := sessionFrom(ctx)
	if s == nil {
		return false, ErrNoSession
	}
	if within <= 0 {
		within = DefaultPasswordConfirmationLifetime
	}
	confirmedAt, ok := s.Value[time.Time](passwordConfirmedAtKey)
	if !ok || confirmedAt.IsZero() {
		return false, nil
	}
	age := now.Sub(confirmedAt)
	return age >= 0 && age < within, nil
}

// RequirePasswordConfirmed is the check a host handler calls before a
// sensitive action inside its own router. It returns
// lgauth.ErrUnauthenticated for a guest, [ErrNoSession] when the session is
// not reachable, [ErrPasswordConfirmationRequired] when confirmation is
// missing or stale, and nil when the action may proceed.
func RequirePasswordConfirmed[U lgauth.Authenticatable](ctx context.Context, within time.Duration, now time.Time) error {
	if sessionFrom(ctx) == nil {
		return ErrNoSession
	}
	if lgauth.User[U](ctx) == nil {
		return lgauth.ErrUnauthenticated
	}
	ok, err := PasswordConfirmed(ctx, within, now)
	if err != nil {
		return err
	}
	if !ok {
		return ErrPasswordConfirmationRequired
	}
	return nil
}
