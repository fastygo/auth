package auth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// DefaultPasswordConfirmationLifetime matches go.laravel.com/auth.RequirePassword's
// default three-hour window.
const DefaultPasswordConfirmationLifetime = 3 * time.Hour

// passwordConfirmedAtKey is the session key written by go.laravel.com/auth.ConfirmPassword
// and read by go.laravel.com/auth.RequirePassword.
const passwordConfirmedAtKey = "auth.password_confirmed_at"

// ErrNoSession reports that the request context carries no Laravel Go session
// (for example SessionBridge was not attached to the route).
var ErrNoSession = errors.New("auth: no session in context")

// ErrPasswordConfirmationRequired reports that the user has not confirmed
// their password within the required window.
var ErrPasswordConfirmationRequired = errors.New("auth: password confirmation required")

type sessionKey struct{}
type webRequestKey struct{}

// SessionBridge copies the Laravel Go session and *web.Request onto the request
// context so a standard http.Handler mounted via routing.Router.Handle can call
// [RequirePasswordConfirmed], [Session], and [WebRequest]. Attach it after
// session middleware and auth.Session.
type SessionBridge struct{}

// Handle implements web.Middleware.
func (SessionBridge) Handle(r *web.Request, next web.Next) *web.Response {
	ctx := context.WithValue(r.Context(), webRequestKey{}, r)
	if r.HasSession() {
		ctx = context.WithValue(ctx, sessionKey{}, r.Session())
	}
	return next(r.WithContext(ctx))
}

// Session returns the Laravel Go session bridged into ctx, or nil.
func Session(ctx context.Context) *session.Session {
	s, _ := ctx.Value(sessionKey{}).(*session.Session)
	return s
}

// WebRequest returns the Laravel Go *web.Request bridged into ctx, or nil.
func WebRequest(ctx context.Context) *web.Request {
	r, _ := ctx.Value(webRequestKey{}).(*web.Request)
	return r
}

func sessionFrom(ctx context.Context) *session.Session {
	return Session(ctx)
}

// BufferedHandler runs a standard http.Handler synchronously inside a Laravel Go
// web.Handler and returns a buffered *web.Response. Unlike web.WrapHandler
// (which defers ServeHTTP to res.stream after middleware unwinds), BufferedHandler
// executes h before auth.Session and session.Middleware finalize remember cookies
// and persist the session to the database.
func BufferedHandler(h http.Handler) web.Handler {
	return func(r *web.Request) *web.Response {
		ctx := context.WithValue(r.Context(), webRequestKey{}, r)
		if r.HasSession() {
			ctx = context.WithValue(ctx, sessionKey{}, r.Session())
		}
		req := r.Request.WithContext(ctx)
		rec := &bufferedResponse{header: make(http.Header)}
		h.ServeHTTP(rec, req)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		return &web.Response{
			Status: status,
			Header: rec.header,
			Body:   rec.body.Bytes(),
		}
	}
}

type bufferedResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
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

// ClearPasswordConfirmation removes the password confirmation timestamp from
// the current session (e.g. when impersonation changes the active identity).
func ClearPasswordConfirmation(ctx context.Context) {
	if s := sessionFrom(ctx); s != nil {
		s.Forget(passwordConfirmedAtKey)
	}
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
