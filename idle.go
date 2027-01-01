package auth

import (
	"time"

	lgauth "go.laravel.com/auth"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// IdleLastSeenKey is the session key recording the last activity timestamp in
// UTC Unix milliseconds. It matches fastygo/core's panel.last_seen key.
const IdleLastSeenKey = "panel.last_seen"

// TouchIdle records now as the last activity timestamp in the Laravel Go
// session.
func TouchIdle(s *session.Session, now time.Time) {
	if s == nil {
		return
	}
	s.Put(IdleLastSeenKey, now.UTC().UnixMilli())
}

// CheckIdle reports whether the Laravel Go session has remained active within
// timeout. When active, it refreshes the last-seen timestamp and returns true.
// When timeout is non-positive, it refreshes the timestamp and returns true.
// When the idle window has elapsed, it returns false without refreshing so the
// caller can log the user out (including clearing any remember-me cookie).
func CheckIdle(s *session.Session, now time.Time, timeout time.Duration) bool {
	if s == nil {
		return false
	}
	if timeout <= 0 {
		TouchIdle(s, now)
		return true
	}
	lastMs, ok := s.Value[int64](IdleLastSeenKey)
	if !ok {
		if f, fok := s.Value[float64](IdleLastSeenKey); fok {
			lastMs, ok = int64(f), true
		}
	}
	if ok && lastMs > 0 {
		if now.UTC().Sub(time.UnixMilli(lastMs).UTC()) >= timeout {
			return false
		}
	}
	TouchIdle(s, now)
	return true
}

// IdleTimeout is a Laravel Go web middleware that enforces an idle timeout for
// signed-in [User] sessions. When a signed-in session has been idle for Timeout
// or longer, it logs the user out via [lgauth.Logout] (clearing any remember-me
// cookie) before invoking next. A non-positive Timeout disables the check.
// Attach it after auth.Session[auth.User] and SessionBridge.
type IdleTimeout struct {
	Timeout time.Duration
	// Now optionally supplies the clock. When nil, time.Now is used.
	Now func() time.Time
}

// Handle implements web.Middleware.
func (m IdleTimeout) Handle(r *web.Request, next web.Next) *web.Response {
	if m.Timeout > 0 && r.HasSession() && lgauth.User[User](r.Context()) != nil {
		now := time.Now
		if m.Now != nil {
			now = m.Now
		}
		if !CheckIdle(r.Session(), now(), m.Timeout) {
			_ = lgauth.Logout(r)
		}
	}
	return next(r)
}
