package auth

import (
	"context"
	"time"

	"go.laravel.com/web"
)

type loginIdentifierKey struct{}
type confirmationWindowKey struct{}

type confirmationWindow struct {
	within time.Duration
}

// WithWebRequest stores r as the Laravel Go request bridged into ctx.
func WithWebRequest(ctx context.Context, r *web.Request) context.Context {
	return context.WithValue(ctx, webRequestKey{}, r)
}

// WithLoginIdentifier returns a context in which FindForLogin uses identifier
// ("email" or "emailOrName") instead of the shared Users.LoginIdentifier field.
func WithLoginIdentifier(ctx context.Context, identifier string) context.Context {
	return context.WithValue(ctx, loginIdentifierKey{}, identifier)
}

// WithPasswordConfirmation returns a context in which social linking and
// unlinking use within as the password confirmation window.
func WithPasswordConfirmation(ctx context.Context, within time.Duration) context.Context {
	return context.WithValue(ctx, confirmationWindowKey{}, confirmationWindow{within: within})
}
