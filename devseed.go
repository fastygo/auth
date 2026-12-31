package auth

import (
	"context"
	"errors"
	"os"
	"strings"

	"go.laravel.com/hash"
)

// DevSeedEnv is the explicit flag that enables the dev seed user. It must be
// "1" or "true".
const DevSeedEnv = "FASTYGO_AUTH_DEV_SEED"

// Dev credentials of the seed user, the same as the fastygo/core dev login.
const (
	DevAdminLogin    = "admin"
	DevAdminEmail    = "admin@localhost"
	DevAdminPassword = "admin@123"
)

// ErrDevSeedInProduction is returned when the dev seed is requested while
// APP_ENV is production.
var ErrDevSeedInProduction = errors.New("auth: the dev seed user is never created in production")

// DevSeedEnabled reports whether the dev seed may run: the explicit flag is
// on and the environment is not production. env looks up an environment
// variable, typically os.Getenv.
func DevSeedEnabled(env func(string) string) bool {
	if env == nil {
		env = os.Getenv
	}
	if strings.EqualFold(strings.TrimSpace(env("APP_ENV")), "production") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(env(DevSeedEnv))) {
	case "1", "true":
		return true
	}
	return false
}

// SeedDevAdmin creates the dev user admin / admin@123 (role admin) when the
// explicit dev flag is on and APP_ENV is not production. It returns false
// without writing when the flag is off, [ErrDevSeedInProduction] when the flag
// is on in production, and false when the user already exists. The password is
// hashed with Laravel Go's bcrypt hasher.
func (p *Users) SeedDevAdmin(ctx context.Context, env func(string) string) (bool, error) {
	if env == nil {
		env = os.Getenv
	}
	if !DevSeedEnabled(env) {
		if isOn(env(DevSeedEnv)) && strings.EqualFold(strings.TrimSpace(env("APP_ENV")), "production") {
			return false, ErrDevSeedInProduction
		}
		return false, nil
	}
	existing, err := p.FindForLogin(ctx, DevAdminLogin)
	if err != nil {
		return false, err
	}
	if existing != nil {
		return false, nil
	}
	if existing, err = p.FindByEmail(ctx, DevAdminEmail); err != nil || existing != nil {
		return false, err
	}
	hashed, err := hash.Hasher{}.Make(DevAdminPassword)
	if err != nil {
		return false, err
	}
	ts := now()
	_, err = p.db.ExecContext(ctx, p.bind(`INSERT INTO users (id, email, name, role, provider, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, 'admin', 'local', ?, ?, ?)`), NewULID(), DevAdminEmail, DevAdminLogin, hashed, ts, ts)
	if err != nil {
		return false, err
	}
	return true, nil
}

func isOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true
	}
	return false
}
