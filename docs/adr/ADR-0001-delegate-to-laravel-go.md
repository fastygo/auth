# ADR-0001: Delegate authentication to Laravel Go

Status: proposed (2027-01-01)

## Context

`fastygo/core` implements its own sessions, login, rate limiting, password confirmation, idle state and MCP keys
(`meta/meta.go`, `meta/security.go`, `meta/mcp_keys.go`, `panel/panel.go`, `panel/security.go`, `auth/auth.go`).
`fastygo/server` has static bearer credentials (`pkg/httpapi/auth.go`). Neither module imports `go.laravel.com` today.
Laravel Go `v0.7.0` already ships these features, and a stable `v1.0.0` is expected soon.

## Decision

Use Laravel Go for everything it has. `fastygo/auth` only adds what is missing.

### Delegated to Laravel Go (do not reimplement)

| Feature | Laravel Go |
| --- | --- |
| Sessions, remember cookie | `session` (incl. `session.NewDatabaseStore`), `auth.Session` guard |
| Sign-in with throttling, session regeneration, hash upgrade | `auth.Attempt` |
| Password hashing (Argon2id) | `hash` |
| Password reset | `auth.SendResetLink`, `auth.ValidateResetToken` |
| Email verification | `auth.VerificationLink`, `auth.VerifyEmail`, `auth.RequireVerifiedEmail` |
| Two-factor authentication | `auth.TwoFactorAuthenticatable`, `auth.TwoFactorUpdater` |
| Password confirmation before sensitive actions | `auth.RequirePassword`, `auth.CurrentPasswordRule` |
| Authorization | `auth.Ability`, `auth.Can`, `auth.Authorize` |
| Rate limiting | `rate` |
| Encryption | `crypt` |
| Social sign-in | `auth/social` |
| Mail, notifications, queue | `mail`, `notification`, `queue` |

### Added by fastygo/auth

1. `Users` provider: implements `auth.Users[U]`, `auth.EmailVerifier[U]` and `auth.TwoFactorUpdater[U]` over the
   `fastygo/server` store (Entity v3 system collection `users`), SQLite, PostgreSQL, MariaDB.
2. Token guard: hashed-at-rest, prefixed, scoped, tenant-bound API and MCP tokens through `auth.Via` (`RequestGuard`).
   Replaces `core/meta/mcp_keys.go`.
3. Principal mapping: authenticated user to `domain.Principal` with tenant and roles.
4. Account lifecycle: export, erase, audit events (GDPR, 152-FZ).
5. Contract tests against the Laravel Go interfaces on every supported store.

Not verified yet and to be checked against `v1.0.0`: idle timeout and magic link (candidate: signed URLs in `urls`).
Added here only if the framework lacks them.

## Consequences

- `fastygo/core` deletes its own session store, login, throttling, password confirmation and MCP keys, and its panel
  runs inside the Laravel Go router so framework middleware applies.
- `fastygo/server` keeps static tokens only for the standalone headless binary; embedded use goes through the guard.
- Authfly (OIDC IdP, widgets) later sits on top of `fastygo/auth` instead of its own account code.
