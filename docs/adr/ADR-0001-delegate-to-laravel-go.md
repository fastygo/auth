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

## A1: provider, schema and findings (2027-01-01)

Status: A1 implemented. Source of truth read: `go.laravel.com` v0.7.0, `fastygo/laravel-starter` 07dd89f,
`fastygo/server` c79e776. Tungsten (`tungstengo/tungsten`) was read only as a reference for ideas; no Tungsten code is imported.

### Storage decision

`fastygo/auth` uses the Entity v3 system tables of `fastygo/laravel-starter` and creates no tables of its own.
Tables are created only by the starter's Entity v3 migrations. `session.CreateTable` of v0.7.0 is never called:
it declares `sessions.user_id` through `ForeignID` (BIGINT), while Entity v3 stores TEXT ULIDs, which fails on
PostgreSQL (22P02). Tests create the tables with `SystemTablesDDL` (same shape as
`2026_12_19_000000_create_system_tables`) and then run `RememberTokenDDL` (`ALTER TABLE users ADD COLUMN
remember_token TEXT NULL`, the shape of `2027_01_01_000000_add_remember_token_to_users`).

| Table | Laravel Go v0.7.0 expects | Entity v3 (laravel-starter) | Decision |
| --- | --- | --- | --- |
| `sessions` | `id`, `user_id` nullable, `ip_address`, `user_agent`, `payload`, `last_activity` | same names; `user_id TEXT NULL` | match, no change. Verified: sign-in writes `sessions.user_id` = user ULID on SQLite and PostgreSQL |
| `users` password | `auth.ModelUsers` writes column `password` | `password_hash` | custom `Users` provider over `database/sql`; `ModelUsers` is not used |
| `users` remember | `remember_token` | added by 07dd89f as `TEXT NULL` | `UpdateRememberToken` stores hex SHA-256 of the token (see below) |
| `users` email verification | `email_verified_at` | absent | not added here. `User.HasVerifiedEmail` is always false, `MarkEmailAsVerified` returns `ErrEmailVerificationNotStored`. Do not use `auth.RequireVerifiedEmail` until smarty-cab/entity decides on the column |
| `users` two-factor | `two_factor` (encrypted `auth.TwoFactorCredentials`) | absent | not added here. `TwoFactorCredentials` is always nil, `UpdateTwoFactor` returns `ErrTwoFactorNotStored`. Where 2FA credentials live (column or a separate table, as Tungsten's own `admin_two_factor`) is a decision for smarty-cab/entity |
| `users` login | login by `email` | `email`, `name` | `FindForLogin` matches `email`, then `name`, so the dev login `admin` works |
| `users` tenant | none | no tenant column | `Users.TenantOf` hook lets the host fill `User.TenantID`; `User.Identity` returns `Identity{UserID, TenantID, Roles}` from `role` |

Because `User` implements `auth.TwoFactorAuthenticatable`, Laravel Go requires a route named
`two-factor.challenge` at startup (seen in the integration test). The challenge itself never triggers while
credentials are nil.

Provider choice: the provider uses `database/sql` directly instead of the `fastygo/server` store. The server
store exposes Entity records, not the auth columns, and `ModelUsers` targets the wrong column names. Plain SQL
with `?`/`$n` placeholders is the least new code and runs on SQLite and PostgreSQL (both tested). MariaDB is
not tested («не проверено»).

Note: Laravel Go v0.7.0 `hash` produces bcrypt (`$2y$`), not Argon2id as the table above says.

### Remember-me and hashed remember tokens

`users.remember_token` stores the lowercase hex SHA-256 of the remember token. Laravel Go v0.7.0 compares the
token from the `remember_web` cookie with `AuthRememberToken()` verbatim (`subtle.ConstantTimeCompare` in
`rememberedBy`, `auth/guard.go`). Adaptation: middleware `auth.RememberHash`, placed in the web group before
`auth.Session` (and after `middleware.EncryptCookies`), rewrites the token inside the incoming cookie to its
SHA-256, so the framework compares hash with hash. The cookie itself keeps the raw token.

Verified by integration test on SQLite and PostgreSQL: after `DELETE FROM sessions`, the remember cookie
restores the sign-in inside the wrapped panel; the stored value is 64 hex chars and is not present in the cookie;
logout rotates the stored hash.

Known limit: when a user who already has a remember token signs in again with "remember me", Laravel Go reuses
`AuthRememberToken()` (the stored hash) as the new cookie token. `RememberHash` hashes it again, so that second
browser's cookie does not restore the session. The browser that received the freshly generated raw token keeps
working. A password change that re-queues the remember cookie from the hashed incoming token has the same
effect («не проверено» by test). Fixing this needs a framework change or a decision to accept it.

### Password confirmation inside the panel

Decision of the `fastygo/core` owner: the panel checks confirmation itself; sensitive routes are not moved to
host routes. `auth.RequirePassword` reads the session key `auth.password_confirmed_at`, written by
`auth.ConfirmPassword`. The key is unexported in v0.7.0. A plain `http.Handler` cannot reach the Laravel Go
session or `*web.Request` through a public API, so `auth.SessionBridge` (web middleware, after `StartSession`
and `auth.Session`) puts the `*session.Session` into the request context. The panel then calls
`auth.RequirePasswordConfirmed[auth.User](r.Context(), within, time.Now())`, which returns nil,
`ErrPasswordConfirmationRequired`, `lgauth.ErrUnauthenticated` or `ErrNoSession`. Verified: locked before
confirmation, unlocked after `auth.ConfirmPassword`, locked again after 4 hours.

### WrapHandler and the 2 MiB body limit (integration test, v0.7.0)

3 MiB `POST` bodies:

| Mount | Content-Type | Result |
| --- | --- | --- |
| `route.Handle("/admin/{path...}", panel)` | octet-stream or JSON | request reaches the handler; the handler reads 2097152 bytes, then `r.Body` returns the `Limits.Body` error (handler answered 413) |
| `route.Post(..., web.WrapHandler(panel))` | octet-stream | same as Handle: handler reads 2 MiB, then the limit error |
| `route.Post(..., web.WrapHandler(panel))` | JSON | framework parses the body first and answers 413 with its HTML error page before the handler runs |
| `route.Handle(...).Limits(web.Limits{Body: web.NoLimit})` | octet-stream | handler reads all 3145728 bytes |

So `Router.Handle` avoids automatic body parsing, but the kernel still wraps every request body in the limited
reader. Uploads above 2 MiB need `Limits` on that route (`web.NoLimit` or a larger `Body`). `auth.User[U](ctx)`
is visible inside the plain handler mounted through `web.WrapHandler` (verified).

### Dev seed

`Users.SeedDevAdmin` creates `admin` / `admin@123` (role admin, bcrypt via `hash.Hasher`) only when
`FASTYGO_AUTH_DEV_SEED` is `1` or `true` and `APP_ENV` is not `production`. In production with the flag on it
returns `ErrDevSeedInProduction` and writes nothing. Tested on SQLite and PostgreSQL.

### Idle timeout and 2FA flow (Tungsten reference)

Laravel Go has no separate idle timeout for a panel. `SESSION_LIFETIME` (minutes, default 120) is the idle
lifetime of the session, and the database store deletes sessions idle longer than that. The remember cookie
restores a session after it expires. Tungsten adds a panel idle timeout of its own: a session key with the last
activity time, background requests (`X-Admin-Background`) that do not count as activity, sign-out of the current
device on expiry, and refusal to reopen the panel from a remember cookie. `fastygo/core` needs the same kind of
thin check on top of the Laravel Go session; it is not part of A1 («не проверено» against v1.0.0).

Tungsten signs in through `auth.Attempt`, and for a user already checked by password through
`auth.LoginWithTwoFactor`; `auth.ErrTwoFactorRequired` starts the challenge, `auth.CompleteTwoFactorChallenge`
finishes it. `fastygo/auth` uses the same framework calls. Tungsten's own per-session code check lives in its
`admin_two_factor` table and is not copied.

### A2 contract (not implemented in A1)

RustBot shipped the port in `fastygo/server` c79e776 (`.project/ADR-0026-authentication-port.md`):

- `httpapi.Authenticator` with `Authenticate(*http.Request) (domain.Principal, error)`; `httpapi.AuthenticatorFunc` adapts a function.
- Wire with `httpapi.NewHandler(svc, cfg, httpapi.WithAuthenticator(a))` or `mount.Mount(mux, svc, cfg, httpapi.WithAuthenticator(a))`.
- MCP: `httpapi.PrincipalFunc(a)` into `mcp.NewHandler`, or `mcp.NewHandler(svc, nil, mcp.WithAuthenticator(a))`.
- Errors: `domain.ErrUnauthenticated` and `domain.ErrInvalidCredentials` give 401, `domain.ErrForbidden` gives 403; a nil principal gives 401. A custom authenticator fully replaces static tokens, with no fallback, and runs before the body is read.
- The guard returns the tenant through `domain.WithTenant` and enforces MCP key limits itself (dataset scopes, `pii.read` only when explicit).

Recommended A2 interface in `fastygo/auth`:

```go
func NewTokenGuard(db *sql.DB, dialect Dialect, users *Users, opts TokenGuardOptions) *TokenGuard
func (g *TokenGuard) Authenticate(r *http.Request) (domain.Principal, error) // implements httpapi.Authenticator
```

API key rules (team decision): a 256-bit random key; lookup by the unique `api_tokens.token_hash`, which is the
SHA-256 of the whole token; compare with `subtle.ConstantTimeCompare`; the display prefix `fgk_` plus 8 chars is
only for the UI and is not used for lookup. No schema change. The earlier `<id>.<secret>` format is cancelled.
`pii.read` is granted only explicitly, never in default scopes; dataset scopes follow `fastygo/core`
`meta/mcp_keys.go`. `api_tokens` has no tenant, prefix, revoked or dataset column, so tenant binding and
revocation for keys need a decision in smarty-cab/entity («не проверено»). If `fastygo/auth` pins
`fastygo/server`, pin c79e776 or later.
