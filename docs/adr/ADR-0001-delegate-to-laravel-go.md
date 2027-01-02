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
| `users` email verification | `email_verified_at` | absent | not added here. `User.HasVerifiedEmail` is always false, `MarkEmailAsVerified` returns `ErrEmailVerificationNotStored`. Do not use `auth.RequireVerifiedEmail` until fastygo/entity decides on the column |
| `users` two-factor | `two_factor` (encrypted `auth.TwoFactorCredentials`) | absent | not added here. `TwoFactorCredentials` is always nil, `UpdateTwoFactor` returns `ErrTwoFactorNotStored`. Where 2FA credentials live (column or a separate table, as Tungsten's own `admin_two_factor`) is a decision for fastygo/entity |
| `users` login | login by `email` | `email`, `name` | `FindForLogin` matches `email`, then `name`, so the dev login `admin` works |
| `users` tenant | none | no tenant column | `Users.TenantOf` hook lets the host fill `User.TenantID`; `User.Identity` returns `Identity{UserID, TenantID, Roles}` from `role` |

Because `User` implements `auth.TwoFactorAuthenticatable`, Laravel Go requires a route named
`two-factor.challenge` at startup (seen in the integration test). The challenge itself never triggers while
credentials are nil.

Provider choice: the provider uses `database/sql` directly instead of the `fastygo/server` store. The server
store exposes Entity records, not the auth columns, and `ModelUsers` targets the wrong column names. Plain SQL
with `?`/`$n` placeholders is the least new code and runs on SQLite and PostgreSQL (both tested). MariaDB is
not tested (not verified).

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

The original known limit was that a repeated remember-me login reused the stored hash as the cookie token.
This is fixed; see "Remember-me on repeated logins" at the end of this document.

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
thin check on top of the Laravel Go session; it is not part of A1 (not verified against v1.0.0).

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
revocation for keys need a decision in fastygo/entity (not verified). If `fastygo/auth` pins
`fastygo/server`, pin c79e776 or later.

## A2: token guard (2027-01-01)

Status: A2 implemented in `tokenguard.go`. Sources read: `fastygo/server` d07f6b0 (contains c79e776 and the
ADR-0026 port), `fastygo/core` `panel/mcp_keys.go`, `panel/mcp.go`, `meta/mcp_keys.go`, and the
`fastygo/laravel-starter` migration `2026_12_19_000000_create_system_tables` plus `internal/tokens/tokens.go`.
The system tables `users`, `sessions` and `api_tokens` are defined by the starter migrations (mirrored 1:1 in
`fastyrusty/starter`), not by Entity. Entity references now point to `fastygo/entity` (fork of smarty-cab/entity).

### Package

The guard lives in the root package `github.com/fastygo/auth` and imports `github.com/fastygo/server/pkg/domain`
and `pkg/httpapi`. `fastygo/server` has no dependency on `go.laravel.com` or `fastygo/auth`, so there is no cycle,
and its dependencies (pgx, modernc sqlite, mysql driver) were already test dependencies of A1. No subpackage.
Pinned: `github.com/fastygo/server v0.0.0-20261231223401-d07f6b0b70d7` (d07f6b0).

```go
func NewTokenGuard(db *sql.DB, dialect Dialect, users *Users, opts TokenGuardOptions) *TokenGuard
func (g *TokenGuard) Authenticate(r *http.Request) (domain.Principal, error) // httpapi.Authenticator
func IssueToken() (IssuedToken, error) // Raw (shown once), Hash, DisplayPrefix
```

### Keys

- `IssueToken` draws 32 bytes from `crypto/rand`; the raw token is `fgk_` + 64 lowercase hex characters.
- `api_tokens.token_hash` = lowercase hex SHA-256 of the whole raw token, the same as laravel-starter `HashToken`.
- Lookup is `WHERE token_hash = ?` on the unique column. The stored hash is then compared with the computed hash
  by `subtle.ConstantTimeCompare`. There is no prefix column and no lookup by prefix.
- `DisplayPrefix` = `fgk_` + the first 8 characters after `fgk_`, for UI lists only.
- The raw token is returned once by `IssueToken`, never stored and never logged. `IssueToken` writes nothing;
  the caller inserts `Hash`.

### Request handling

Only the `Authorization` header is read; the body is not touched. No header, another scheme or an empty token
gives `domain.ErrUnauthenticated`. Unknown hash, revoked or expired token gives `domain.ErrInvalidCredentials`.
The guard itself does not return `domain.ErrForbidden`: dataset and capability denials are answered by
`fastygo/server` through `domain.CanOn`. On success `last_used_at` is set to the current UTC time in the
laravel-starter format `2006-01-02T15:04:05Z`; a failure of that update does not fail authentication.

### Scopes

`api_tokens.scopes` is read as a comma-separated list (laravel-starter format) or a JSON array (core `mcp_keys`).
An empty value means `records.read`, the default core uses when a key is created without scopes.

Core semantics (`panel/mcp_keys.go`, `panel/mcp.go`, `panel/tenant_strict.go`): the valid scopes are
`records.read`, `records.write`, `pii.read`, `modules.call`. `records.list` and `records.query` need
`records.read`, `records.create` needs `records.write`, other tools need `modules.call` or `records.write`.
`pii.read` is granted only explicitly and only if the owner's role may read PII. Core keys have no per-dataset
scope: dataset limits come from the tenant's dataset list (`allowedDatasets`).

Mapping to `fastygo/server` capabilities through `domain.NewScopedPrincipal`:

| Scope | Capabilities |
| --- | --- |
| `records.read` | `schema.read`, `records.read` (role read) |
| `records.write` | role write: adds `records.write`, `actions.execute`, `mutation.intake` |
| `modules.call` without `records.write` | `actions.execute` only |
| `pii.read` | `pii.read`, only when listed |
| `dataset:<id>` | limits all grants to that dataset; without it grants cover `*` |

`dataset:<id>` is a syntax of `fastygo/auth`, not of core. Unknown scopes grant nothing. The principal ID is the
`api_tokens.id`. The check that the owner's role may grant `pii.read` is not done by the guard (not verified
whether hosts need it); it belongs to key creation.

### Tenant, expiry, revocation

Current `api_tokens`: `id`, `name`, `token_hash` unique, `scopes`, `user_id`, `last_used_at`, `expires_at`,
`created_at`, all TEXT, nullable: `user_id`, `last_used_at`, `expires_at`.

- Expiry: `expires_at` exists. A non-empty value in the past, or one that cannot be parsed, rejects the token.
- Tenant: no column. `TokenGuardOptions.TenantOf(ctx, TokenRecord)` resolves it, like `Users.TenantOf`; the result
  goes through `domain.WithTenant`. With `TenantColumn: true` the guard reads `api_tokens.tenant_id` instead.
- Revocation: no column. Revoking today means deleting the row, as laravel-starter `DeleteToken` does. With
  `RevokedColumn: true` the guard rejects rows whose `revoked_at` is not NULL.

Proposed optional columns, open for the owners of the starter migrations (not added by fastygo/auth):

| Column | SQLite | PostgreSQL | NULL | Index |
| --- | --- | --- | --- | --- |
| `api_tokens.tenant_id` | `TEXT` | `TEXT` | NULL | `CREATE INDEX api_tokens_tenant_id_index ON api_tokens (tenant_id)` |
| `api_tokens.revoked_at` | `TEXT` | `TEXT` | NULL | none |

TEXT matches the other timestamp columns of the starter tables (`created_at TEXT`). Tests cover the current
schema (tenant through the hook) and the proposed schema (tenant and revocation from columns), on SQLite and
PostgreSQL.

### Integration

`TestTokenGuardHTTPIntegration` builds `httpapi.NewHandler(svc, cfg, httpapi.WithAuthenticator(g))` with the
in-memory store: no token and an unknown token give 401, a configured static bearer token gives 401 (no fallback),
a read token reads its dataset (200) and gets 403 on another dataset and on POST, a write token creates (201).

## A6: config schema (2027-01-01)

`schema/auth.config.schema.json` (JSON Schema 2020-12, `$id`
`https://github.com/fastygo/auth/blob/main/schema/auth.config.schema.json`) and package `config` describe one
`auth.config.json` shared by the AdminitY auth builder and the future CLI. Export and the CLI are not part of A6.
`config.Marshal` writes a fixed key order (struct order), 2-space indent, LF and a final newline, so both shells
produce byte-identical files. `config.Load` requires `version`, rejects unknown keys, nulls and non-integer numbers,
fills missing keys with `Defaults()` and validates. Validation is hand-written; no JSON Schema library is added.

The schema `version` is `1`. New Laravel Go features can be added under a later version without breaking existing files.

### Scope of the base configuration

The base auth in fastygo/auth covers only what Laravel Go has now or will add (tracked against `v1.0.0`, expected
around 2027-01-05). Magic link, passkeys and running our own OIDC provider are a separate implementation on Stalwart
(Authfly) and are outside the scope of fastygo/auth. They are not listed as unsupported features of the framework.

Social login is part of the base configuration because Laravel Go `v0.7.0` ships `auth/social`: built-in Google,
GitHub and Microsoft, plus custom OAuth2/OpenID Connect providers. A social login maps to the starter `users` columns
`provider` (`TEXT DEFAULT 'local'`) and `external_id` (`TEXT NULL UNIQUE`), verified in
`fastygo/laravel-starter` migration `2026_12_19_000000_create_system_tables`. The callback that writes them is not
implemented in fastygo/auth yet.

### Custom providers and the Authfly preset

Verified in `go.laravel.com v0.7.0`: there is no OpenID Connect discovery. A custom provider is
`social.OAuth2{AuthorizeURL, TokenURL, Scopes, ClientID, ClientSecret, RedirectURI, User}`, registered in
`laravel.Options.SocialProviders` or with `laravel.Registrar.SocialProvider`. `RedirectURI` defaults to
`/auth/{provider}/callback`. The profile comes from the `User` function; for an OpenID Connect provider that is
`social.UserInfo(<userinfo URL>)`, which reads `sub`, `email`, `email_verified`, `name`, `preferred_username` and
`picture`.

So an `oidc` entry in `social.providers` stores explicit `authorizeUrl`, `tokenUrl` and `userinfoUrl`, plus `scopes`,
`clientIdEnv`, `clientSecretEnv`, `redirectUrl` and an optional `issuer`. `issuer` is documentation only; the framework
does not read it. Client id and secret appear only as environment variable names, never as values.
`examples/authfly.auth.config.json` is the Authfly preset: name `authfly`, endpoints `<issuer>/oauth/authorize`,
`<issuer>/auth/token`, `<issuer>/auth/userinfo`, taken from `PathAuthorize`, `PathToken` and `PathUserinfo` in
`authfly/cli` `server/idp/provider.go`. The issuer host in the example is a placeholder. fastygo/auth does not
implement an OIDC provider.

Security note: for custom providers Laravel Go `v0.7.0` does not verify the ID token (the audience and issuer checks
exist only for the built-in Google and Microsoft flows). Trust rests on TLS to the token and userinfo endpoints and on
the userinfo response. The end-to-end Authfly login through `social.OAuth2` is not tested: not verified.

Open items:

- Read `authorizeUrl`, `tokenUrl` and `userinfoUrl` once from `<issuer>/.well-known/openid-configuration` when the
  config is built, instead of typing them. Not runtime discovery.
- Decide whether ID token verification is needed for custom providers, and where it would live.

### Why TokenGuard is not a duplicate of framework tokens

Laravel Go `v0.7.0` has its own personal access tokens (`auth/tokens.go`, `auth/bearer.go`, `auth/scopes.go`). They are
built on integer ids: `CreateTokensTable` creates `personal_access_tokens` "for users with integer IDs", `user_id` is a
`ForeignID`, the token id is `int64`, and the bearer value encodes that integer id. fastygo/auth uses ULID user ids and
the starter table `api_tokens`, looked up by `token_hash`. `TokenGuard` exists for that reason and does not duplicate
the framework feature.

- [ ] Check at Laravel Go `v1.0.0` whether personal access tokens support string user ids. If they do, revisit
      `TokenGuard` against the framework tokens before adding more token features.

## A7: social login callback (2027-01-01)

Built on Laravel Go v0.7.0 `auth/social`. `social.RedirectWith` stores a random state and a PKCE verifier in the
session. `social.UserWith` compares the callback state in constant time, consumes it, exchanges the code and returns a
`*social.Profile` (`Provider`, `ID`, `Name`, `Nickname`, `Email`, `EmailVerified`, `Avatar`, `Token`, `Raw`).
fastygo/auth reuses this flow and only maps the profile to the `users` table.

### Providers

`BuildSocialProviders(config.Social.Providers, env)` validates the list and keeps only the names of the environment
variables. v0.7.0 has no constructors for the built-in providers: they are the constants `social.Google`,
`social.GitHub` and `social.Microsoft`, configured with `config.OAuthClient`. The builder returns those clients through
`Builtin` and `ApplyBuiltin` (framework `config.Social`), and per request through `Options`, so the framework's issuer
and audience checks for Google and Microsoft still run. Built-in providers are not replaced with `social.OAuth2`.

`oidc` entries become `social.OAuth2` with `social.UserInfo(userinfoUrl)`, for `laravel.Options.SocialProviders`
(`Custom`) or `laravel.Registrar.SocialProvider` (`Register`). Credentials are read from the named environment
variables when these values are requested and on every `Redirect` and callback; `SocialLogin` passes the current values
as `social.Options.Client`. Only providers listed in the configuration are accepted by `SocialProviders.Redirect` and
`Users.SocialLogin`. The name `local` is reserved.

### Resolving a user

1. Match `(provider, external_id)`. A returning user is found even if the provider now reports another email.
2. If another row has the same `external_id`, return `ErrSocialDifferentProvider`. The starter declares
   `external_id TEXT NULL UNIQUE` across all providers, which also lets two different providers collide on the same
   subject. The value is stored as the provider returns it, without a prefix, to match the existing column.
3. If the email matches an existing account (case-insensitive):
   - another provider: `ErrSocialDifferentProvider`;
   - the same provider with a different external id: `ErrSocialEmailTaken`;
   - a `local` account with linking disabled (the default): `ErrSocialEmailTaken`;
   - a `local` account with linking enabled and an email the provider did not verify: `ErrSocialEmailNotVerified`;
   - a `local` account with linking enabled and a verified email: link it, setting `provider` and `external_id` and
     keeping the existing password and role.
4. Otherwise create a user with a ULID, role `editor` unless `DefaultRole` is set, and `password_hash` NULL. The starter
   column is nullable and fastygo/auth already stores NULL for an account without a local password; the framework
   rejects every password for such an account. `DisableRegistration` turns creation off.

Linking is controlled by `SocialLoginOptions.LinkByVerifiedEmail`, which the host copies from the optional
`auth.config.json` key `social.linkByVerifiedEmail` (default false, still schema version 1).

A new user whose email the provider did not verify is created with `email_verified_at` NULL, so the host can require
email verification. The callback never links an existing account through an unverified email.

### Signing in

`Users.SocialLogin` calls `auth.LoginWithTwoFactor`. Both `auth.Login` and `auth.LoginWithTwoFactor` regenerate the
session on sign-in. `auth.Login` skips the two-factor check; `LoginWithTwoFactor` returns `auth.ErrTwoFactorRequired`
for enrolled users, which keeps the second factor of an account linked from a local account. The ADR section A6 note
that the callback mapping was not implemented is superseded by this section.

### Notes and not verified

- New users get the `editor` role by default, as in the starter, and an editor can enter the starter panel. A host that
  does not want open registration should set `DisableRegistration` or another `DefaultRole`.
- Email linking does not check whether the existing local account had verified its own email.
- Tests cover SQLite and PostgreSQL and a local `httptest` OAuth2/userinfo server, with both registration methods.
  A complete callback with real Google, GitHub or Microsoft accounts is not verified. The end-to-end Authfly login is
  not verified. The two-factor branch of `SocialLogin` relies on the framework and is not separately verified by a
  social login test. The custom-provider security note in A6 (no ID token verification) still applies.
- Wiring into fastygo/core and AdminitY is left to the host.

### A7 addendum: connecting and disconnecting a provider (2027-01-01)

AdminitY runs with registration disabled and email linking off, so an existing signed-in user connects a provider
explicitly.

- `Users.LinkSocialRedirect(r, providers, provider)` starts the connection for the current `auth.User[User]`.
- `Users.LinkSocial(r, providers, provider)` validates the framework callback and writes `provider` and `external_id`
  to that user's row. It does not sign anyone in, change the session user or regenerate the session. It does not
  change the user's email, even if the provider reports a different one.
- `Users.UnlinkSocial(ctx, user)` resets `provider` to `'local'` and `external_id` to NULL. `ctx` must be the
  `*web.Request`, or a context bridged by `SessionBridge`. The given user must be the signed-in user.
- All three call the existing `RequirePasswordConfirmed`, which reads `auth.password_confirmed_at`. The host sets
  `Users.PasswordConfirmationWithin` from `passwordConfirmation.withinMinutes`; zero means three hours.

Limit: the starter `users` table has one `provider` column and one `external_id` column, so each user can connect only
one external identity. Connecting a different provider, or a different identity of the same provider, returns
`ErrSocialAlreadyLinked`; the user must disconnect the current identity first. Connecting the identical identity again
succeeds without changes. `external_id` is also unique across all providers, so an identity held by another user returns
`ErrSocialIdentityInUse`.

Disconnecting requires a usable local password. If `password_hash` is NULL, empty or not a bcrypt hash,
`UnlinkSocial` returns `ErrSocialUnlinkNoPassword`, so the user is not locked out.

Callback mode: in Laravel Go v0.7.0, `social.RedirectWith` stores a random `state`, a PKCE verifier and the callback URL
in the session under `_social.<provider>`. `social.Options` has no field for application intent, so the provider state
cannot carry it. `LinkSocialRedirect` therefore stores `fastygo_social_link_<provider>` with the initiating user's id in
the session right before the redirect. `SocialProviders.Redirect` clears that value when starting a login for the same
provider. `IsSocialLinkCallback` reports the mode, and `Users.SocialCallback` dispatches to `LinkSocial` or
`SocialLogin`. `SocialLogin` rejects a link-mode callback and `LinkSocial` rejects a login-mode callback with
`ErrSocialCallbackMode`, so a failed connection never falls back to signing in. `LinkSocial` also requires the signed-in
user to be the one who started the connection.

`ErrPasswordNotConfirmed` is `ErrPasswordConfirmationRequired`, and `ErrNotAuthenticated` is the framework's
`auth.ErrUnauthenticated`.

Tests run both modes through the real callback with a local `httptest` provider on SQLite and PostgreSQL. Connecting and
disconnecting real Google, GitHub, Microsoft and Authfly accounts, and the AdminitY profile buttons, are not verified.

## A8: export (2027-01-01)

`export.Build(cfg config.Config) (Tree, error)` turns one `auth.config.json` into a deterministic file tree. The AdminitY constructor and the CLI (a later step) both call it, so the same configuration produces byte-identical files.

`Tree` is `map[string][]byte` from slash-separated paths to contents. Every file uses LF line endings and ends with a newline. `Tree.Paths` returns sorted paths. `Tree.MarshalJSON` encodes the tree as a JSON object of paths to file contents as strings, so the constructor can serialize it for the UI. `Tree.WriteDir(dir)` writes the files and rejects paths that escape `dir`.

Build first canonicalizes the config with `config.Marshal` and loads that copy, so omitted defaults do not change the output. The tree includes `auth.export.json`. The manifest lists `version`, `configVersion`, `configSha256` of the canonical config, `screens`, and `files` with `path`, `sha256` and `bytes` for every generated file except the manifest itself. Files are sorted by path.

### Screens

A8 does not generate screens. `@fastygo/compose` 0.1.0 and `@fastygo/ui` 0.1.0 are on npm, but 0.1.0 has no auth screens. The panel core screens are built from fastygo/core `tools/compose` (`bun run compose:screens`). The manifest therefore references the core screen spec IDs `login` and `profile`, read from `packages/specs/screens/login.json` and `packages/specs/screens/profile.json` in fastygo/core. `export.Screens` is that list.

Open item: screen generation becomes possible once `@fastygo/compose` 0.1.1 is published with auth screens.

### Generated files

- `auth.config.json`: the canonical config.
- `.env.example`: environment names only, with empty values. Always `APP_KEY`, `APP_URL`, `APP_ENV`, `DATABASE_URL`, `SESSION_DRIVER`, `SESSION_LIFETIME`, `SESSION_EXPIRE_ON_CLOSE`, `BCRYPT_ROUNDS` and `FASTYGO_AUTH_DEV_SEED`. `SESSION_TABLE` is included when `session.driver` is `database`. Social client id and secret names are included, sorted, when providers are configured.
- `database/migrations/`: byte copies of the laravel-starter files `migrations.go`, `2026_12_19_000000_create_system_tables.go`, `2027_01_01_000000_add_remember_token_to_users.go` and `2027_01_01_000001_add_auth_columns.go`. The starter registers each migration by name in `init`, and `bootstrap/app.go` passes `migrations.All`. The framework records applied names, so a starter that already has these migrations does not run them again. Copy only the files the target app does not already have, because two files with the same name would register it twice. The system tables migration is included because a fresh Laravel Go app does not have the Entity system tables.
- `authwire/authwire.go`: `Open` opens `sqlite://` or `postgres://`, registers the sqlite and pgx drivers, calls `EnsureSystemTables`, builds `Users` with `PasswordConfirmationWithin` from the config, seeds the dev admin only when `devSeed.enabled`, and builds `TokenGuard` only when `apiTokens.enabled`, with `TenantColumn` and `RevokedColumn` from the config. `Options` sets the users provider `laravel.Users[fgauth.User]`, the session driver, lifetime and expire-on-close, the `sessions` table for the database driver, and bcrypt rounds. Web middleware appends `fgauth.RememberHash{}`, `lgauth.Session[fgauth.User]` (with `RememberFor` when remember-me is enabled) and `fgauth.SessionBridge{}`, matching AdminitY. Social providers are emitted only when `social.providers` is not empty: `BuildSocialProviders`, `Register` and `ApplyBuiltin`. `SocialLoginOptions` keeps `DisableRegistration: true` and uses `social.linkByVerifiedEmail`.
- Named routes: `two-factor.challenge` is registered only when `twoFactor.enabled`, and `password.reset` only when `passwordReset.enabled`. The handlers answer 501. They reserve the route names Laravel Go redirects to. fastygo/core `panel.Mount` registers the real handlers.
- `authwire/makeuser.go`: command `auth:make-user`, which creates or updates a user with `Users.UpsertUser`, as `adminity:make-user` does for the users table.

The generated import `app/database/migrations` assumes the target module is named `app`, which is the laravel-starter module name.

### Not generated

- The idle check. It lives in fastygo/core `meta` (`CheckIdle` and `TouchIdle`, session key `panel.last_seen`), not in fastygo/auth, so there is no reusable helper to emit. `IdleTimeoutMinutes` is copied into the wiring as a constant only.
- `panel.Mount`, the NoLimit body and upload limits, the panel login, 2FA, reset and social routes, and `Meta.PutUser`. Those are specific to fastygo/core and AdminitY.
- Login and two-factor throttle limits, email verification, and the login identifier. The generated wiring does not add login handlers. `Users.FindForLogin` matches email and then name.
- Screens, as described above.

The constructor calls `export.Build` from the panel Go backend and shows the file tree and the manifest in the UI.

## A9: reusable HTTP auth handlers and embedded schema (2027-01-01)

A9 moves the JSON authentication HTTP handlers and the idle-timeout check out of `fastygo/core` into `github.com/fastygo/auth`, and exposes `schema/auth.config.schema.json` through `go:embed`.

### Idle timeout and login identifier

- `auth.IdleLastSeenKey` (`"panel.last_seen"`), `auth.TouchIdle`, `auth.CheckIdle`, and `auth.IdleTimeout` (`web.Middleware`) live in the root package `github.com/fastygo/auth`. They preserve `fastygo/core`'s session key, millisecond timestamp format (including `float64` JSON decoding), and logout-on-expiry behavior (clearing any remember-me cookie).
- `Users.LoginIdentifier` enforces `login.identifier` from `auth.config.json`: `"emailOrName"` (default) matches email first and then name; `"email"` matches email only.

### Package `handlers`

`handlers.New(users *auth.Users, cfg config.Config, social *auth.SocialProviders, prefix string, hooks handlers.Hooks) *handlers.Handlers` builds JSON-only handlers matching `fastygo/core`'s panel contract (status codes, `{"error":{"code":...,"message":...}}` and validation `fields` payloads, `X-CSRF-Token` checks, cookie and session names, and route paths).

Host-specific behavior is injected through `handlers.Hooks` without importing `fastygo/core`: `AfterLogin`, `AfterLogout`, `BuildMe`, `ActorUsername`, `IsImpersonating`, `ChangePassword`, `ChangeEmail`, `AfterEmailChange`, `SendResetEmail`, `SendVerificationEmail`, `Audit`, `LogError`, `Dev`, `Redirect`, `IdleTimeout`, `ConfirmTTL`, `AllowSocialRegistration`, and `Now`.

Mounting options:

- `handlers.Mount(r *routing.Router, h *handlers.Handlers, mw ...web.Middleware)` mounts all endpoints on a Laravel Go router under `h.Prefix()` via `auth.BufferedHandler`, registers custom social callback paths from `cfg.Social.Providers`, and registers the framework named routes `two-factor.challenge` (always registered because `auth.User` implements `TwoFactorAuthenticatable`, answering `501` when `twoFactor.enabled` is false), `password.reset` (when `passwordReset.enabled`), and `verification.verify` (when `emailVerification.enabled`).
- Individual `http.Handler` getters (`AuthOptions`, `Login`, `Logout`, `Me`, `ConfirmStatus`, `ConfirmPassword`, `TwoFactorChallenge`, `TwoFactorEnable`, `TwoFactorConfirm`, `TwoFactorDisable`, `TwoFactorRecoveryCodes`, `ForgotPassword`, `ResetPassword`, `ProfilePassword`, `ProfileEmail`, `VerificationSend`, `VerifyEmail`, `SocialRedirect`, `SocialCallback`, `SocialCallbackFor`, `SocialStatus`, `SocialConnect`, `SocialDisconnect`) and `h.Handler()` let a host mount routes inside its own `http.ServeMux`.

Config-driven behavior:

- `login.identifier` is applied on `Users.LoginIdentifier`.
- `throttle.loginPerMinute` is passed to `lgauth.AttemptThrottled`.
- `remember.enabled` gates the `remember` flag on login and `/api/auth/options`.
- `twoFactor.enabled`, `passwordReset.enabled`, and `emailVerification.enabled` gate their respective routes and handlers.

### Embedded schema

Package `github.com/fastygo/auth/schema` exposes `schema.JSON` (`[]byte`) via `//go:embed auth.config.schema.json`.

### Export updates

`export.Build` now emits `authwire.NewHandlers`, removes Laravel Go's form CSRF middleware in favor of `handlers`' `X-CSRF-Token` check, mounts `handlers.Mount` instead of 501 placeholders, sets `Users.LoginIdentifier`, and appends `auth.IdleTimeout` when `idleTimeout.minutes > 0`. Golden files under `testdata/export/` are updated accordingly.

### Migration note for fastygo/core

When switching `fastygo/core` over to `fastygo/auth` A9:

- `meta/security.go` (`TouchIdle`, `CheckIdle`): replace with `auth.TouchIdle`, `auth.CheckIdle`, and `auth.IdleTimeout` from `github.com/fastygo/auth`. Keep `meta.SecurityOwner` in core.
- `panel/auth_flows.go` (`handleTwoFactorChallenge`, `handleTwoFactorEnable`, `handleTwoFactorConfirm`, `handleTwoFactorDisable`, `handleTwoFactorRecoveryCodes`, `handleForgotPassword`, `handleResetPassword`): replace with `handlers.Handlers` methods from `github.com/fastygo/auth/handlers`.
- `panel/security.go` (`IsConfirmed`, `RequireConfirmation`, `handleConfirmStatus`, `handleConfirmPassword`): replace with `handlers.Handlers` (`IsConfirmed`, `RequireConfirmation`, `ConfirmStatus`, `ConfirmPassword`) with `Hooks.ActorUsername` and `Hooks.Audit`. Keep `sensitiveRoute` in core for panel-specific routes.
- `panel/social.go` (`SocialProviderInfo`, `providerLabel`, `mapSocialError`, `handleSocialRedirect`, `handleSocialCallback`, `finishSocialCallback`, `handleSocialStatus`, `handleSocialConnect`, `handleSocialDisconnect`): replace with `github.com/fastygo/auth/handlers` (`SocialProviderInfo`, `ProviderLabel`, `MapSocialError`, `SocialRedirect`, `SocialCallback`, `SocialCallbackFor`, `SocialStatus`, `SocialConnect`, `SocialDisconnect`).
- `panel/panel.go` (`handleAuthOptions`, `handleLogin`, `handleLogout`, `handleMe`): replace with `handlers.Handlers` (`AuthOptions`, `Login`, `Logout`, `Me`) using `Hooks.AfterLogin` (clear `panel.*` impersonation keys, resolve tenant) and `Hooks.BuildMe` (panel `me` payload with `can`, `tenancy`, `locales`, `themes`, `banners`).
- `panel/r7_platform.go` (`handleProfilePassword`, `handleProfileEmail`): replace with `handlers.Handlers` (`ProfilePassword`, `ProfileEmail`) using `Hooks.ChangePassword`, `Hooks.ChangeEmail`, and `Hooks.AfterEmailChange` (for `meta.PutProfile`).
- `panel/authschema`: drop core's embedded copy of `auth.config.schema.json` and import `schema.JSON` from `github.com/fastygo/auth/schema`.

## A10: CLI constructor parity (2027-01-01)

`cmd/fastygo-auth` (binary `fastygo-auth`) is a second shell over the same library as the temporary AdminitY auth constructor in fastygo/core `e9cdc8e`. The command implementation is `internal/cli` and uses only the standard library. Both shells call `config.Load`, `config.Marshal` and `export.Build`.

### Constructor capabilities

The constructor API is admin-only under `/admin/api/auth-constructor`:

| Constructor | Behavior | CLI |
|---|---|---|
| `GET /admin/api/auth-constructor` | Returns `config`, `canonical`, `stored`, `schema`, `temporary: true`. Defaults when nothing is stored. | `init` writes a canonical profile. `get` reads one key. `schema` prints `schema.JSON`. |
| Form fields | Every schema property except `version`: booleans, enums, integers, lists, and social providers. | `set key=value` and `get key` with the same dotted paths. |
| Add / remove provider | UI appends a builtin or OIDC provider, or removes one by index. | `set social.providers='[...]'` replaces the array. `set social.providers.N.field=value` edits one field. |
| `POST .../validate` | 422 `validation` with `err.Error()` from `config.Load`. Success returns `valid`, `config`, `canonical`. | `validate` prints the canonical form, or the same message on stderr, exit 1. |
| `PUT ...` save | Admin plus recent password confirmation. Stores canonical JSON in `app_settings`. | No stored server state. `set` and `init` write a local canonical file. |
| `POST .../export` | JSON object `canonical`, `manifest`, `paths`, `tree`, encoded by `json.NewEncoder` (HTML escaping, trailing newline). | `export --json` via `export.ConstructorJSON`. |
| `GET .../export.zip` | Zip of the tree: sorted paths, Deflate, modified 1980-01-01 UTC. | `export --zip` via `Tree.Zip()`. |
| Preview tree and manifest | UI lists paths and shows file contents and the manifest. | `export --out dir` writes the tree, including `auth.export.json`. |
| Drift | Not a constructor action. | `check --dir` compares files and `configSha256`. |

Admin checks, CSRF and password confirmation stay in the panel. The CLI writes local files and does not authenticate.

### Form keys

`login.identifier`, `remember.enabled`, `remember.lifetimeDays`, `throttle.loginPerMinute`, `throttle.twoFactorPerMinute`, `passwordConfirmation.withinMinutes`, `idleTimeout.minutes`, `devSeed.enabled`, `twoFactor.enabled`, `emailVerification.enabled`, `emailVerification.linkLifetimeMinutes`, `passwordReset.enabled`, `passwordReset.linkLifetimeMinutes`, `apiTokens.enabled`, `apiTokens.defaultScopes`, `apiTokens.defaultExpiryDays`, `apiTokens.tenantColumn`, `apiTokens.revokedColumn`, `session.driver`, `session.lifetimeMinutes`, `session.expireOnClose`, `hash.driver`, `hash.rounds`, `social.linkByVerifiedEmail`, `social.providers`, and `social.providers.N` fields `name`, `kind`, `clientIdEnv`, `clientSecretEnv`, `redirectUrl`, `scopes`, `issuer`, `authorizeUrl`, `tokenUrl`, `userinfoUrl`. `version` cannot be changed.

### Validation messages

`validate` and `set` return the `config` package error text, which the constructor returns unchanged:

- `config: version must be 1`
- `config: login.identifier must be email or emailOrName`
- `config: remember.lifetimeDays must be between 1 and 400`
- `config: throttle.loginPerMinute must be at least 1`
- `config: throttle.twoFactorPerMinute is fixed at 5 in Laravel Go v0.7.0`
- `config: passwordConfirmation.withinMinutes must be at least 1`
- `config: idleTimeout.minutes must be at least 0`
- `config: emailVerification.linkLifetimeMinutes is fixed at 60 in Laravel Go v0.7.0`
- `config: passwordReset.linkLifetimeMinutes is fixed at 60 in Laravel Go v0.7.0`
- `config: apiTokens.defaultExpiryDays must be at least 0`
- `config: apiTokens.defaultScopes must not be empty`
- `config: apiTokens.defaultScopes: unknown scope ...`
- `config: apiTokens.defaultScopes: duplicate scope ...`
- `config: session.driver must be cookie, file, database, redis or memory`
- `config: session.lifetimeMinutes must be at least 1`
- `config: hash.driver must be bcrypt`
- `config: hash.rounds must be between 4 and 31`
- social provider name, duplicate, environment name, redirect, kind, builtin, endpoint and scope messages
- `config: unknown key "..."`, type errors, and JSON syntax errors, all prefixed with `config: `

### Zip API for fastygo/core

The zip writer lived in core as `authConstructorZip`. The same algorithm is now `export.Tree.WriteZip(w)` and `export.Tree.Zip()`: sorted paths, Deflate, modification time 1980-01-01 UTC. `archive/zip` also writes the extended timestamp extra field derived from that fixed time, and leaves the default file mode, exactly as the constructor writer does.

Replacement for Grok Bot, in core `panel/auth_constructor.go`: delete `authConstructorZip` and call `tree.Zip()` from `handleAuthConstructorZip`. The export JSON body can be replaced by `export.ConstructorJSON(tree, canonical)`. This repository does not change core.

### Not verified

The constructor HTTP responses were not fetched from a running AdminitY panel. Byte parity is checked against the constructor writer and encoder reproduced in tests from core `e9cdc8e`, without importing core.

## Remember-me on repeated logins (2027-01-01)

Laravel Go v0.7.0 code path:

- Login: `Attempt`, `Login`, `LoginWithTwoFactor`, and a completed two-factor challenge all reach
  `guard.completeLogin`. If remember is set, it reads `User.AuthRememberToken()`. Only when that value is empty
  does it generate a raw token and call `Users.UpdateRememberToken`. Otherwise it reuses the existing value.
  The cookie contains the user ID, that token, the credential fingerprint, and the expiry. The provider stores
  only a SHA-256, so a reused value was the hash, and `RememberHash` hashed it again on the next request.
- Logout: `Logout` generates a new token and calls `UpdateRememberToken`, invalidating remember cookies on every
  device. `LogoutCurrentDevice` only forgets the current cookie.
- Password change: `UpdatePassword` and `LogoutOtherDevices` change the fingerprint, which invalidates other
  sessions and remember cookies. For the current browser, `rememberToken` returns the incoming token as
  `RememberHash` rewrote it, that is, the hash, and reissues the cookie. Resetting a password also changes the
  fingerprint.
- Two-factor changes: disabling two-factor authentication generates a new remember token and stores its hash
  through `UpdateTwoFactor`. If the current browser had a remember cookie, `changeTwoFactor` reissues a cookie
  from `User.AuthRememberToken()`, which is the stored hash. Enabling two-factor authentication also reissues
  that stored value with the new fingerprint.

Chosen: option 1, keep other devices' remember cookies working.

`RememberHash` now also inspects the outgoing `remember_web` cookie. Fresh framework tokens are 52 uppercase
base32 characters, whereas a stored hash is 64 lowercase hexadecimal characters. If the outgoing token is a stored
hash, the middleware restores the incoming cookie token when that cookie belongs to the same user and still matches
the hash. Otherwise it issues a credential encrypted with the application key, containing a purpose label, the user
ID, and the stored hash. On input, it decrypts that credential, checks the purpose and user, and passes the hash to
the framework. All other incoming tokens are hashed with SHA-256 as before.

The framework's constant-time comparison in `rememberedBy` is unchanged, and the new checks also use constant-time
comparison. The database still stores only the SHA-256 hash. Neither raw tokens nor the encrypted credentials are
stored. A database leak still reveals only hashes; knowing a stored hash does not produce a valid cookie without
the application key. Logout, password changes, and two-factor changes invalidate both kinds of cookies.

Why option 1: it is closest to Laravel, where one remember token serves several devices until logout or a credential
change. It also covers password and two-factor cookie reissuance, and works for framework calls as well as
`handlers`, without middleware changes in the host.

Trade-off: the additional credential depends on the application key (key rotation keeps working while the previous
key is configured), and the cookie is larger. Recognition of reused values depends on the token formats of
Laravel Go v0.7.0. A caller that passes a custom raw token consisting of 64 lowercase hexadecimal characters
directly to `UpdateRememberToken` is not supported; the framework never generates such a token.

Option 2, rejected: clearing the stored hash before every remember login would make the framework generate a new
token. It is simpler, but it signs out the user's other remembered devices, and clearing before `Attempt` would
require care so that a failed or pending two-factor login does not revoke existing cookies. It also would not by
itself fix the cookie reissued after a password change or a two-factor change.

## Per-request handler configuration (2027-01-01)

`handlers.Hooks.ConfigFor func(r *http.Request) (config.Config, error)` resolves the configuration once per request.
When nil, the static configuration passed to `handlers.New` applies and routes are mounted as before. The host caches
configurations itself.

With the hook set, `Mount` and `Handler` always mount the 2FA, password reset, and email verification routes. Each
request checks the resolved configuration and returns 501 with `two_factor_unavailable`,
`password_reset_unavailable`, or `email_verification_unavailable` when the feature is disabled. Remember-me has no
separate route: as before, a login that requests it succeeds without a remember cookie when it is disabled.

The login identifier and the password-confirmation window are passed through the request context
(`auth.WithLoginIdentifier`, `auth.WithPasswordConfirmation`), so concurrent requests do not write to the shared
`Users` provider. `Hooks.IdleTimeout` and `Hooks.ConfirmTTL` still override the resolved values when positive.
`handlers.IdleMiddleware()` applies the resolved idle timeout to other routes of the host; the routes of `handlers`
apply it themselves.

A `ConfigFor` error returns 500 with the generic `internal` error and does not expose details.
`Handlers.Config()`, `Handlers.IdleTimeout()`, and `Handlers.ConfirmTTL()` continue to describe the static
configuration.

This left per-tenant social providers as an open item, which is addressed in the next section within the limits of Laravel Go v0.7.0.

## Per-tenant social providers (2027-01-01)

### Tenant resolution before login

Resolving the tenant before login is the host's responsibility. `ConfigFor` receives the raw `*http.Request`, so the
host can resolve the tenant by Host, subdomain, path or header before any session exists. The first login then uses
that tenant's configuration, including `login.identifier` and remember-me settings. The host must validate any
client-supplied tenant value, such as a header, before trusting it.

### Per-tenant social providers

When `ConfigFor` is set, social redirect, callback, status, connect and options use the request configuration's
`social.providers`. They are built with `BuildSocialProviders(cfg.Social.Providers, env)`, and
`social.linkByVerifiedEmail` also comes from that configuration. The credential lookup is `Hooks.SocialEnv`; when it is
nil, the lookup of the providers passed to `handlers.New` is used, falling back to `os.Getenv`. Credentials are read
when a login or callback runs and are not cached. When `ConfigFor` is nil, the static providers passed to
`handlers.New` remain in use. The methods `SocialEnabled`, `SocialProviders` and `HasSocialProvider` describe the
static providers.

Built providers are cached by the SHA-256 hash of the canonical `config.Marshal` output in a mutex-protected LRU map
of at most 64 configurations. The least recently used entry is evicted. A configuration that cannot be hashed or built
makes these endpoints return a generic 500 error.

**Laravel Go v0.7.0 limit.** `social.Redirect` and `social.User` take only a provider name.
`social.RedirectWith` and `social.UserWith` accept a per-call `social.Options` with the client ID, client secret,
redirect URI and additional scopes. The provider itself is still looked up by name: the built-in Google, GitHub and
Microsoft providers, or a custom provider registered at startup through `laravel.Options.SocialProviders` or
`Registrar.SocialProvider`. `social.OAuth2` has no public method that runs an OAuth flow directly.

Therefore Google, GitHub and Microsoft support per-tenant enablement, credentials, redirect URIs and additional
scopes. Microsoft's tenant (`config.Social.MicrosoftTenant`) and GitHub Enterprise (`config.Social.GitHubURL`)
remain application-wide. A custom OIDC provider can use per-tenant credentials and redirect URI only if it has the
same name, endpoints, issuer and scopes as a custom provider passed to `handlers.New`, which the host must register
at startup. Any other custom provider is omitted from that tenant's options and status, and its redirect and connect
requests fail as not configured, so its credentials are not sent to another provider's endpoints. Fully per-tenant
custom OIDC endpoints require a change to Laravel Go; this package does not implement a separate OAuth flow. Different
tenants can use distinct custom provider names registered at startup.

**Callback binding.** Redirects for login and connecting an account store a binding in the session. It covers the
canonical configuration hash, the OAuth state, and the tenant identifier returned by `Hooks.TenantFor`. If
`TenantFor` is nil, the request Host is used instead. A callback in a different tenant context, or after the
configuration changed, is rejected with `social_invalid_state` before the authorization code is exchanged.
Multi-tenant hosts should set `TenantFor` to the same tenant resolution used by `ConfigFor`: configuration has no
tenant identifier, and several tenants on one Host with identical configurations cannot otherwise be distinguished.
Redirects started before upgrading have no binding and must be started again.

**Callback routes.** With `ConfigFor`, `Mount` also mounts the default `/auth/{provider}/callback` paths for Google,
GitHub and Microsoft. `{prefix}/api/auth/social/{provider}/callback` is always mounted and serves every provider.
Other custom callback paths are mounted only for the static providers, or must be mounted by the host with
`SocialCallbackFor`.

## Social provider credentials and endpoints (2027-01-01)

Social provider configurations may be edited by tenant administrators, so they cannot reference arbitrary server
environment variables. Every `social.providers[].clientIdEnv` and `social.providers[].clientSecretEnv`, for built-in
and custom providers, must start with `config.DefaultSocialEnvPrefix` (`FASTYGO_AUTH_SOCIAL_`) followed by at least one
character of a valid environment variable name. Matching is case-sensitive. Store only credentials intended for social
login under this prefix. A tenant administrator can still reference any credential within this namespace; a host that
needs to isolate tenants from each other must restrict the environment lookup for each tenant.

The host can replace the default prefix with `config.Options{SocialEnvPrefix: "HOST_OAUTH_"}`, passed to
`config.ValidateWithOptions`, `config.LoadWithOptions`, `config.MarshalWithOptions` and
`auth.BuildSocialProvidersWithOptions`. For handlers, set `handlers.Hooks.SocialEnvPrefix`. If that hook is empty,
handlers inherit the prefix of the providers passed to `handlers.New`, or use the default. Use the same prefix
throughout: static providers passed to `handlers.New` keep the prefix with which they were built. An invalid prefix is
an error, and the restriction cannot be disabled. These options are host settings and cannot be set in
`auth.config.json`.

Custom provider `authorizeUrl`, `tokenUrl` and `userinfoUrl` must be absolute HTTPS URLs without user information.
Plain HTTP is allowed only when the host is exactly `localhost`, `127.0.0.1` or `::1`, with an optional port.

`config.Validate` enforces these rules. `auth.BuildSocialProviders` enforces them independently, and the providers check
them again immediately before reading credentials from `Hooks.SocialEnv` or another environment lookup.

Validation errors are `*config.ValidationError` values, also retrievable with `errors.As` from errors returned by the
builder. `Field` is a path such as `social.providers[2].clientSecretEnv`, and `Message` describes the problem. The error
text keeps the existing `config: ...` format.

The JSON Schema restricts the three endpoint fields to the same URL forms. For environment variable names it keeps the
general syntax pattern, because the host can change the prefix; its descriptions document the default, and the Go
validation always enforces the effective prefix.

Existing configurations that reference other environment variable names must move those credentials to allowed names.
The configuration CLI and the export package use the default prefix.

## Validation error codes and loopback HTTP (2027-01-01)

Every `*config.ValidationError` carries a `Code`, one of the exported `config.Code...` constants. The codes are stable
snake_case strings documented in the README. `Field` and `Message` are unchanged, except where a newly rejected default
case returns the existing endpoint error. Clients and constructor UIs map errors by `Code`.

HTTPS is now required for every custom provider endpoint by default, including loopback hosts.
`config.Options.AllowLoopbackHTTP` and `handlers.Hooks.AllowLoopbackHTTP` default to false. When enabled, they allow
plain HTTP only for `localhost`, `127.0.0.1` and `::1`. Loopback HTTP in production is SSRF to local services, because a
tenant administrator can choose the endpoints that the server contacts. Consumers enable this option only in
development mode. The handler option is explicit and is neither inherited from static providers nor derived from
`handlers.Hooks.Dev`.

This changes the behavior of 0135c24, where loopback HTTP was always allowed.

## Export options and loading saved configurations (2027-01-01)

`export.BuildWithOptions(cfg config.Config, options config.Options) (export.Tree, error)` and
`export.ConstructorJSONForWithOptions(cfg config.Config, options config.Options) ([]byte, error)` export with
host-controlled options, including a custom `SocialEnvPrefix` and, for development only, `AllowLoopbackHTTP`.
`export.Build` and `export.ConstructorJSONFor` use the default options.
`export.ConstructorJSON` only encodes an existing tree and canonical configuration and does not validate them, so it
needs no options variant.

The generated `authwire/authwire.go` stores non-default options and uses them when loading its configuration and
building social providers. Its `NewHandlers` function also applies an enabled loopback option to the handler hooks and
supplies a custom prefix when the caller leaves the prefix hook empty. The exported loopback option is therefore baked
into the generated application; export again without it for production. With default options, the output is unchanged.

The CLI `export` and `check` commands accept `--allow-loopback-http`, disabled by default and intended only for
development. The operator must pass the flag explicitly to `check`; checking does not infer permission from the
exported files.

### Loading saved configurations

`config.LoadLenient(data []byte, options config.Options) (config.Config, []*config.ValidationError, error)` loads
previously saved configurations. Use the strict `config.Load` or `config.LoadWithOptions` when creating or changing a
configuration. `LoadLenient` applies the supplied host options and does not rewrite stored data.

Dropped providers:

- Every successfully decoded social provider that fails `config.ValidateWithOptions` is dropped individually. This
  includes invalid provider names, missing, malformed or disallowed credential environment variable names, invalid or
  insecure endpoints, invalid issuers, invalid kinds or kind-specific endpoints, whitespace in redirect URLs, and
  invalid or duplicate provider scopes.
- If providers share a name, the first valid provider is kept and each later provider with that name is dropped with
  code `duplicate` and field `social.providers[i].name`. An earlier invalid provider does not reserve its name.
- One error is returned per dropped provider: its first validation error, in input order. `Field` refers to the
  zero-based index in the original input. The remaining providers keep their order and receive the same defaults as
  strict loading. If all providers are dropped, social login is disabled.

Fatal errors:

- Any decoding error: malformed JSON, trailing data, a missing `version`, unknown keys, wrong JSON types, or `null`
  values. This includes decoding errors inside an individual social provider, such as a provider that is not an object,
  an unknown provider key, or a field of the wrong type.
- Invalid host options.
- Any validation error outside individual social providers, including an unsupported version and invalid
  `apiTokens.defaultScopes`. These errors are checked before providers are dropped.

A fatal error returns a zero configuration, no dropped errors and the error. On success, the result passes
`config.ValidateWithOptions` with the same options. `LoadLenient` applies configuration validation only; additional
runtime checks, such as the rejection of the reserved provider name `local` by `auth.BuildSocialProviders`, still apply
when the providers are built.


## Write gate for consistent backups (2027-01-02)

fastygo/server 77f49b0 added `sqlstore.WriteGate` (`Enter(ctx) (release func(), err error)`) and
`sqlstore.NewPauseGate`, so a consistent backup can pause writes across the databases of an installation.
fastygo/auth writes directly to `*sql.DB` in `Users` (provider.go, social.go, social_link.go, devseed.go), in
`TokenGuard` (tokenguard.go) and in the `EnsureSystemTables` DDL (schema.go). Those writes bypassed the gate.

Decision:

- Package auth declares `type WriteGate interface { Enter(ctx context.Context) (release func(), err error) }`.
  It is structurally identical to `sqlstore.WriteGate`, so `*sqlstore.PauseGate` satisfies it without an adapter.
  The server type is not imported, because the `fastygo/server` version required by this module
  (`v0.0.0-20261231223401-d07f6b0b70d7`) predates the write gate. Importing it would couple auth to a server
  upgrade for every host.
- The gate is optional and nil by default, so existing behaviour is unchanged. It is set through the exported
  `Users.WriteGate` field, which matches the other optional `Users` settings, and through
  `TokenGuardOptions.WriteGate`, which matches the options struct of `NewTokenGuard`.
- Every write statement runs inside exactly one `Enter`/`release` pair. The release is deferred, so it also runs on
  panic. No operation enters the gate while it already holds it. `UpsertUser` enters once, either in its own update
  or in the `CreateUser` call it delegates to.
- `EnsureSystemTablesWithWriteGate` holds the gate once for the whole schema call. `EnsureSystemTables` keeps its
  signature and uses no gate.
- Gate errors are returned as `*WriteGateError`, which unwraps to the gate's error. `errors.Is` finds
  `domain.ErrWritePaused`, so hosts can answer HTTP 503 `write_paused`. `ResolveSocialUser` returns gate errors
  directly instead of passing them to its concurrent-callback conflict handling.
- The `api_tokens.last_used_at` updates are best-effort. The `WriteGate` interface has no non-blocking attempt, so
  the update calls `Enter` with a context limited to `LastUsedUpdateTimeout` (10 ms). If the gate does not admit it,
  the update is skipped and authentication succeeds. A skipped update leaves the previous `last_used_at`.

Limitation: Laravel Go writes sessions and remember-me state, including the framework `sessions` table, through its
own database layer. Those writes are outside fastygo/auth and are not admitted by this gate.

Tests: a guarding SQLite driver fails the test when a write statement runs without an active `Enter`. It covers every
exported write method, including `LinkSocial` and `UnlinkSocial` through the Laravel Go callback and disconnect
routes. A concurrency test under `-race` pauses the gate while writers run and checks that no write lands during the
pause. Other tests check that each operation enters the gate exactly once, that gate errors are preserved, and that
`last_used_at` is skipped while paused.
