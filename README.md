# fastygo/auth

Thin authentication layer for the fastygo stack (`fastygo/server`, `fastygo/core`, `fastygo/adminity`) built on
[Laravel Go](https://github.com/laravel/go-framework) (`go.laravel.com`).

**Main rule: never duplicate what Laravel Go already provides.** This module only adds the glue the framework does not
have: an `auth.Users` provider over the Entity v3 system table `users`, a bearer-token guard for REST and MCP, account
lifecycle (export, erase, audit) and contract tests.

Status: A1 and A2 implemented. See [ADR-0001](docs/adr/ADR-0001-delegate-to-laravel-go.md). Pinned to `go.laravel.com v0.7.0`
until the stable `v1.0.0`; no tags before that.

## A1 contents

- `User` and `Users`: `auth.Users[User]`, `auth.EmailVerifier[User]`, `auth.TwoFactorUpdater[User]` over the Entity v3
  `users` table (SQLite, PostgreSQL). `remember_token` stores the SHA-256 of the remember token; `RememberHash`
  middleware makes the framework comparison work.
- `User.Identity`: user id, tenant and roles for a later `domain.Principal`.
- `Users.SeedDevAdmin`: dev user `admin` / `admin@123`, only with `FASTYGO_AUTH_DEV_SEED=1` and never in production.
- `SessionBridge` and `RequirePasswordConfirmed`: password confirmation checks inside a plain `http.Handler`.
- Not stored yet: email verification and two-factor credentials (no columns in Entity v3; see ADR).
- A2: `TokenGuard` implements `httpapi.Authenticator` over `api_tokens` (lookup by SHA-256 `token_hash`),
  `IssueToken` returns a 256-bit `fgk_` token once with its hash and display prefix. See ADR-0001, section A2.

```sh
go vet ./...
go test -race ./...                       # set TEST_POSTGRES_URL to include PostgreSQL
```

## A6: auth.config.json

- `schema/auth.config.schema.json`: JSON Schema 2020-12 for `auth.config.json`, `version` 1.
- `config`: `Load`, `Validate`, `Defaults` and canonical `Marshal` (stable key order, LF, final newline).
- `examples/adminity.auth.config.json`: AdminitY profile. `examples/authfly.auth.config.json`: Authfly as an external
  OpenID Connect provider through Laravel Go `social.OAuth2`.

Social login lists built-in providers (`google`, `github`, `microsoft`) and custom `oidc` providers with explicit
`authorizeUrl`, `tokenUrl` and `userinfoUrl`, because Laravel Go v0.7.0 has no discovery. Credentials are environment
variable names only. See ADR-0001, section A6.

## A7: social login

- `BuildSocialProviders(cfg.Social.Providers, nil)` reads client credentials from the environment variables named in
  `auth.config.json` at runtime. Put `Custom()` into `laravel.Options.SocialProviders` (or call `Register`) and use
  `ApplyBuiltin` for Google, GitHub and Microsoft.
- In the redirect route return `providers.Redirect(r, provider)`.
- In the callback route call `users.SocialLogin(r, providers, provider, auth.SocialLoginOptions{LinkByVerifiedEmail: cfg.Social.LinkByVerifiedEmail})`.
  It validates the callback through Laravel Go, resolves the `users` row and signs the user in.
  `users.ResolveSocialUser` does only the database part.
- Linking by verified email is off by default (`social.linkByVerifiedEmail`). See ADR-0001, section A7, for errors and
  the cases that are not verified.

### Connecting and disconnecting a provider

- Connect: return `users.LinkSocialRedirect(r, providers, provider)` from the profile's connect route.
- Callback: use `users.SocialCallback(r, providers, provider, opts)`, or check `auth.IsSocialLinkCallback(r, provider)`
  and call `users.LinkSocial` or `users.SocialLogin`. Start login redirects with `providers.Redirect`.
- Disconnect: call `users.UnlinkSocial(r, lgauth.User[auth.User](r))`, where `r` is the `*web.Request`.
- Set `users.PasswordConfirmationWithin = time.Duration(cfg.PasswordConfirmation.WithinMinutes) * time.Minute`.

A user can connect only one external identity, because `users` has a single `provider` and `external_id` pair.
See the A7 addendum in ADR-0001.
