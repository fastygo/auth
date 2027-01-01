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
  middleware makes the framework comparison work. Signing in again with "remember me" issues a usable cookie and
  keeps other devices' remember cookies working. The same middleware fixes cookies reissued after a password or
  two-factor change. No migration is required.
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

## A8: export

`export.Build` turns an `auth.config.json` into a deterministic file tree. The AdminitY constructor calls it from the panel Go backend and shows the tree and the manifest in the UI.

```go
cfg, err := config.Load(data)
if err != nil {
	return err
}
tree, err := export.Build(cfg)
if err != nil {
	return err
}
// tree JSON is an object of paths to file contents.
// tree[export.ManifestName] is auth.export.json, including screens ["login", "profile"].
if err := tree.WriteDir(dir); err != nil {
	return err
}
```

The tree contains the canonical `auth.config.json`, `.env.example` with environment names only, the laravel-starter auth migrations, `authwire/authwire.go`, `authwire/makeuser.go` and `auth.export.json`. Screens are not generated. The manifest references the fastygo/core screen spec IDs `login` and `profile`. Copy only the migration files the target app does not already have. The generated wiring imports `app/database/migrations`, so the target module must be named `app`.

Golden files are under `testdata/export/`. Run `go test ./export -update` to rewrite them. See ADR-0001, section A8.

## A9: HTTP handlers and embedded schema

- `github.com/fastygo/auth/handlers`: reusable JSON-only auth handlers matching `fastygo/core`'s panel contract (login, logout, me, options, remember-me, idle expiry, password confirmation, 2FA + recovery codes, forgot/reset password, email verification, profile password/email, and social redirect/callback/connect/disconnect).
- `handlers.Mount(r, h, mw...)` mounts the routes on a Laravel Go router under `h.Prefix()`; individual `http.Handler` getters and `h.Handler()` support mounting inside an existing `http.ServeMux`.
- `auth.IdleTimeout`, `auth.CheckIdle`, and `auth.TouchIdle` enforce session idle expiry and clear remember-me cookies on timeout.
- `github.com/fastygo/auth/schema`: `schema.JSON` embeds `schema/auth.config.schema.json` via `go:embed`.
- `export.Build` now mounts the real `handlers` instead of 501 placeholders.

See ADR-0001, section A9, for the full route table and the `fastygo/core` migration map.

## A10: CLI

`fastygo-auth` is the command-line shell over the same library as the AdminitY auth constructor. Both produce byte-identical exports.

Install:

```sh
go install github.com/fastygo/auth/cmd/fastygo-auth@latest
```

Examples:

```sh
fastygo-auth init --profile adminity -o auth.config.json
fastygo-auth validate auth.config.json
fastygo-auth set auth.config.json twoFactor.enabled=true session.driver=database
fastygo-auth get auth.config.json login.identifier
fastygo-auth schema > auth.config.schema.json
fastygo-auth export auth.config.json --out ./auth-export
fastygo-auth export auth.config.json --zip auth-export.zip
fastygo-auth export auth.config.json --json
fastygo-auth check auth.config.json --dir ./auth-export
fastygo-auth version
```

Use `-` as the file name to read the configuration from standard input. Exit codes: 0 success, 1 validation error or failed check, 2 usage error.

`export --zip` writes `Tree.Zip()`. `export --json` writes the constructor export response (`export.ConstructorJSON`). See ADR-0001, section A10.

## Per-request handler configuration

Set `handlers.Hooks.ConfigFor` to resolve `auth.config.json` for each request, for example per tenant:

```go
hooks.ConfigFor = func(r *http.Request) (config.Config, error) {
	return loadTenantConfig(r)
}
```

When the hook is nil, handlers use the configuration passed to `handlers.New` and mount feature routes according to
that configuration. When it is set, 2FA, password reset, and email verification routes are always mounted and return
501 with their `*_unavailable` code if the request's configuration disables them. The login throttle,
`login.identifier`, password-confirmation window, and idle timeout also come from that configuration.
`Hooks.IdleTimeout` and `Hooks.ConfirmTTL` keep overriding it. An error from `ConfigFor` returns a generic 500 JSON
error. Hosts that enforce idle timeouts on other routes can use `handlers.IdleMiddleware()` instead of
`auth.IdleTimeout`. Social providers remain those passed to `handlers.New`.
