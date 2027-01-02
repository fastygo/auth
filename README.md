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

### Social provider credentials and endpoints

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
By default this applies everywhere, including loopback hosts. Set `config.Options.AllowLoopbackHTTP` to true for
configuration loading, validation, marshaling and `auth.BuildSocialProvidersWithOptions`, and set
`handlers.Hooks.AllowLoopbackHTTP` for per-request handler configurations, to allow plain HTTP only when the host is
exactly `localhost`, `127.0.0.1` or `::1`, with an optional port. HTTP to any other host remains rejected.

Both options default to false. Enable them only in development mode: loopback HTTP in production lets a configured
provider send server-side requests to local services (SSRF). `handlers.Hooks.Dev` does not enable HTTP.
`handlers.Hooks.AllowLoopbackHTTP` does not inherit the setting of the providers passed to `handlers.New`; static
providers use the options with which they were built. The CLI and the export package use the default unless the options described below are used.

**Behavior change:** in 0135c24, plain HTTP on loopback hosts was always allowed. It is now rejected unless the host
explicitly enables `AllowLoopbackHTTP`.

`config.Validate` enforces these rules. `auth.BuildSocialProviders` enforces them independently, and the providers check
them again immediately before reading credentials from `Hooks.SocialEnv` or another environment lookup.

Validation errors are `*config.ValidationError` values, also retrievable with `errors.As` from errors returned by the
builder. `Field` is a path such as `social.providers[2].clientSecretEnv`, `Code` is a stable machine-readable code, and
`Message` describes the problem. The error text keeps the existing `config: ...` format. See
[Validation error codes](#validation-error-codes).

The JSON Schema restricts the three endpoint fields to HTTPS and loopback HTTP. Because one schema serves both default
and development configurations, Go validation enforces whether loopback HTTP is enabled. For environment variable names it keeps the
general syntax pattern, because the host can change the prefix; its descriptions document the default, and the Go
validation always enforces the effective prefix.

Existing configurations that reference other environment variable names must move those credentials to allowed names.
The configuration CLI uses the default prefix. The export package uses the default prefix unless a custom prefix is passed to its `WithOptions` functions.

### Validation error codes

Every `*config.ValidationError` emitted by this module has a `Code`. Codes are **snake_case** strings and are a stable
contract for clients: match against `Code`, not against `Message`, whose wording may change. Existing code values will
not be renamed or reused; new codes may be added.

| Constant | Value | Meaning |
| --- | --- | --- |
| `config.CodeRequired` | `required` | A required value is empty or missing. |
| `config.CodeInvalidValue` | `invalid_value` | The value is not one of the supported values. |
| `config.CodeInvalidFormat` | `invalid_format` | The value does not match the required format. |
| `config.CodeOutOfRange` | `out_of_range` | A numeric value is outside the allowed range. |
| `config.CodeDuplicate` | `duplicate` | A provider or scope occurs more than once. |
| `config.CodeNotAllowed` | `not_allowed` | The value or setting is not permitted in this context. |
| `config.CodeEnvNotAllowed` | `env_not_allowed` | The environment variable is outside the allowed prefix. |
| `config.CodeInvalidURL` | `invalid_url` | The URL is malformed or uses an unsupported form. |
| `config.CodeInsecureURL` | `insecure_url` | The endpoint uses HTTP where HTTPS is required. |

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

Add `--allow-loopback-http` to `fastygo-auth export`, with `--out`, `--zip` or `--json`, to export a development
configuration that uses HTTP on `localhost`, `127.0.0.1` or `::1`. The generated application keeps this setting.
Pass the same flag to `fastygo-auth check` to verify such an export. Without the flag, both commands require HTTPS.
Other CLI commands always use the default options.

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
`auth.IdleTimeout`.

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

## License

Apache License 2.0, the same as `fastygo/core` and `fastygo/server`. See [LICENSE](LICENSE).

## Write gate for consistent backups

fastygo/server provides `sqlstore.WriteGate` and `sqlstore.NewPauseGate`, so a consistent backup can pause writes.
`Users` and `TokenGuard` write directly to `*sql.DB`, so a host that wants those writes paused too passes the same gate
to them.

```go
// WriteGate controls admission of database writes.
type WriteGate interface {
    Enter(ctx context.Context) (release func(), err error)
}
```

`auth.WriteGate` is structurally identical to `sqlstore.WriteGate`, so a `*sqlstore.PauseGate` satisfies it. This
package declares its own interface instead of importing the server type, because the `fastygo/server` version required
by this module predates the server write gate. Importing it would force every host to upgrade `fastygo/server`.

Set the gate before the provider or guard is used concurrently:

- `Users.WriteGate`: an exported field, like the other optional `Users` settings. It covers `CreateUser`,
  `UpsertUser`, `UpdatePassword`, `UpdateEmail`, `UpdateRememberToken`, `MarkEmailAsVerified`, `UpdateTwoFactor`,
  `SeedDevAdmin`, social login and linking (`ResolveSocialUser`), `LinkSocial` and `UnlinkSocial`.
- `TokenGuardOptions.WriteGate`: covers `CreateToken`, `RevokeToken` and the best-effort `last_used_at` update in
  `Authenticate` and `AuthenticateRecord`.
- `EnsureSystemTablesWithWriteGate(ctx, db, dialect, gate)`: like `EnsureSystemTables`, but holds the gate once for
  the whole call. `EnsureSystemTables` is unchanged and uses no gate.

Each write operation enters the gate once, before its statement, and releases it afterwards, including on panic.
Operations never enter the gate again while they hold it. When `Enter` fails, the operation returns a
`*auth.WriteGateError` whose `Unwrap` returns the gate error. `errors.Is` therefore finds errors such as the server's
`domain.ErrWritePaused`, and hosts can map them to HTTP 503 `write_paused`. Social login returns the gate error
unchanged instead of treating it as a concurrent-callback conflict.

The `api_tokens.last_used_at` update is best-effort. It calls `Enter` with a context limited to
`LastUsedUpdateTimeout` (10 ms). If the gate does not admit the update in that time, for example during a backup
pause, the update is skipped. Authentication still succeeds and never waits for the pause to end. A skipped update
only leaves `last_used_at` at its previous value.

**Limitation:** Laravel Go writes its own sessions and remember-me state, for example the `sessions` table and session
payloads, through the framework's database layer. Those writes do not pass through `Users` or `TokenGuard`, so this
gate does not pause them. A backup that must also freeze framework session writes has to pause them in the host or the
framework.
