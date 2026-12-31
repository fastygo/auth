# fastygo/auth

Thin authentication layer for the fastygo stack (`fastygo/server`, `fastygo/core`, `fastygo/adminity`) built on
[Laravel Go](https://github.com/laravel/go-framework) (`go.laravel.com`).

**Main rule: never duplicate what Laravel Go already provides.** This module only adds the glue the framework does not
have: a `auth.Users` provider over the `fastygo/server` store, a bearer-token guard for REST and MCP, account lifecycle
(export, erase, audit) and contract tests.

Status: planning. See [ADR-0001](docs/adr/ADR-0001-delegate-to-laravel-go.md). Pinned to `go.laravel.com v0.7.0`
until the stable `v1.0.0`; no tags before that.
