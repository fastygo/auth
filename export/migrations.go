package export

// migrations returns the laravel-starter migrations in the starter format.
// Each file registers itself by name in init, and the starter sorts
// migrations.All by name. The framework records applied names in the
// migrations table, so a starter that already has these migrations does not
// run them again. Copy only the files the target app does not have, because
// two files with the same migration name would register it twice.
func migrations() map[string]string {
	return map[string]string{
		"database/migrations/migrations.go": `package migrations

import (
	"cmp"
	"context"
	"slices"

	"go.laravel.com/db"
)

// All lists all migrations in deterministic order (matching fastyrusty/starter 1:1).
var All []db.Migration

func register(name string, run func(ctx context.Context) error) {
	All = append(All, db.Migration{Name: name, Run: run})
	slices.SortFunc(All, func(a, b db.Migration) int { return cmp.Compare(a.Name, b.Name) })
}
`,
		"database/migrations/2026_12_19_000000_create_system_tables.go": `package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// Unified system tables shared identically with fastyrusty/starter (Rust):
// sessions (with user_id TEXT NULL), users, and api_tokens.
func init() { register("2026_12_19_000000_create_system_tables", createSystemTables) }

func createSystemTables(ctx context.Context) error {
	if err := schema.Create(ctx, "sessions", func(t *schema.Blueprint) {
		t.Text("id").Primary()
		t.Text("user_id").Nullable().Index()
		t.Text("ip_address").Nullable()
		t.Text("user_agent").Nullable()
		t.LongText("payload")
		t.Timestamp("last_activity").Index()
	}); err != nil {
		return err
	}
	if err := schema.Create(ctx, "users", func(t *schema.Blueprint) {
		t.Text("id").Primary()
		t.Text("email").Unique()
		t.Text("name").Default("")
		t.Text("role").Default("editor")
		t.Text("provider").Default("local")
		t.Text("external_id").Nullable().Unique()
		t.Text("password_hash").Nullable()
		t.Text("created_at")
		t.Text("updated_at")
	}); err != nil {
		return err
	}
	return schema.Create(ctx, "api_tokens", func(t *schema.Blueprint) {
		t.Text("id").Primary()
		t.Text("name")
		t.Text("token_hash").Unique()
		t.Text("scopes").Default("")
		t.Text("user_id").Nullable()
		t.Text("last_used_at").Nullable()
		t.Text("expires_at").Nullable()
		t.Text("created_at")
	})
}
`,
		"database/migrations/2027_01_01_000000_add_remember_token_to_users.go": `package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// users.remember_token TEXT NULL for "remember me" sessions. A separate additive
// migration so existing databases upgrade in place; mirrored 1:1 in fastyrusty/starter.
func init() { register("2027_01_01_000000_add_remember_token_to_users", addRememberToken) }

func addRememberToken(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(t *schema.Blueprint) {
		t.Text("remember_token").Nullable()
	})
}
`,
		"database/migrations/2027_01_01_000001_add_auth_columns.go": `package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// Additive auth columns for users (email_verified_at, two_factor) and api_tokens
// (tenant_id + index, revoked_at), all TEXT NULL. Mirrored 1:1 in fastyrusty/starter.
func init() { register("2027_01_01_000001_add_auth_columns", addAuthColumns) }

func addAuthColumns(ctx context.Context) error {
	if err := schema.Alter(ctx, "users", func(t *schema.Blueprint) {
		t.Text("email_verified_at").Nullable()
		t.Text("two_factor").Nullable()
	}); err != nil {
		return err
	}
	return schema.Alter(ctx, "api_tokens", func(t *schema.Blueprint) {
		t.Text("tenant_id").Nullable()
		t.Text("revoked_at").Nullable()
		t.Index("tenant_id")
	})
}
`,
	}
}
