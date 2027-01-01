package migrations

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
