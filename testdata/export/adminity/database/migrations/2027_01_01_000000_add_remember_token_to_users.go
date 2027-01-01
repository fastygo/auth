package migrations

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
