package auth

import (
	"context"
	"database/sql"
	"strings"
)

// SystemTablesDDL is the DDL of the Entity v3 system tables used by
// fastygo/auth, in the shape of fastygo/laravel-starter migration
// 2026_12_19_000000_create_system_tables, written as plain SQL for SQLite and
// PostgreSQL. It is meant for tests and local tooling only: production tables
// are created by the Entity v3 system-table migration of the host starter.
// Never call session.CreateTable from go.laravel.com: it declares user_id as
// BIGINT, while Entity v3 stores TEXT ULIDs.
//
// users.remember_token TEXT NULL is added by the separate additive migration
// 2027_01_01_000000_add_remember_token_to_users of fastygo/laravel-starter (07dd89f),
// mirrored below by RememberTokenDDL.
//
// users.email_verified_at and users.two_factor (both TEXT NULL) are added by
// 2027_01_01_000001_add_auth_columns_to_users, mirrored below by AuthColumnsDDL.
const SystemTablesDDL = `
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NULL,
  ip_address TEXT NULL,
  user_agent TEXT NULL,
  payload TEXT NOT NULL,
  last_activity TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_id_index ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_last_activity_index ON sessions (last_activity);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'editor',
  provider TEXT NOT NULL DEFAULT 'local',
  external_id TEXT NULL UNIQUE,
  password_hash TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '',
  user_id TEXT NULL,
  last_used_at TEXT NULL,
  expires_at TEXT NULL,
  created_at TEXT NOT NULL
);
`

// RememberTokenDDL adds users.remember_token TEXT NULL, as laravel-starter
// migration 2027_01_01_000000_add_remember_token_to_users does. fastygo/auth
// stores the hex SHA-256 of the remember token there, never the raw token.
const RememberTokenDDL = `ALTER TABLE users ADD COLUMN remember_token TEXT NULL;`

// AuthColumnsDDL adds users.email_verified_at and users.two_factor (both TEXT NULL),
// as laravel-starter migration 2027_01_01_000001_add_auth_columns_to_users does.
const AuthColumnsDDL = `
ALTER TABLE users ADD COLUMN email_verified_at TEXT NULL;
ALTER TABLE users ADD COLUMN two_factor TEXT NULL;
`

// APITokensColumnsDDL adds api_tokens.tenant_id (indexed) and api_tokens.revoked_at,
// as laravel-starter migration 2027_01_01_000001_add_auth_columns does.
const APITokensColumnsDDL = `
ALTER TABLE api_tokens ADD COLUMN tenant_id TEXT NULL;
ALTER TABLE api_tokens ADD COLUMN revoked_at TEXT NULL;
CREATE INDEX IF NOT EXISTS api_tokens_tenant_id_index ON api_tokens (tenant_id);
`

// EnsureSystemTables idempotently creates the Entity v3 system tables and adds
// remember_token, email_verified_at and two_factor columns on users if missing.
func EnsureSystemTables(ctx context.Context, db *sql.DB, dialect Dialect) error {
	return EnsureSystemTablesWithWriteGate(ctx, db, dialect, nil)
}

// EnsureSystemTablesWithWriteGate is [EnsureSystemTables] admitted by gate.
// The whole call holds the gate once, from before the first statement until
// after the last one, so a backup pause never observes a partially migrated
// schema. A nil gate behaves like EnsureSystemTables. If gate rejects the
// call, the returned error is a [*WriteGateError].
func EnsureSystemTablesWithWriteGate(ctx context.Context, db *sql.DB, dialect Dialect, gate WriteGate) error {
	release, err := enterWriteGate(ctx, gate)
	if err != nil {
		return err
	}
	defer release()
	if _, err := db.ExecContext(ctx, SystemTablesDDL); err != nil {
		return err
	}
	cols := []string{"remember_token", "email_verified_at", "two_factor"}
	for _, col := range cols {
		exists, err := hasColumn(ctx, db, dialect, "users", col)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN "+col+" TEXT NULL"); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate") && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
				return err
			}
		}
	}
	for _, col := range []string{"tenant_id", "revoked_at"} {
		exists, err := hasColumn(ctx, db, dialect, "api_tokens", col)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE api_tokens ADD COLUMN "+col+" TEXT NULL"); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate") && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
				return err
			}
		}
	}
	if _, err := db.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS api_tokens_tenant_id_index ON api_tokens (tenant_id)"); err != nil {
		return err
	}
	return nil
}

func hasColumn(ctx context.Context, db *sql.DB, dialect Dialect, table, col string) (bool, error) {
	if dialect == Postgres {
		var n int
		err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
			table, col).Scan(&n)
		return n > 0, err
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}
