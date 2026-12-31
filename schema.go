package auth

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
