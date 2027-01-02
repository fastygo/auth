package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WriteGate controls admission of database writes so that a host can pause all
// writes, for example while it takes a consistent backup.
//
// It is structurally identical to sqlstore.WriteGate in fastygo/server, so a
// *sqlstore.PauseGate satisfies it. fastygo/auth declares its own interface
// instead of importing that type: the fastygo/server version currently required
// by this module predates the server write gate, and importing it would force
// every host to upgrade fastygo/server. Enter must respect ctx. On success the
// caller calls release exactly once, after the write statement or transaction
// has finished.
type WriteGate interface {
	Enter(ctx context.Context) (release func(), err error)
}

// WriteGateError is returned when [WriteGate.Enter] rejects a write. Err is the
// error returned by the gate, so errors.Is finds it, for example the
// fastygo/server error domain.ErrWritePaused or a context error. Hosts can map
// it to HTTP 503 write_paused.
type WriteGateError struct {
	Err error
}

func (e *WriteGateError) Error() string {
	if e.Err == nil {
		return "auth: write gate"
	}
	return "auth: write gate: " + e.Err.Error()
}

// Unwrap returns the error returned by the gate.
func (e *WriteGateError) Unwrap() error { return e.Err }

// LastUsedUpdateTimeout bounds how long the best-effort api_tokens.last_used_at
// update waits for the write gate. When the gate does not admit the update
// within this time, for example during a backup pause, the update is skipped
// and authentication still succeeds.
const LastUsedUpdateTimeout = 10 * time.Millisecond

func enterWriteGate(ctx context.Context, gate WriteGate) (func(), error) {
	if gate == nil {
		return func() {}, nil
	}
	release, err := gate.Enter(ctx)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, &WriteGateError{Err: err}
	}
	if release == nil {
		release = func() {}
	}
	return release, nil
}

// execWrite runs one write statement while holding gate.
func execWrite(ctx context.Context, db *sql.DB, gate WriteGate, query string, args ...any) (sql.Result, error) {
	release, err := enterWriteGate(ctx, gate)
	if err != nil {
		return nil, err
	}
	defer release()
	return db.ExecContext(ctx, query, args...)
}

func (p *Users) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return execWrite(ctx, p.db, p.WriteGate, query, args...)
}

func (g *TokenGuard) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return execWrite(ctx, g.db, g.opts.WriteGate, query, args...)
}

// touchLastUsed performs the best-effort last_used_at update. It never waits
// for a paused gate longer than LastUsedUpdateTimeout and ignores every error,
// including a rejected gate, so authentication is not blocked or failed.
func (g *TokenGuard) touchLastUsed(ctx context.Context, id, at string) {
	gate := g.opts.WriteGate
	if gate == nil {
		_, _ = g.db.ExecContext(ctx, g.bind("UPDATE api_tokens SET last_used_at = ? WHERE id = ?"), at, id)
		return
	}
	attempt, cancel := context.WithTimeout(ctx, LastUsedUpdateTimeout)
	defer cancel()
	release, err := gate.Enter(attempt)
	if err != nil {
		if release != nil {
			release()
		}
		return
	}
	if release == nil {
		release = func() {}
	}
	defer release()
	_, _ = g.db.ExecContext(ctx, g.bind("UPDATE api_tokens SET last_used_at = ? WHERE id = ?"), at, id)
}

func isWriteGateError(err error) bool {
	var gateErr *WriteGateError
	return errors.As(err, &gateErr)
}
