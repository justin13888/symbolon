package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// PushedLifetime is how long a browser has to open a request that an app sent ahead.
const PushedLifetime = 5 * time.Minute

// Push stores a sign-in request that an app sent ahead, and returns the secret name to open it by. As in CreateRequest,
// the oldest make room.
func (s *Store) Push(ctx context.Context, app, data string) (string, error) {
	if len(data) > maxPendingSize {
		return "", ErrTooLong
	}
	name := NewToken()
	opens := now() + PushedLifetime.Milliseconds()
	return name, s.requests.take(func() error {
		return s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO pushed (id, app, data, opens, expires) VALUES (?, ?, ?, ?, ?)",
				tokenKey(name), app, data, opens, opens+requestLifetime.Milliseconds()); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM pushed WHERE id IN (SELECT id FROM pushed ORDER BY expires DESC LIMIT -1 OFFSET ?)`, maxPending)
			return err
		})
	})
}

// Pushed returns what an app sent ahead under this name, and the ID to give Continue. Opening it doesn't use it up, since a
// browser may load a page twice. Answering it does.
func (s *Store) Pushed(ctx context.Context, name, app string) (id, data string, err error) {
	id = tokenKey(name)
	err = s.read.QueryRowContext(ctx, "SELECT data FROM pushed WHERE id = ? AND app = ? AND opens > ?", id, app, now()).Scan(&data)
	return id, data, notFound(err)
}

// UseProof notes that something signed was used, or returns ErrUsed if it was before. It's forgotten at expires, so by then it
// must be refused for its age. It's on disk, so a restart forgets nothing, and neither does another version during a swap.
func (s *Store) UseProof(ctx context.Context, id string, expires time.Time) error {
	return useProof(ctx, s.db, id, expires)
}

// execer is a database or a transaction, to write to.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// useProof is UseProof, also within a transaction.
func useProof(ctx context.Context, db execer, id string, expires time.Time) error {
	err := one(db.ExecContext(ctx, "INSERT INTO proofs (id, expires) VALUES (?, ?) ON CONFLICT DO NOTHING", tokenKey(id), expires.UnixMilli()))
	if errors.Is(err, ErrNotFound) {
		return ErrUsed
	}
	return err
}
