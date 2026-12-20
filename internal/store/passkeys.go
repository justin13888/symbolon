package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Passkey is one registered passkey.
type Passkey struct {
	ID     []byte `json:"id"`
	Person string `json:"person"`
	Name   string `json:"-"`
	// Credential is the JSON the passkey package keeps.
	Credential string `json:"credential"`
	Created    int64  `json:"created"`
	Used       int64  `json:"-"`
}

// scanPasskey reads a row of selectPasskeys.
func scanPasskey(rows *sql.Rows, p *Passkey) error {
	return rows.Scan(&p.ID, &p.Person, &p.Name, &p.Credential, &p.Created, &p.Used)
}

// selectPasskeys selects what Passkey holds.
const selectPasskeys = "SELECT id, person, name, credential, created, used FROM passkeys " //nolint:gosec // not a credential

// Passkeys returns a person's passkeys, oldest first.
func (s *Store) Passkeys(ctx context.Context, person string) ([]Passkey, error) {
	return query(ctx, s.read, scanPasskey, selectPasskeys+"WHERE person = ? ORDER BY created, id", person)
}

// Permit is what allows a new passkey: a portal session, or a recovery line.
type Permit struct{ Session, Line string }

// String names the permit, to tie a prompt to it.
func (p Permit) String() string { return "session=" + p.Session + " line=" + p.Line }

// AddPasskey stores a new passkey if its permit still holds, and uses up a recovery line.
func (s *Store) AddPasskey(ctx context.Context, p Passkey, by Permit) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if by.Line != "" {
			if err := useLine(ctx, tx, by.Line); err != nil {
				return err
			}
		} else if err := tx.QueryRowContext(ctx, "SELECT id FROM sessions WHERE id = ? AND person = ?", by.Session, p.Person).Scan(new(string)); err != nil {
			return notFound(err)
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM passkeys WHERE person = ?", p.Person).Scan(&count); err != nil {
			return err
		}
		if count >= MaxPasskeys {
			return ErrTooMany
		}
		err := one(tx.ExecContext(ctx, `INSERT INTO passkeys (id, person, name, credential, created)
			SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE person = ?)`,
			p.ID, p.Person, p.Name, p.Credential, now(), p.Person))
		if errors.Is(err, ErrNotFound) {
			return ErrBlocked
		}
		return err
	})
}

// RenamePasskey changes the name its owner sees.
func (s *Store) RenamePasskey(ctx context.Context, person string, id []byte, name string) error {
	return one(s.db.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ? AND person = ?", name, id, person))
}

// RemovePasskey deletes a passkey and ends every session it started, unless the person would have fewer than two.
func (s *Store) RemovePasskey(ctx context.Context, person string, id []byte) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM passkeys WHERE person = ?", person).Scan(&count); err != nil {
			return err
		}
		if count <= 2 {
			return ErrTooFew
		}
		// This passkey may have allowed another one that isn't made yet.
		if _, err := tx.ExecContext(ctx, "DELETE FROM ceremonies WHERE person = ?", person); err != nil {
			return err
		}
		return one(tx.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ? AND person = ?", id, person))
	})
}

// Block stops a person signing in and ends every session of theirs.
func (s *Store) Block(ctx context.Context, person string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO blocks (person, created) VALUES (?, ?) ON CONFLICT DO NOTHING", person, now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE person = ?", person); err != nil {
			return err
		}
		// The replica gets the latest state only, so it wouldn't learn of a block lifted before the next snapshot.
		_, err := tx.ExecContext(ctx, `INSERT INTO ended (session) SELECT value ->> 'id'
			FROM json_each((SELECT value FROM meta WHERE key = 'replica_sessions'))
			WHERE value ->> 'person' = ? ON CONFLICT DO NOTHING`, person)
		return err
	})
}

// Unblock lifts a block and uses up the recovery line that allows it.
func (s *Store) Unblock(ctx context.Context, person, line string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := useLine(ctx, tx, line); err != nil {
			return err
		}
		return one(tx.ExecContext(ctx, "DELETE FROM blocks WHERE person = ?", person))
	})
}

// Blocked returns everyone who is blocked.
func (s *Store) Blocked(ctx context.Context) ([]string, error) {
	return blocked(ctx, s.read)
}

// blocked returns everyone who is blocked.
func blocked(ctx context.Context, db queryer) ([]string, error) {
	return query(ctx, db, func(rows *sql.Rows, person *string) error { return rows.Scan(person) },
		"SELECT person FROM blocks ORDER BY person")
}

// LineUsed reports whether a recovery line was already used.
func (s *Store) LineUsed(ctx context.Context, id string) (used bool, err error) {
	err = s.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM lines WHERE id = ?)", id).Scan(&used)
	return used, err
}

// useLine marks a recovery line as used, or returns ErrUsed.
func useLine(ctx context.Context, tx *sql.Tx, id string) error {
	// A line lives 30 minutes; a day is well past that.
	err := one(tx.ExecContext(ctx, "INSERT INTO lines (id, expires) VALUES (?, ?) ON CONFLICT DO NOTHING", id, now()+(24*time.Hour).Milliseconds()))
	if errors.Is(err, ErrNotFound) {
		return ErrUsed
	}
	return err
}
