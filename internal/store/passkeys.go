package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

// PasskeyNames returns every passkey's name, by its person and then its PasskeyHash. The replica says which one a session
// began with, and mustn't have one person shown the name of another's.
func (s *Store) PasskeyNames(ctx context.Context) (map[string]map[string]string, error) {
	all, err := query(ctx, s.read, scanPasskey, selectPasskeys)
	names := map[string]map[string]string{}
	for _, p := range all {
		if names[p.Person] == nil {
			names[p.Person] = map[string]string{}
		}
		names[p.Person][PasskeyHash(p.ID)] = p.Name
	}
	return names, err
}

// Permit is what allows a new passkey: a portal session, or a signed line.
type Permit struct {
	Session string
	Line    Line
	// StartOver removes every other passkey, and a block, once the new one is made. Only a line may allow it.
	StartOver bool
}

// String names the permit, to tie a prompt to it.
func (p Permit) String() string {
	return fmt.Sprintf("session=%s line=%s start-over=%t", p.Session, p.Line.ID, p.StartOver)
}

// AddPasskey stores a new passkey if its permit still holds, and uses up a line.
func (s *Store) AddPasskey(ctx context.Context, p Passkey, by Permit) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if by.Line.ID != "" {
			if err := useLine(ctx, tx, p.Person, by.Line); err != nil {
				return err
			}
		} else if err := tx.QueryRowContext(ctx, "SELECT id FROM sessions WHERE id = ? AND person = ?", by.Session, p.Person).Scan(new(string)); err != nil {
			return notFound(err)
		}
		if by.StartOver && by.Line.ID != "" {
			for _, remove := range []string{"DELETE FROM passkeys WHERE person = ?", "DELETE FROM blocks WHERE person = ?"} {
				if _, err := tx.ExecContext(ctx, remove, p.Person); err != nil {
					return err
				}
			}
			if err := endAccess(ctx, tx, p.Person); err != nil {
				return err
			}
		}
		// The account may have been removed since the prompt.
		if err := tx.QueryRowContext(ctx, "SELECT id FROM accounts WHERE id = ?", p.Person).Scan(new(string)); err != nil {
			return notFound(err)
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM passkeys WHERE person = ?", p.Person).Scan(&count); err != nil {
			return err
		}
		if count >= MaxPasskeys {
			return ErrTooMany
		}
		// The browser isn't told which passkeys exist, so a device may offer one again.
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM passkeys WHERE id = ?", p.ID).Scan(new(int)); err == nil {
			return ErrKnown
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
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
		if err := endBlocked(ctx, tx); err != nil {
			return err
		}
		// The replica gets the latest state only, so it wouldn't learn of a block lifted before the next snapshot.
		if err := endAccess(ctx, tx, person); err != nil {
			return err
		}
		// A line signed before the block doesn't know of it.
		_, err := tx.ExecContext(ctx, "UPDATE cutoffs SET line = ? WHERE account = ?", now(), person)
		return err
	})
}

// Unblock lifts a block and uses up the line that allows it.
func (s *Store) Unblock(ctx context.Context, person string, line Line) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := useLine(ctx, tx, person, line); err != nil {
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

// Line is a signed line: its ID and when it was signed, in Unix milliseconds.
type Line struct {
	ID      string
	Created int64
}

// inOrder is the rule that an account's lines count only in the order they were signed, so that an old one can't undo
// what came after it. They're signed in whole seconds.
const inOrder = "line <= ?2 + 999"

// CheckLine returns ErrUsed if the line was already used, or is older than what has since happened to the account.
func (s *Store) CheckLine(ctx context.Context, account string, l Line) error {
	var refused bool
	err := s.read.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM lines WHERE id = ?1)
		OR EXISTS (SELECT 1 FROM cutoffs WHERE account = ?3 AND NOT `+inOrder+")", l.ID, l.Created, account).Scan(&refused)
	if err == nil && refused {
		return ErrUsed
	}
	return err
}

// useLine uses up a line, or returns ErrUsed as CheckLine does.
func useLine(ctx context.Context, tx *sql.Tx, account string, l Line) error {
	// A line lives at most 30 minutes; a day is well past that.
	err := one(tx.ExecContext(ctx, "INSERT INTO lines (id, expires) VALUES (?, ?) ON CONFLICT DO NOTHING", l.ID, now()+(24*time.Hour).Milliseconds()))
	if err == nil {
		err = one(tx.ExecContext(ctx, `INSERT INTO cutoffs (account, line) VALUES (?1, ?2)
			ON CONFLICT (account) DO UPDATE SET line = max(line, ?2) WHERE `+inOrder, account, l.Created))
	}
	if errors.Is(err, ErrNotFound) {
		return ErrUsed
	}
	return err
}

// endAccess ends what the account could do until now, also on the replica.
func endAccess(ctx context.Context, tx *sql.Tx, account string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO cutoffs (account, access) VALUES (?1, ?2) ON CONFLICT (account) DO UPDATE SET access = ?2", account, now())
	return err
}
