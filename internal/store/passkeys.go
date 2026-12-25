package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"slices"

	"github.com/justin13888/symbolon/internal/facts"
)

// Passkey is one registered passkey.
type Passkey struct {
	facts.Passkey
	Used int64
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

// PasskeyNames returns every passkey's name, by its person and then its PasskeyHash. Another server says which one a session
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

// RenamePasskey changes the name its owner sees.
func (s *Store) RenamePasskey(ctx context.Context, person string, id []byte, name string) error {
	return one(s.db.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ? AND person = ?", name, id, person))
}

// RemovePasskey ends a passkey for good, on every server, unless the person would have fewer than two.
func (s *Store) RemovePasskey(ctx context.Context, person string, id []byte) error {
	return s.change(ctx, func(tx *sql.Tx, set *facts.Set, held facts.State) ([]facts.Refusal, error) {
		theirs := slices.DeleteFunc(held.Passkeys, func(p facts.Passkey) bool { return p.Person != person })
		i := slices.IndexFunc(theirs, func(p facts.Passkey) bool { return bytes.Equal(p.ID, id) })
		if i < 0 {
			return nil, ErrNotFound
		}
		if len(theirs) <= 2 {
			return nil, ErrTooFew
		}
		return set.Learn(nil, []facts.Refusal{{Kind: facts.RemovedPasskey, Account: person, ID: theirs[i].Key()}}, held), nil
	})
}

// Block stops a person signing in, on every server, and ends every session of theirs.
func (s *Store) Block(ctx context.Context, person string) error {
	return s.change(ctx, func(tx *sql.Tx, set *facts.Set, held facts.State) ([]facts.Refusal, error) {
		return set.Learn(nil, []facts.Refusal{{Kind: facts.Block, Account: person, ID: rand.Text()}}, held), nil
	})
}

// Blocked returns everyone who is blocked.
func (s *Store) Blocked(ctx context.Context) ([]string, error) { return blocked(ctx, s.read) }

// blocked returns everyone who is blocked.
func blocked(ctx context.Context, db queryer) ([]string, error) {
	return query(ctx, db, func(rows *sql.Rows, person *string) error { return rows.Scan(person) },
		"SELECT person FROM blocks ORDER BY person")
}
