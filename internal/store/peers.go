package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/justin13888/symbolon/internal/facts"
)

// Peer is what another server said last.
type Peer struct {
	Name string
	// Holds is the hash of its facts.
	Holds    string
	Sessions []Session
	// Wait is the ID of its wait for a baseline, or empty.
	Wait string
	facts.Says
}

// Heard keeps what another server said, and forgets the sessions it was asked to end.
func (s *Store) Heard(ctx context.Context, p Peer, ended []string) error {
	raw, err := json.Marshal(p.Sessions)
	if err != nil {
		return err
	}
	reads, err := json.Marshal(append([]string{}, p.Reads...)) // never null
	if err != nil {
		return err
	}
	gone, err := json.Marshal(ended)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM endings WHERE peer = ? AND session IN (SELECT value FROM json_each(?))", p.Name, string(gone)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO peers (name, holds, sessions, wait, version, reads) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
			ON CONFLICT (name) DO UPDATE SET holds = ?2, sessions = ?3, wait = ?4, version = ?5, reads = ?6`, p.Name, p.Holds, string(raw), p.Wait, p.Version, string(reads))
		return err
	})
}

// Endings returns the sessions another server should end.
func (s *Store) Endings(ctx context.Context, peer string) ([]string, error) {
	return query(ctx, s.read, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, "SELECT session FROM endings WHERE peer = ?", peer)
}

// Peer returns what another server said last, without the sessions it's asked to end. It has no Holds if it never did.
func (s *Store) Peer(ctx context.Context, name string) (Peer, error) {
	p := Peer{Name: name}
	var raw, reads string
	err := s.read.QueryRowContext(ctx, "SELECT holds, sessions, wait, version, reads FROM peers WHERE name = ?", name).Scan(&p.Holds, &raw, &p.Wait, &p.Version, &reads)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := errors.Join(json.Unmarshal([]byte(raw), &p.Sessions), json.Unmarshal([]byte(reads), &p.Reads)); err != nil {
		return p, err
	}
	ended, err := s.Endings(ctx, name)
	p.Sessions = slices.DeleteFunc(p.Sessions, func(one Session) bool { return one.Expires <= now() || slices.Contains(ended, one.ID) })
	return p, err
}
