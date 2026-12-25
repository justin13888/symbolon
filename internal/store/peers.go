package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

// Peer is what another server said last.
type Peer struct {
	Name string
	// Holds is the hash of its facts.
	Holds    string
	Sessions []Session
	// Wait is the ID of its wait for a baseline, or empty.
	Wait string
}

// Heard keeps what another server said, and forgets the sessions it was asked to end.
func (s *Store) Heard(ctx context.Context, p Peer, ended []string) error {
	raw, err := json.Marshal(p.Sessions)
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
		_, err := tx.ExecContext(ctx, `INSERT INTO peers (name, holds, sessions, wait) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT (name) DO UPDATE SET holds = ?2, sessions = ?3, wait = ?4`, p.Name, p.Holds, string(raw), p.Wait)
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
	var raw string
	err := s.read.QueryRowContext(ctx, "SELECT holds, sessions, wait FROM peers WHERE name = ?", name).Scan(&p.Holds, &raw, &p.Wait)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(raw), &p.Sessions); err != nil {
		return p, err
	}
	ended, err := s.Endings(ctx, name)
	p.Sessions = slices.DeleteFunc(p.Sessions, func(one Session) bool { return one.Expires <= now() || slices.Contains(ended, one.ID) })
	return p, err
}
