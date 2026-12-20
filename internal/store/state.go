package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// State is what the portal owns and its replica copies.
type State struct {
	Passkeys []Passkey `json:"passkeys"`
	Blocked  []string  `json:"blocked"`
	// Ended are the replica's sessions to end.
	Ended []string `json:"ended"`
}

// Hash names the passkeys and blocks, so two servers can be compared.
func (s State) Hash() string {
	s.Ended = nil
	raw, _ := json.Marshal(s) // plain fields always marshal
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// State returns the current state. It leaves out a blocked person's passkeys, so nothing they added can hold up
// the block.
func (s *Store) State(ctx context.Context) (state State, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if state.Passkeys, err = query(ctx, tx, scanPasskey, selectPasskeys+"WHERE person NOT IN (SELECT person FROM blocks) ORDER BY id"); err != nil {
			return err
		}
		if state.Blocked, err = blocked(ctx, tx); err != nil {
			return err
		}
		state.Ended, err = query(ctx, tx, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, "SELECT session FROM ended")
		return err
	})
	return state, err
}

// Apply replaces the replica's state with one issued later than the last, and ends the sessions it no longer allows.
func (s *Store) Apply(ctx context.Context, state State, issued int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// ON CONFLICT ... WHERE touches no row unless this state is newer.
		err := one(tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('applied', ?1)
			ON CONFLICT (key) DO UPDATE SET value = ?1 WHERE value < ?1`, issued))
		if errors.Is(err, ErrNotFound) {
			return ErrStale
		}
		if err != nil {
			return err
		}
		current, err := query(ctx, tx, scanPasskey, selectPasskeys)
		if err != nil {
			return err
		}
		for _, old := range current {
			kept := slices.ContainsFunc(state.Passkeys, func(p Passkey) bool {
				return string(p.ID) == string(old.ID) && p.Person == old.Person && p.Credential == old.Credential
			})
			if !kept {
				if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ?", old.ID); err != nil {
					return err
				}
			}
		}
		for _, p := range state.Passkeys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys (id, person, name, credential, created)
				VALUES (?, ?, '', ?, ?) ON CONFLICT DO NOTHING`, p.ID, p.Person, p.Credential, p.Created); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM blocks"); err != nil {
			return err
		}
		for _, person := range state.Blocked {
			if _, err := tx.ExecContext(ctx, "INSERT INTO blocks (person, created) VALUES (?, ?)", person, issued); err != nil {
				return err
			}
		}
		for _, id := range state.Ended {
			if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", id); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE person IN (SELECT person FROM blocks)")
		return err
	})
}

// Delivered records that the replica accepted a state, and which sessions it then had. Two processes may send at
// once, so an answer that arrives late changes only what its own state asked for.
func (s *Store) Delivered(ctx context.Context, state State, issued int64, sessions []Session) error {
	raw, err := json.Marshal(sessions)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range state.Ended {
			if _, err := tx.ExecContext(ctx, "DELETE FROM ended WHERE session = ?", id); err != nil {
				return err
			}
		}
		err := one(tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('delivered', ?1)
			ON CONFLICT (key) DO UPDATE SET value = ?1 WHERE value < ?1`, issued))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return set(ctx, tx, "replica_sessions", string(raw))
	})
}

// ReplicaSessions returns the sessions the replica last reported, without those asked to end.
func (s *Store) ReplicaSessions(ctx context.Context) ([]Session, error) {
	var raw string
	err := s.read.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'replica_sessions'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []Session
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return nil, err
	}
	ended, err := query(ctx, s.read, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, "SELECT session FROM ended")
	return slices.DeleteFunc(all, func(one Session) bool {
		return one.Expires <= now() || slices.Contains(ended, one.ID)
	}), err
}

// Times returns when the state last changed, was last delivered to the replica, and was last applied here.
func (s *Store) Times(ctx context.Context) (changed, delivered, applied int64, err error) {
	err = s.read.QueryRowContext(ctx, `SELECT
		coalesce((SELECT value FROM meta WHERE key = 'changed'), 0),
		coalesce((SELECT value FROM meta WHERE key = 'delivered'), 0),
		coalesce((SELECT value FROM meta WHERE key = 'applied'), 0)`).Scan(&changed, &delivered, &applied)
	return changed, delivered, applied, err
}

// change is tx for anything the replica must learn.
func (s *Store) change(ctx context.Context, do func(*sql.Tx) error) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := do(tx); err != nil {
			return err
		}
		return set(ctx, tx, "changed", now())
	})
}

// set writes one of the store's own values.
func set(ctx context.Context, tx *sql.Tx, key string, value any) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2", key, value)
	return err
}
