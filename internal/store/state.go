package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/justin13888/symbolon/internal/accounts"
)

// State is what the portal owns and its replica copies.
type State struct {
	Accounts []accounts.Account `json:"accounts"`
	Passkeys []Passkey          `json:"passkeys"`
	Blocked  []string           `json:"blocked"`
	// Ended are the replica's sessions to end.
	Ended []string `json:"ended"`
	// Cutoffs are when accounts last lost all access, in Unix milliseconds.
	Cutoffs []Cutoff `json:"cutoffs"`
}

// Cutoff is when an account last lost all access. The replica ends what it has there when the time changes.
type Cutoff struct {
	Account string `json:"account"`
	Access  int64  `json:"access"`
}

// Empty reports whether no account was ever saved or removed: the database is new, perhaps by mistake.
func (s State) Empty() bool { return len(s.Accounts) == 0 && len(s.Cutoffs) == 0 }

// Hash names the accounts, passkeys and blocks, so two servers can be compared.
func (s State) Hash() string {
	s.Ended = nil
	raw, _ := json.Marshal(s) // plain fields always marshal
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// State returns the current state for a copy. It waits for a change that's under way, which already has its time: a copy
// without it must not count as later.
func (s *Store) State(ctx context.Context) (State, error) { return readState(ctx, s.tx) }

// StateNow is State for showing, and keeps no writer waiting.
func (s *Store) StateNow(ctx context.Context) (State, error) { return readState(ctx, s.view) }

// readState leaves out a blocked person's passkeys, so nothing they added can hold up the block.
func readState(ctx context.Context, within func(context.Context, func(*sql.Tx) error) error) (state State, err error) {
	err = within(ctx, func(tx *sql.Tx) error {
		if state.Accounts, err = query(ctx, tx, scanAccount, selectAccounts+"ORDER BY id"); err != nil {
			return err
		}
		if state.Passkeys, err = query(ctx, tx, scanPasskey, selectPasskeys+"WHERE person NOT IN (SELECT person FROM blocks) ORDER BY id"); err != nil {
			return err
		}
		if state.Blocked, err = blocked(ctx, tx); err != nil {
			return err
		}
		if state.Cutoffs, err = query(ctx, tx, func(rows *sql.Rows, c *Cutoff) error { return rows.Scan(&c.Account, &c.Access) },
			"SELECT account, access FROM cutoffs WHERE access > 0 ORDER BY account"); err != nil {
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
		// All at once, since two accounts may have swapped names.
		if _, err := tx.ExecContext(ctx, "DELETE FROM accounts"); err != nil {
			return err
		}
		for _, a := range state.Accounts {
			if err := putAccount(ctx, tx, a); err != nil {
				return err
			}
		}
		current, err := query(ctx, tx, scanPasskey, selectPasskeys)
		if err != nil {
			return err
		}
		for _, old := range current {
			kept := slices.ContainsFunc(state.Passkeys, func(p Passkey) bool {
				return string(p.ID) == string(old.ID) && p.Person == old.Person && p.Credential == old.Credential && p.Created == old.Created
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
		// The portal has fewer after a restore, and Hash counts them.
		kept, err := json.Marshal(state.Cutoffs)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM cutoffs WHERE NOT EXISTS (SELECT 1 FROM json_each(?) WHERE value ->> 'account' = account)", string(kept)); err != nil {
			return err
		}
		for _, c := range state.Cutoffs {
			// Everything goes when the time changes, rather than what's older: the two clocks may differ.
			err := one(tx.ExecContext(ctx, `INSERT INTO cutoffs (account, access) VALUES (?1, ?2)
				ON CONFLICT (account) DO UPDATE SET access = ?2 WHERE access <> ?2`, c.Account, c.Access))
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			for _, end := range []string{"DELETE FROM sessions WHERE person = ?", "DELETE FROM machine_tokens WHERE account = ?"} {
				if _, err := tx.ExecContext(ctx, end, c.Account); err != nil {
					return err
				}
			}
		}
		return endBlocked(ctx, tx)
	})
}

// Delivered records that the replica accepted a state, the Hash of what it then held, and which sessions it had. Two
// processes may send at once, so an answer that arrives late changes only what its own state asked for.
func (s *Store) Delivered(ctx context.Context, state State, issued int64, held string, sessions []Session) error {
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
		if err := set(ctx, tx, "replica_holds", held); err != nil {
			return err
		}
		return set(ctx, tx, "replica_sessions", string(raw))
	})
}

// InStep reports whether the replica said, after the last change, that it holds what's here now. Neither is enough alone:
// after this server's clock was ahead, a change can seem older than the last copy. And a change that was undone brings back
// the old hash, though the replica may have taken it and its answer been lost.
func (s *Store) InStep(ctx context.Context) (bool, error) {
	state, err := s.StateNow(ctx)
	if err != nil {
		return false, err
	}
	changed, delivered, _, err := s.Times(ctx)
	if err != nil {
		return false, err
	}
	var held string
	err = s.read.QueryRowContext(ctx, "SELECT coalesce((SELECT value FROM meta WHERE key = 'replica_holds'), '')").Scan(&held)
	return held == state.Hash() && delivered > changed && len(state.Ended) == 0, err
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
	ended, err := query(ctx, s.read, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, `SELECT session FROM ended
		UNION SELECT one.value ->> 'id' FROM json_each(?) AS one JOIN cutoffs ON account = one.value ->> 'person'
		WHERE one.value ->> 'created' <= access`, raw)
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

// endBlocked ends every session and machine token of those who are blocked.
func endBlocked(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM machine_tokens WHERE account IN (SELECT person FROM blocks)"); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE person IN (SELECT person FROM blocks)")
	return err
}

// set writes one of the store's own values.
func set(ctx context.Context, tx *sql.Tx, key string, value any) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2", key, value)
	return err
}
