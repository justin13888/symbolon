package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
)

// selectAccounts selects what scanAccount reads.
const selectAccounts = "SELECT data FROM accounts "

// scanAccount reads a row of selectAccounts.
func scanAccount(rows *sql.Rows, a *accounts.Account) error {
	var raw []byte
	return errors.Join(rows.Scan(&raw), json.Unmarshal(raw, a))
}

// Accounts returns every account, by username.
func (s *Store) Accounts(ctx context.Context) ([]accounts.Account, error) {
	return query(ctx, s.read, scanAccount, selectAccounts+"ORDER BY username")
}

// Account returns the account with this ID.
func (s *Store) Account(ctx context.Context, id string) (*accounts.Account, error) {
	return s.account(ctx, "id = ?", id)
}

// FindAccount returns the account with this username or email. No username looks like an email.
func (s *Store) FindAccount(ctx context.Context, who string) (*accounts.Account, error) {
	return s.account(ctx, "?1 IN (username, email)", strings.ToLower(who))
}

// account returns the one account that a fixed condition finds.
func (s *Store) account(ctx context.Context, where string, arg any) (*accounts.Account, error) {
	found, err := query(ctx, s.read, scanAccount, selectAccounts+"WHERE "+where, arg)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, ErrNotFound
	}
	return &found[0], nil
}

// SetAccount saves an account as a signed line gives it, and uses up the line.
func (s *Store) SetAccount(ctx context.Context, a accounts.Account, line Line) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := useLine(ctx, tx, a.ID, line); err != nil {
			return err
		}
		// Another account may have the username or email. A person can't become a machine, or the reverse.
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE
			CASE id WHEN ? THEN coalesce(data ->> 'machine', 0) <> ? ELSE username = ? OR email = ? END)`,
			a.ID, a.Machine, a.Username, strings.ToLower(a.Email)).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return ErrTaken
		}
		return putAccount(ctx, tx, a)
	})
}

// putAccount inserts or replaces an account.
func putAccount(ctx context.Context, tx *sql.Tx, a accounts.Account) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO accounts (id, username, email, data) VALUES (?1, ?2, nullif(?3, ''), ?4)
		ON CONFLICT (id) DO UPDATE SET username = ?2, email = nullif(?3, ''), data = ?4`,
		a.ID, a.Username, strings.ToLower(a.Email), string(raw))
	return err
}

// RemoveAccount deletes an account with everything it has, and uses up the line that asks for it.
func (s *Store) RemoveAccount(ctx context.Context, id string, line Line) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := useLine(ctx, tx, id, line); err != nil {
			return err
		}
		for _, remove := range []string{
			"DELETE FROM passkeys WHERE person = ?", // and the sessions they started
			"DELETE FROM machine_tokens WHERE account = ?",
			"DELETE FROM blocks WHERE person = ?",
		} {
			if _, err := tx.ExecContext(ctx, remove, id); err != nil {
				return err
			}
		}
		if err := endAccess(ctx, tx, id); err != nil {
			return err
		}
		return one(tx.ExecContext(ctx, "DELETE FROM accounts WHERE id = ?", id))
	})
}

// CreateMachineToken records that a machine proved a secret, to use one app.
func (s *Store) CreateMachineToken(ctx context.Context, account, secret, app string, length time.Duration) (string, error) {
	token := rand.Text()
	err := s.machines.take(func() error {
		return one(s.db.ExecContext(ctx, `INSERT INTO machine_tokens (id, account, secret, app, expires)
			SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE person = ?)`,
			hash(token), account, secret, app, now()+length.Milliseconds(), account))
	})
	if errors.Is(err, ErrNotFound) {
		return "", ErrBlocked
	}
	return token, err
}

// MachineToken returns the account behind a live token for app, and when the token ends.
func (s *Store) MachineToken(ctx context.Context, token, app string) (*accounts.Account, int64, error) {
	var id, secret string
	var expires int64
	if err := s.read.QueryRowContext(ctx, `SELECT account, secret, expires FROM machine_tokens
		WHERE id = ? AND app = ? AND expires > ? AND account NOT IN (SELECT person FROM blocks)`,
		hash(token), app, now()).Scan(&id, &secret, &expires); err != nil {
		return nil, 0, notFound(err)
	}
	a, err := s.Account(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if !a.HasSecret(secret) || !a.CanUse(app) {
		return nil, 0, ErrNotFound
	}
	return a, expires, nil
}
