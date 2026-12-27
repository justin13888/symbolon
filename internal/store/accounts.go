package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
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

// Warnings returns what's weaker about any account than it could be.
func (s *Store) Warnings(ctx context.Context) (all []string, err error) {
	people, err := s.Accounts(ctx)
	for _, a := range people {
		all = append(all, a.Warnings()...)
	}
	return all, err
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

// putAccount inserts an account.
func putAccount(ctx context.Context, tx *sql.Tx, a accounts.Account) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO accounts (id, username, email, data) VALUES (?, ?, nullif(?, ''), ?)`,
		a.ID, a.Username, strings.ToLower(a.Email), string(raw))
	return err
}

// CreateMachineToken records that a machine proved a secret, to use one app. It refuses one more than most that haven't expired, and ends
// none of them early.
func (s *Store) CreateMachineToken(ctx context.Context, account, secret, app string, length time.Duration, most int) (string, error) {
	token := NewToken()
	return token, s.machines.take(func() error {
		return s.tx(ctx, func(tx *sql.Tx) error {
			if out, err := blocked(ctx, tx); err != nil || slices.Contains(out, account) {
				return cmp.Or(err, ErrBlocked)
			}
			var held int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM machine_tokens WHERE account = ? AND expires > ?", account, now()).Scan(&held); err != nil {
				return err
			}
			if held >= most {
				return ErrTokens
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO machine_tokens (id, account, secret, app, expires) VALUES (?, ?, ?, ?, ?)",
				hash(token), account, secret, app, now()+length.Milliseconds()); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO secret_uses (account, secret, used) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET used = excluded.used", account, secret, now())
			return err
		})
	})
}

// EndMachineToken ends a token if it's this account's.
func (s *Store) EndMachineToken(ctx context.Context, token, account string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM machine_tokens WHERE id = ? AND account = ?", hash(token), account)
	return err
}

// SecretUse is a machine's secret, by its hash.
type SecretUse struct{ Account, Secret string }

// SecretUses returns when a token was last given here for each secret that ever got one, in Unix milliseconds.
func (s *Store) SecretUses(ctx context.Context) (map[SecretUse]int64, error) {
	type use struct {
		SecretUse
		at int64
	}
	all, err := query(ctx, s.read, func(rows *sql.Rows, u *use) error { return rows.Scan(&u.Account, &u.Secret, &u.at) }, "SELECT account, secret, used FROM secret_uses")
	uses := map[SecretUse]int64{}
	for _, u := range all {
		uses[u.SecretUse] = u.at
	}
	return uses, err
}

// MachineToken returns the account behind a live token for app, and when the token ends. The secret that it was given for must still work at
// this server, by its name.
func (s *Store) MachineToken(ctx context.Context, token, app, server string) (*accounts.Account, int64, error) {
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
	if !a.HasSecret(secret, server) || !a.CanUse(app) {
		return nil, 0, ErrNotFound
	}
	return a, expires, nil
}
