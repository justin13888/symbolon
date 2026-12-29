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

// Proof is something signed that counts once.
type Proof struct {
	// ID names it, and it's refused for its age from Expires on.
	ID      string
	Expires time.Time
	// Used is what to return if it was used before.
	Used error
}

// MachineAccess is what a machine gets a token for.
type MachineAccess struct {
	Account string
	// Credential is what it proved itself with: the hash of a secret, or a key as its account has it.
	Credential string
	App        string
	// Key is the thumbprint of the key that the token needs. It's empty for a secret, and never for a key.
	Key string
	// Proofs are used up, unless there's no token.
	Proofs []Proof
}

// CreateMachineToken returns a token that works for this long. It refuses one more than most that haven't expired, and ends none of them early.
func (s *Store) CreateMachineToken(ctx context.Context, access MachineAccess, length time.Duration, most int) (string, error) {
	token := NewToken()
	return token, s.machines.take(func() error {
		return s.tx(ctx, func(tx *sql.Tx) error {
			if out, err := blocked(ctx, tx); err != nil || slices.Contains(out, access.Account) {
				return cmp.Or(err, ErrBlocked)
			}
			for _, proof := range access.Proofs {
				if err := useProof(ctx, tx, proof.ID, proof.Expires); errors.Is(err, ErrUsed) {
					return proof.Used
				} else if err != nil {
					return err
				}
			}
			var held int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM machine_tokens WHERE account = ? AND expires > ?", access.Account, now()).Scan(&held); err != nil {
				return err
			}
			if held >= most {
				return ErrTokens
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO machine_tokens (id, account, secret, app, expires, key) VALUES (?, ?, ?, ?, ?, ?)",
				hash(token), access.Account, access.Credential, access.App, now()+length.Milliseconds(), access.Key); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO secret_uses (account, secret, used) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET used = excluded.used", access.Account, access.Credential, now())
			return err
		})
	})
}

// EndMachineToken ends a token if it's this account's, and returns ErrNotFound if none was.
func (s *Store) EndMachineToken(ctx context.Context, token, account string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM machine_tokens WHERE id = ? AND account = ?", hash(token), account))
}

// SecretUse is a machine's secret, by its hash, or its key.
type SecretUse struct{ Account, Secret string }

// SecretUses returns when a token was last given here for each secret or key that ever got one, in Unix milliseconds.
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

// MachineToken is a machine's live token.
type MachineToken struct {
	Machine *accounts.Account
	Expires int64
	// Key is as in MachineAccess.
	Key string
}

// MachineToken returns what's behind a live token for app. What the machine proved itself with must still count at this server, by its name.
func (s *Store) MachineToken(ctx context.Context, token, app, server string) (*MachineToken, error) {
	var id, credential string
	var found MachineToken
	if err := s.read.QueryRowContext(ctx, `SELECT account, secret, expires, key FROM machine_tokens
		WHERE id = ? AND app = ? AND expires > ? AND account NOT IN (SELECT person FROM blocks)`,
		hash(token), app, now()).Scan(&id, &credential, &found.Expires, &found.Key); err != nil {
		return nil, notFound(err)
	}
	a, err := s.Account(ctx, id)
	if err != nil {
		return nil, err
	}
	if !a.HasSecret(credential, server) && !slices.Contains(a.Keys, accounts.Key(credential)) || !a.CanUse(app) {
		return nil, ErrNotFound
	}
	found.Machine = a
	return &found, nil
}
