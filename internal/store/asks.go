package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/justin13888/symbolon/internal/facts"
)

// Pending is a change that waits for approval, on this server only.
type Pending struct {
	ID      string
	Account string
	// Line is what would be signed. It has no time or ID yet.
	Line facts.Line
	// By is the account that asked for it, or empty if a link allowed it.
	By      string
	Expires int64
}

// selectPending selects what scanPending reads.
const selectPending = `SELECT id, account, line, "by", expires FROM pending `

// scanPending reads a row of selectPending.
func scanPending(rows *sql.Rows, p *Pending) error {
	var raw []byte
	return errors.Join(rows.Scan(&p.ID, &p.Account, &raw, &p.By, &p.Expires), json.Unmarshal(raw, &p.Line))
}

// Pending returns every change that waits, the oldest first.
func (s *Store) Pending(ctx context.Context) ([]Pending, error) {
	return query(ctx, s.read, scanPending, selectPending+"WHERE expires > ? ORDER BY expires, id", now())
}

// Suggest makes a change wait for approval, as long as a line works. There's at most one for each account. While the server
// waits for a baseline there can be none.
func (s *Store) Suggest(ctx context.Context, l facts.Line, by string) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return suggest(ctx, tx, l, by, nil) })
}

// suggest is Suggest in a transaction. allowed is the passkey that confirmed a new one, or nil.
func suggest(ctx context.Context, tx *sql.Tx, l facts.Line, by string, allowed []byte) error {
	if err := l.Check(); err != nil {
		return err
	}
	if wait, err := get(ctx, tx, metaWait); err != nil || wait != "" {
		return errors.Join(err, ErrWaiting)
	}
	if out, err := blocked(ctx, tx); err != nil || slices.Contains(out, by) { // since the page checked who asks
		return cmp.Or(err, ErrBlocked)
	}
	if l.Replaces() {
		known, err := loadFacts(ctx, tx)
		if err != nil {
			return err
		}
		before := known.State()
		old := before.Find(l.About())
		if old != nil && old.Partial {
			return ErrPartial // and would lose it
		}
		// Later than all, to see what it would come to.
		l.ID, l.Time = "suggested", max(now(), known.Latest())+1
		known.Learn([]facts.Line{l}, nil, facts.State{})
		l.ID, l.Time = "", 0
		if known.State().Clashing(before) {
			return ErrTaken
		}
		// Passkeys, secrets and tokens are of one kind.
		if old != nil && l.Account != nil && old.Machine != l.Account.Machine {
			return ErrTaken
		}
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pending WHERE expires <= ?", now()); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM pending").Scan(&count); err != nil {
		return err
	}
	if count >= MaxSuggested {
		return ErrBusy
	}
	err = one(tx.ExecContext(ctx, `INSERT INTO pending (id, account, line, "by", allowed, expires) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (account) DO NOTHING`,
		rand.Text(), l.About(), string(raw), by, allowed, now()+facts.MaxLifetime.Milliseconds()))
	if errors.Is(err, ErrNotFound) {
		return ErrPending
	}
	return err
}

// MaxSuggested is how many changes may wait at once, so that they fit in one answer to the approver.
const MaxSuggested = 100

// Withdraw cancels a pending change. A person may cancel only their own new passkey: person is empty for an admin.
func (s *Store) Withdraw(ctx context.Context, id, person string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM pending WHERE id = ?1 AND ?2 IN ('', \"by\")", id, person))
}

// Invite is a link that lets someone make one passkey.
type Invite struct {
	Account string
	// Replace makes the passkey start over.
	Replace bool
	// Passkey is the ID of the one that was made, or nil.
	Passkey []byte
	Expires int64
}

// NewInvite makes a link's secret for an account. A line may give the secret instead, which then works once.
func (s *Store) NewInvite(ctx context.Context, account string, replace bool, secret string, expires time.Time) error {
	err := one(s.db.ExecContext(ctx, `INSERT INTO invites (id, account, replace, expires) SELECT ?1, id, ?3, ?4 FROM accounts WHERE id = ?2 ON CONFLICT DO NOTHING`,
		hash(secret), account, replace, expires.UnixMilli()))
	if errors.Is(err, ErrNotFound) {
		return ErrUsed
	}
	return err
}

// Invite returns what a link allows, if it still works.
func (s *Store) Invite(ctx context.Context, secret string) (Invite, error) {
	var i Invite
	err := s.read.QueryRowContext(ctx, "SELECT account, replace, passkey, expires FROM invites WHERE id = ? AND expires > ?", hash(secret), now()).
		Scan(&i.Account, &i.Replace, &i.Passkey, &i.Expires)
	return i, notFound(err)
}

// Permit is what allows someone to make a passkey: another one of theirs, or a link.
type Permit struct {
	// Passkey is the ID of the one that confirmed it.
	Passkey []byte
	// Invite is the link's secret.
	Invite string
}

// String names the permit, to tie a prompt to it, without the link's secret.
func (p Permit) String() string {
	if p.Invite != "" {
		return "invite " + PasskeyHash([]byte(p.Invite))
	}
	return "passkey " + PasskeyHash(p.Passkey)
}

// SuggestPasskey makes a new passkey wait for approval, if its permit still holds, and uses up a link.
func (s *Store) SuggestPasskey(ctx context.Context, p facts.Passkey, by Permit) error {
	p.Created = now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		l, asked := facts.Line{Purpose: facts.AddPasskey, Who: p.Person, Passkey: &p}, p.Person
		var allowed []byte
		if by.Invite != "" {
			asked = ""
			var replace bool
			if err := tx.QueryRowContext(ctx, "UPDATE invites SET passkey = ? WHERE id = ? AND account = ? AND passkey IS NULL AND expires > ? RETURNING replace",
				p.ID, hash(by.Invite), p.Person, now()).Scan(&replace); err != nil {
				return notFound(err)
			}
			if replace {
				l.Purpose = facts.StartOver
			}
		} else {
			allowed = by.Passkey
			if err := tx.QueryRowContext(ctx, "SELECT 1 FROM passkeys WHERE id = ? AND person = ?", allowed, p.Person).Scan(new(int)); err != nil {
				return notFound(err)
			}
		}
		if err := canAdd(ctx, tx, p.Person, l.Purpose == facts.StartOver); err != nil {
			return err
		}
		// The browser isn't told which passkeys exist, so a device may offer one again.
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM passkeys WHERE id = ?", p.ID).Scan(new(int)); err == nil {
			return ErrKnown
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return suggest(ctx, tx, l, asked, allowed)
	})
}

// CanAdd returns why a person can't have another passkey, before their device makes one.
func (s *Store) CanAdd(ctx context.Context, person string, startOver bool) error {
	return canAdd(ctx, s.read, person, startOver)
}

// canAdd is CanAdd for a transaction too.
func canAdd(ctx context.Context, db queryer, person string, startOver bool) error {
	out, err := blocked(ctx, db)
	if err != nil || startOver {
		return err
	}
	if slices.Contains(out, person) {
		return ErrBlocked
	}
	count, err := query(ctx, db, func(rows *sql.Rows, n *int) error { return rows.Scan(n) }, "SELECT count(*) FROM passkeys WHERE person = ?", person)
	if err == nil && count[0] >= MaxPasskeys {
		return ErrTooMany
	}
	return err
}
