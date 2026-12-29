package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	// requestLifetime is how long someone has to sign in.
	requestLifetime = 30 * time.Minute
	// codeLifetime is how long an app has to redeem its code.
	codeLifetime = time.Minute
	// ceremonyLifetime is how long someone has to answer a passkey prompt.
	ceremonyLifetime = 5 * time.Minute
)

// Grant is one app a session signed in to.
type Grant struct {
	ID      string
	Session string
	Person  string
	App     string
	Scopes  []string
	Created int64
	Expires int64
	// Key is the thumbprint of the key that the refresh token needs, or empty.
	Key string
	// Device and Passkey are the session's, as in Session.
	Device, Passkey string
}

// CreateRequest stores an app's sign-in request for one browser. The oldest make room for new ones, so that a flood
// must outrun how fast people sign in to keep them out.
func (s *Store) CreateRequest(ctx context.Context, browser, data string) (string, error) {
	if len(data) > maxPendingSize {
		return "", ErrTooLong
	}
	id := rand.Text()
	store := func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO requests (id, browser, data, expires) VALUES (?, ?, ?, ?)",
			id, hash(browser), data, now()+requestLifetime.Milliseconds()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM requests WHERE id IN
			(SELECT id FROM requests WHERE "grant" IS NULL ORDER BY expires DESC LIMIT -1 OFFSET ?)`, maxPending)
		return err
	}
	return id, s.requests.take(func() error { return s.tx(ctx, store) })
}

// Request returns the request's data, and its grant once someone has continued. It must come from the same browser.
func (s *Store) Request(ctx context.Context, browser, id string) (data string, grant *Grant, err error) {
	var grantID sql.NullString
	err = s.read.QueryRowContext(ctx, `SELECT data, "grant" FROM requests WHERE id = ? AND browser = ? AND expires > ?`,
		id, hash(browser), now()).Scan(&data, &grantID)
	if err != nil || !grantID.Valid {
		return data, nil, notFound(err)
	}
	grant, err = s.grant(ctx, "id = ?", grantID.String)
	return data, grant, err
}

// Continue signs a session in to the app that made the request. It works once per request, and once for all the requests that
// came from the same pushed one, if any. Of the session's grants for the app it keeps the newest maxGrants that hold a token, and as many of
// the others. They're counted apart, so that openings whose code the app never exchanges can't end one that it uses.
func (s *Store) Continue(ctx context.Context, browser, request, pushed string, session Session, app string, scopes []string, length time.Duration) error {
	id, expires := rand.Text(), session.Created+length.Milliseconds()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := one(tx.ExecContext(ctx, "UPDATE sessions SET expires = max(expires, ?), used = ? WHERE id = ? AND browser = ?",
			expires, now(), session.ID, hash(browser))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO grants (id, session, person, app, scopes, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?)",
			id, session.ID, session.Person, app, strings.Join(scopes, " "), session.Created, expires); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM grants WHERE id IN (SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY
				refresh IS NOT NULL OR EXISTS (SELECT 1 FROM tokens WHERE "grant" = grants.id AND expires > ?) ORDER BY rowid DESC) AS place
			FROM grants WHERE session = ? AND app = ?) WHERE place > ?)`, now(), session.ID, app, maxGrants); err != nil {
			return err
		}
		if pushed != "" {
			if err := one(tx.ExecContext(ctx, "DELETE FROM pushed WHERE id = ? AND expires > ?", pushed, now())); err != nil {
				return err
			}
		}
		return one(tx.ExecContext(ctx, `UPDATE requests SET "grant" = ? WHERE id = ? AND browser = ? AND "grant" IS NULL AND expires > ?`,
			id, request, hash(browser), now()))
	})
}

// Cancel deletes a request that nobody has answered, and the pushed one it came from, if any.
func (s *Store) Cancel(ctx context.Context, browser, request, pushed string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := one(tx.ExecContext(ctx, `DELETE FROM requests WHERE id = ? AND browser = ? AND "grant" IS NULL AND expires > ?`,
			request, hash(browser), now())); err != nil || pushed == "" {
			return err
		}
		return one(tx.ExecContext(ctx, "DELETE FROM pushed WHERE id = ? AND expires > ?", pushed, now()))
	})
}

// SaveCode sets the request's code, once.
func (s *Store) SaveCode(ctx context.Context, request, code string) error {
	return one(s.db.ExecContext(ctx, `UPDATE requests SET code = ?, code_expires = ? WHERE id = ? AND "grant" IS NOT NULL AND code IS NULL`,
		hash(code), now()+codeLifetime.Milliseconds(), request))
}

// Redeem uses up the app's code. Presenting it again ends what the first use gave out, as RFC 6749 section 4.1.2 asks. Another
// app's code is as good as made up, so that nobody can do either to an app but itself. With ErrUsed comes the grant that it ended.
func (s *Store) Redeem(ctx context.Context, code, app string) (id, data string, grant *Grant, err error) {
	var grantID string
	err = s.db.QueryRowContext(ctx, `UPDATE requests SET redeemed = 1 WHERE code = ? AND redeemed = 0 AND code_expires > ?
		AND "grant" IN (SELECT id FROM grants WHERE app = ?) RETURNING id, data, "grant"`, hash(code), now(), app).Scan(&id, &data, &grantID)
	if errors.Is(err, sql.ErrNoRows) {
		if grant, err = s.endGrant(ctx, `id = (SELECT "grant" FROM requests WHERE code = ? AND redeemed = 1) AND app = ?`, hash(code), app); err == nil {
			err = ErrUsed
		}
		return "", "", grant, err
	}
	if err != nil {
		return "", "", nil, err
	}
	grant, err = s.grant(ctx, "id = ?", grantID)
	return id, data, grant, err
}

// grant returns the unexpired grant that a fixed condition finds.
func (s *Store) grant(ctx context.Context, where string, args ...any) (*Grant, error) {
	return findGrant(ctx, s.read, where, args...)
}

// findGrant is grant for a transaction too.
func findGrant(ctx context.Context, db queryer, where string, args ...any) (*Grant, error) {
	found, err := query(ctx, db, func(rows *sql.Rows, g *Grant) error {
		var scopes string
		var passkey []byte
		err := rows.Scan(&g.ID, &g.Session, &g.Person, &g.App, &scopes, &g.Created, &g.Expires, &g.Key, &g.Device, &passkey)
		g.Scopes, g.Passkey = strings.Fields(scopes), PasskeyHash(passkey)
		return err
	}, `SELECT g.id, session, g.person, app, scopes, g.created, g.expires, key, device, passkey FROM grants g JOIN sessions s ON s.id = session
		WHERE g.expires > ? AND g.`+where, append([]any{now()}, args...)...)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, ErrNotFound
	}
	return &found[0], nil
}

// endGrant ends the grant that a fixed condition finds, and returns it.
func (s *Store) endGrant(ctx context.Context, where string, args ...any) (g *Grant, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if g, err = findGrant(ctx, tx, where, args...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM grants WHERE id = ?", g.ID)
		return err
	})
	return g, err
}

// Granted returns whether a session's grants for the app cover all the scopes together, without those that have ended, as when the app revokes
// its token. opened is whether it ever had one: the grants_visit trigger remembers that, also for older versions.
func (s *Store) Granted(ctx context.Context, session, app string, scopes []string) (all, opened bool, err error) {
	asked, err := json.Marshal(scopes)
	if err != nil {
		return false, false, err
	}
	err = s.read.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM json_each(?3) WHERE NOT EXISTS (SELECT 1 FROM grants
			WHERE session = ?1 AND app = ?2 AND expires > ?4 AND instr(' ' || scopes || ' ', ' ' || value || ' '))),
		EXISTS (SELECT 1 FROM visits WHERE session = ?1 AND app = ?2)`, session, app, string(asked), now()).Scan(&all, &opened)
	return all, opened, err
}

// refreshes returns the two ways a refresh token may be stored: its hash, and what 0.6 writes for one that needs a key, which has a byte in
// front. This version must read the second until no session is left that began with 0.6.
func refreshes(token string) (stored, before []byte) {
	stored = hash(token)
	return stored, append([]byte{1}, stored...)
}

// CreateRefresh gives a grant its refresh token, which works only with key if that isn't empty.
func (s *Store) CreateRefresh(ctx context.Context, grant, key string) (string, error) {
	token := NewToken()
	return token, one(s.db.ExecContext(ctx, "UPDATE grants SET refresh = ?, key = ? WHERE id = ?", hash(token), key, grant))
}

// ByRefresh returns the grant a refresh token belongs to.
func (s *Store) ByRefresh(ctx context.Context, token string) (*Grant, error) {
	stored, before := refreshes(token)
	return s.grant(ctx, "refresh IN (?, ?)", stored, before)
}

// Renew records a new access token for a refresh token. With rotate it also replaces the refresh token, and does both or
// neither, so that after a fault the app can try again. It returns ErrNotFound if the token isn't its grant's current one.
func (s *Store) Renew(ctx context.Context, token, key string, expires time.Time, rotate bool) (access, next string, err error) {
	access, next = NewToken(), NewToken()
	stored, before := refreshes(token)
	type step struct {
		query string
		args  []any
	}
	steps := []step{
		{`INSERT INTO tokens (id, "grant", expires, key) SELECT ?, id, ?, ? FROM grants WHERE refresh IN (?, ?)`, []any{tokenKey(access), expires.UnixMilli(), key, stored, before}},
		{`UPDATE sessions SET used = ? WHERE id = (SELECT session FROM grants WHERE refresh IN (?, ?))`, []any{now(), stored, before}},
	}
	if rotate {
		steps = append(
			steps,
			step{`INSERT INTO used_refreshes (token, "grant") SELECT refresh, id FROM grants WHERE refresh IN (?, ?)`, []any{stored, before}},
			step{"UPDATE grants SET refresh = ? WHERE refresh IN (?, ?)", []any{hash(next), stored, before}},
		)
	} else {
		next = ""
	}
	return access, next, s.tx(ctx, func(tx *sql.Tx) error {
		for _, step := range steps {
			if err := one(tx.ExecContext(ctx, step.query, step.args...)); err != nil {
				return err
			}
		}
		return nil
	})
}

// EndReused ends the app's grant of a refresh token that was already used, and returns it. It returns
// ErrNotFound for any other token, and for another app's.
func (s *Store) EndReused(ctx context.Context, token, app string) (*Grant, error) {
	stored, before := refreshes(token)
	return s.endGrant(ctx, `id = (SELECT "grant" FROM used_refreshes WHERE token IN (?, ?)) AND app = ?`, stored, before, app)
}

// NewToken returns a name that lets in whoever holds it. It has 260 random bits: RFC 6749 section 10.10 asks for 160.
func NewToken() string { return rand.Text() + rand.Text() }

// tokenKey is how a token is stored where the column holds text.
func tokenKey(token string) string { return hex.EncodeToString(hash(token)) }

// CreateToken makes an access token, which works only with key if that isn't empty. It returns ErrNotFound if the grant has ended.
func (s *Store) CreateToken(ctx context.Context, grant, key string, expires time.Time) (string, error) {
	token := NewToken()
	return token, one(s.db.ExecContext(ctx, `INSERT INTO tokens (id, "grant", expires, key) SELECT ?, id, ?, ? FROM grants WHERE id = ?`,
		tokenKey(token), expires.UnixMilli(), key, grant))
}

// Access is what's known of a live access token.
type Access struct {
	*Grant
	// Key is the thumbprint of the key it needs, or empty. It hides the grant's own, which is the refresh token's.
	Key     string
	Expires int64
}

// ByToken returns what a live access token gives access to.
func (s *Store) ByToken(ctx context.Context, token string) (*Access, error) {
	var a Access
	var grant string
	if err := s.read.QueryRowContext(ctx, `SELECT "grant", key, expires FROM tokens WHERE id = ? AND expires > ?`,
		tokenKey(token), now()).Scan(&grant, &a.Key, &a.Expires); err != nil {
		return nil, notFound(err)
	}
	var err error
	a.Grant, err = s.grant(ctx, "id = ?", grant)
	return &a, err
}

// EndGrant ends one app's access, and every token of it.
func (s *Store) EndGrant(ctx context.Context, id string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM grants WHERE id = ?", id))
}

// Ceremony is a passkey prompt waiting for its answer.
type Ceremony struct {
	// Purpose is what the answer allows, so a prompt for one action can't confirm another.
	Purpose string
	// Person is who is signed in or registering, or empty.
	Person string
	Data   string
}

// CreateCeremony stores a prompt for one browser. The oldest make room, but only for the same person's, so a flood of
// anonymous ones can't stop an admin from blocking someone.
func (s *Store) CreateCeremony(ctx context.Context, browser string, c Ceremony) (string, error) {
	if len(c.Purpose)+len(c.Data) > maxPendingSize {
		return "", ErrTooLong
	}
	id := rand.Text()
	store := func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO ceremonies (id, browser, purpose, person, data, expires) VALUES (?, ?, ?, ?, ?, ?)",
			id, hash(browser), c.Purpose, c.Person, c.Data, now()+ceremonyLifetime.Milliseconds()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM ceremonies WHERE id IN
			(SELECT id FROM ceremonies WHERE person = ? ORDER BY expires DESC LIMIT -1 OFFSET ?)`, c.Person, maxPending)
		return err
	}
	if c.Person != "" {
		return id, s.tx(ctx, store)
	}
	return id, s.prompts.take(func() error { return s.tx(ctx, store) })
}

// TakeCeremony returns a prompt and deletes it, so each is answered once.
func (s *Store) TakeCeremony(ctx context.Context, browser, id string) (c Ceremony, err error) {
	take := func() error {
		return s.db.QueryRowContext(ctx, "DELETE FROM ceremonies WHERE id = ? AND browser = ? AND expires > ? RETURNING purpose, person, data",
			id, hash(browser), now()).Scan(&c.Purpose, &c.Person, &c.Data)
	}
	if err := s.read.QueryRowContext(ctx, "SELECT person FROM ceremonies WHERE id = ?", id).Scan(&c.Person); err != nil {
		return c, notFound(err)
	}
	if c.Person == "" {
		err = s.prompts.take(take)
	} else {
		err = take()
	}
	return c, notFound(err)
}
