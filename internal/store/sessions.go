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

// Session is one use of a passkey in one browser.
type Session struct {
	ID      string `json:"id"`
	Person  string `json:"person"`
	Agent   string `json:"agent"`
	Portal  bool   `json:"portal"`
	Created int64  `json:"created"`
	// Used is when it was last used, at most a minute behind.
	Used int64 `json:"used"`
	// Passkey is the PasskeyHash of the passkey it began with.
	Passkey string `json:"passkey"`
	// Request is the app's request whose own prompt the passkey answered, or empty.
	Request  string   `json:"-"`
	Reusable int64    `json:"reusable"`
	Expires  int64    `json:"expires"`
	Apps     []string `json:"apps"`
}

// PasskeyHash names a passkey. An ID can be so long that a few hundred sessions with it wouldn't fit in another server's answer.
func PasskeyHash(id []byte) string { return hex.EncodeToString(hash(string(id))[:8]) }

// RenewBrowser moves everything a browser has to a new ID, and returns that. The old one is worth nothing then.
func (s *Store) RenewBrowser(ctx context.Context, old string) (string, error) {
	id := rand.Text()
	return id, s.tx(ctx, func(tx *sql.Tx) error {
		for _, move := range []string{
			"UPDATE sessions SET browser = ? WHERE browser = ?",
			"UPDATE requests SET browser = ? WHERE browser = ?",
			"UPDATE ceremonies SET browser = ? WHERE browser = ?",
		} {
			if _, err := tx.ExecContext(ctx, move, hash(id), hash(old)); err != nil {
				return err
			}
		}
		return nil
	})
}

// CreateSession records that person used a passkey in a browser. request is the one whose prompt they answered, or empty.
func (s *Store) CreateSession(ctx context.Context, browser, person string, passkey []byte, agent string, portal bool, request string, length time.Duration) (string, error) {
	id, created := rand.Text(), now()
	expires := created + length.Milliseconds()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// The portal shows one person. Anyone before them must not reappear when they sign out.
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE browser = ? AND portal AND ?", hash(browser), portal); err != nil {
			return err
		}
		// Elsewhere, signing in again replaces nothing: apps keep the older session.
		err := one(tx.ExecContext(ctx, `INSERT INTO sessions
			(id, browser, portal, person, passkey, agent, created, used, reusable, expires, request) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
			WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE person = ?)`,
			id, hash(browser), portal, person, passkey, agent, created, created, expires, expires, request, person))
		if errors.Is(err, ErrNotFound) {
			return ErrBlocked
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id IN
			(SELECT id FROM sessions WHERE person = ? ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?)`, person, maxSessions); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE passkeys SET used = ? WHERE id = ?", created, passkey)
		return err
	})
	return id, err
}

// selectSessions selects what Session holds.
const selectSessions = `SELECT id, person, agent, portal, created, max(used, created), passkey, reusable, expires, request,
	(SELECT coalesce(group_concat(DISTINCT app), '') FROM grants WHERE session = sessions.id) FROM sessions `

// scanSession reads a row of selectSessions.
func scanSession(rows *sql.Rows, s *Session) error {
	var apps string
	var passkey []byte
	err := rows.Scan(&s.ID, &s.Person, &s.Agent, &s.Portal, &s.Created, &s.Used, &passkey, &s.Reusable, &s.Expires, &s.Request, &apps)
	s.Passkey = PasskeyHash(passkey)
	if apps != "" {
		s.Apps = strings.Split(apps, ",")
	}
	return err
}

// BrowserSessions returns the sessions a browser can still use, newest first.
func (s *Store) BrowserSessions(ctx context.Context, browser string, portal bool) ([]Session, error) {
	return query(ctx, s.read, scanSession, selectSessions+"WHERE browser = ? AND portal = ? AND reusable > ? ORDER BY created DESC",
		hash(browser), portal, now())
}

// Sessions returns every session that hasn't ended, newest first.
func (s *Store) Sessions(ctx context.Context) ([]Session, error) {
	return query(ctx, s.read, scanSession, selectSessions+"WHERE expires > ? ORDER BY created DESC", now())
}

// usedEvery is how often a session's use is written down, since every write waits for the disk.
const usedEvery = time.Minute

// Use records that a session is in use.
func (s *Store) Use(ctx context.Context, session Session) error {
	if now()-session.Used < usedEvery.Milliseconds() {
		return nil
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET used = ? WHERE id = ?", now(), session.ID)
	return err
}

// PortalIdle is how long the portal stays signed in without use. The page has its own timer for the same.
const PortalIdle = 15 * time.Minute

// Idle reports whether a portal session has gone unused for too long. Sessions that open apps don't end this way.
func (s Session) Idle() bool { return s.Portal && now()-s.Used >= PortalIdle.Milliseconds() }

// EndSession ends a session of person and everything it signed in to.
func (s *Store) EndSession(ctx context.Context, person, id string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ? AND person = ?", id, person))
}

// EndBrowserSessions ends the sessions of person in one browser, or returns ErrNotFound if there are none.
func (s *Store) EndBrowserSessions(ctx context.Context, browser, person string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM sessions WHERE browser = ? AND person = ?", hash(browser), person))
}

// EndEverything ends every session, token and unfinished sign-in, and returns how many sessions there were.
func (s *Store) EndEverything(ctx context.Context) (sessions int64, err error) {
	return sessions, s.tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM sessions") // and all they signed in to
		if err != nil {
			return err
		}
		for _, end := range []string{"DELETE FROM machine_tokens", "DELETE FROM requests", "DELETE FROM pushed", "DELETE FROM ceremonies"} {
			if _, err := tx.ExecContext(ctx, end); err != nil {
				return err
			}
		}
		sessions, err = result.RowsAffected()
		return err
	})
}

// EndElsewhere asks another server to end one of its sessions.
func (s *Store) EndElsewhere(ctx context.Context, peer, id string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO endings (peer, session) VALUES (?, ?) ON CONFLICT DO NOTHING", peer, id)
	return err
}

// EndSessions ends sessions that another server asks to end.
func (s *Store) EndSessions(ctx context.Context, ids []string) error {
	raw, err := json.Marshal(ids)
	if err != nil || len(ids) == 0 {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id IN (SELECT value FROM json_each(?))", string(raw))
	return err
}
