package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Session is one use of a passkey in one browser.
type Session struct {
	ID       string   `json:"id"`
	Person   string   `json:"person"`
	Agent    string   `json:"agent"`
	Portal   bool     `json:"portal"`
	Created  int64    `json:"created"`
	Reusable int64    `json:"reusable"`
	Expires  int64    `json:"expires"`
	Apps     []string `json:"apps"`
}

// CreateSession records that person used a passkey in a browser.
func (s *Store) CreateSession(ctx context.Context, browser, person string, passkey []byte, agent string, portal bool, length time.Duration) (string, error) {
	id, created := rand.Text(), now()
	expires := created + length.Milliseconds()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// The same person signing in again in this browser replaces nothing: apps keep the older session.
		err := one(tx.ExecContext(ctx, `INSERT INTO sessions
			(id, browser, portal, person, passkey, agent, created, reusable, expires) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
			WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE person = ?)`,
			id, hash(browser), portal, person, passkey, agent, created, expires, expires, person))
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
const selectSessions = `SELECT id, person, agent, portal, created, reusable, expires,
	(SELECT coalesce(group_concat(DISTINCT app), '') FROM grants WHERE session = sessions.id) FROM sessions `

// scanSession reads a row of selectSessions.
func scanSession(rows *sql.Rows, s *Session) error {
	var apps string
	err := rows.Scan(&s.ID, &s.Person, &s.Agent, &s.Portal, &s.Created, &s.Reusable, &s.Expires, &apps)
	if apps != "" {
		s.Apps = strings.Split(apps, ",")
	}
	return err
}

// BrowserSessions returns the sessions a browser can still use, newest first.
func (s *Store) BrowserSessions(ctx context.Context, browser string, portal bool) ([]Session, error) {
	return query(ctx, s.db, scanSession, selectSessions+"WHERE browser = ? AND portal = ? AND reusable > ? ORDER BY created DESC",
		hash(browser), portal, now())
}

// Sessions returns every session that hasn't ended, newest first.
func (s *Store) Sessions(ctx context.Context) ([]Session, error) {
	return query(ctx, s.db, scanSession, selectSessions+"WHERE expires > ? ORDER BY created DESC", now())
}

// EndSession ends a session of person and everything it signed in to.
func (s *Store) EndSession(ctx context.Context, person, id string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ? AND person = ?", id, person))
}

// EndBrowserSessions ends the sessions of person in one browser, or returns ErrNotFound if there are none.
func (s *Store) EndBrowserSessions(ctx context.Context, browser, person string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM sessions WHERE browser = ? AND person = ?", hash(browser), person))
}

// EndOnReplica asks the replica to end one of its sessions.
func (s *Store) EndOnReplica(ctx context.Context, id string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO ended (session) VALUES (?) ON CONFLICT DO NOTHING", id)
		return err
	})
}
