package store

import (
	"context"
	"database/sql"
	"encoding/hex"
)

// SID names a session to one app, in its ID tokens and when the session ends. Each app gets another name, so that two can't tell by it
// that they have the same person. It's made from what older versions store too, so all give the same.
func SID(session, app string) string {
	return hex.EncodeToString(hash("sid " + session + " " + app)[:16])
}

// Logout is what an app must be told: that a session of the person's ended, or if Session is empty, that all did.
type Logout struct {
	Person, App, Session string
	// Tries is how often a server has tried, with this time.
	Tries int
	next  int64
}

// scanLogout reads a row.
func scanLogout(rows *sql.Rows, l *Logout) error {
	return rows.Scan(&l.Person, &l.App, &l.Session, &l.Tries, &l.next)
}

// DueLogout returns what the app should be told now, or nil. Nobody else gets the same, not even another process, until it's time to
// try again: after 10 seconds, then twice as long each time, up to 5 minutes. What's new comes first.
func (s *Store) DueLogout(ctx context.Context, app string) (*Logout, error) {
	const due = " FROM logouts WHERE app = ?1 AND next <= ?2 AND expires > ?2"
	var any bool // or each look would wait for the disk
	if err := s.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1"+due+")", app, now()).Scan(&any); err != nil || !any {
		return nil, err
	}
	found, err := query(ctx, s.db, scanLogout, `UPDATE logouts SET tries = tries + 1, next = ?2 + min(10000 << min(tries, 5), 300000)
		WHERE rowid = (SELECT rowid`+due+" ORDER BY tries, next LIMIT 1) RETURNING person, app, session, tries, next", app, now())
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// EndLogout forgets what the app has taken, unless there's a newer reason to tell it the same.
func (s *Store) EndLogout(ctx context.Context, l *Logout) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM logouts WHERE person = ? AND app = ? AND session = ? AND next = ?", l.Person, l.App, l.Session, l.next)
	return err
}

// MissedLogouts forgets what the app hasn't taken in time, and returns it.
func (s *Store) MissedLogouts(ctx context.Context, app string) ([]Logout, error) {
	const late = " FROM logouts WHERE app = ? AND expires <= ?"
	var any bool
	if err := s.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1"+late+")", app, now()).Scan(&any); err != nil || !any {
		return nil, err
	}
	return query(ctx, s.db, scanLogout, "DELETE"+late+" RETURNING person, app, session, tries, next", app, now())
}
