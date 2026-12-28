package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"
)

// joinLifetime is how long a browser has to go to the other server and come back.
const joinLifetime = time.Minute

// Mark names a device to servers that know the same of it. It's made for one person, so that two who share a browser get different ones.
func Mark(person string, parts ...string) string {
	return hex.EncodeToString(hash("device " + person + " " + strings.Join(parts, " "))[:16])
}

// Join is one end of what joins a person's device at a portal with theirs at a sign-in page.
type Join struct {
	Device, Person string
	// Server is the name of the one at the other end.
	Server string
	// Portal says that this is the portal's end.
	Portal bool
	Mark   string
	// Certificate is the device's, as in Session.
	Certificate string
}

// StartJoin returns the value with which this portal session's browser may join a server's device, once. Another start takes its place.
func (s *Store) StartJoin(ctx context.Context, session, server string) (string, error) {
	value := rand.Text()
	return value, one(s.db.ExecContext(ctx, "UPDATE sessions SET joining = ?, joining_until = ? WHERE id = ? AND device <> ''",
		server+" "+value, now()+joinLifetime.Milliseconds(), session))
}

// EndJoin joins what StartJoin began, if the same session is back in time, and returns the other server's name. own is this one's, and
// answer what the other one's page gave the browser. Only the right answer gives the mark that the other end has.
func (s *Store) EndJoin(ctx context.Context, session, own, answer string) (server string, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var device, person, joining string
		if err := tx.QueryRowContext(ctx, "SELECT device, person, joining FROM sessions WHERE id = ? AND joining <> '' AND joining_until > ?",
			session, now()).Scan(&device, &person, &joining); err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET joining = '' WHERE id = ?", session); err != nil {
			return err
		}
		var value string
		server, value, _ = strings.Cut(joining, " ")
		return saveJoin(ctx, tx, Join{Device: device, Server: server, Portal: true, Mark: Mark(person, own, server, value, answer)})
	})
	return server, err
}

// AnswerJoin keeps the end of a device at a sign-in page, and returns the answer for the portal of the server that's named.
func (s *Store) AnswerJoin(ctx context.Context, device, person, portal, own, value string) (string, error) {
	answer := rand.Text()
	return answer, saveJoin(ctx, s.db, Join{Device: device, Server: portal, Mark: Mark(person, portal, own, value, answer)})
}

// saveJoin stores one end. A device has one with each server, so a new one takes the place of the last.
func saveJoin(ctx context.Context, db execer, j Join) error {
	_, err := db.ExecContext(ctx, "REPLACE INTO joins (device, server, portal, mark) VALUES (?, ?, ?, ?)", j.Device, j.Server, j.Portal, j.Mark)
	return err
}

// Joins returns every end that this server has.
func (s *Store) Joins(ctx context.Context) ([]Join, error) {
	return query(ctx, s.read, func(rows *sql.Rows, j *Join) error {
		return rows.Scan(&j.Device, &j.Person, &j.Server, &j.Portal, &j.Mark, &j.Certificate)
	}, "SELECT id, person, server, portal, mark, certificate FROM joins JOIN devices ON id = device")
}
