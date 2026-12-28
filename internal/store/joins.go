package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	// joinLifetime is how long a browser has to go to the other server and come back.
	joinLifetime = time.Minute
	// joining is the purpose of the Ceremony that waits for it, before the server's name.
	joining = "joining "
	// joinsWait is how long anything may wait for the table of joins, which nothing depends on.
	joinsWait = time.Second
)

// Mark names a device to servers that know the same of it. It's made for one person, so that two who share a browser get different ones.
func Mark(person string, parts ...string) string {
	return hex.EncodeToString(hash("device " + person + " " + strings.Join(parts, " "))[:16])
}

// Join is one end of what joins a person's device at a portal with theirs at a sign-in page, or the Mark of its client certificate.
type Join struct {
	Device, Person string
	// Server is the name of the one at the other end, or empty for a certificate.
	Server string
	// Portal says that this is the portal's end.
	Portal bool
	Mark   string
}

// StartJoin returns the value with which this browser may join the device of a portal session with a server's, once.
func (s *Store) StartJoin(ctx context.Context, browser, session, person, server string) (value string, err error) {
	if err := s.read.QueryRowContext(ctx, "SELECT device FROM sessions WHERE id = ? AND device <> ''", session).Scan(new(string)); err != nil {
		return "", notFound(err)
	}
	return s.CreateCeremony(ctx, browser, Ceremony{Purpose: joining + server, Person: person, Data: strconv.FormatInt(now(), 10)})
}

// EndJoin joins what StartJoin began, if the same person is back in the same browser in time, and returns the other server's name. own is
// this one's, and answer what the other one's page gave the browser. Only the right answer gives the mark that the other end has.
func (s *Store) EndJoin(ctx context.Context, browser, session, person, own, value, answer string) (server string, err error) {
	c, err := s.TakeCeremony(ctx, browser, value)
	if err != nil {
		return "", err
	}
	began, _ := strconv.ParseInt(c.Data, 10, 64) // a prompt's data gives 0
	server, found := strings.CutPrefix(c.Purpose, joining)
	if !found || c.Person != person || began+joinLifetime.Milliseconds() <= now() {
		return "", ErrNotFound
	}
	return server, s.SaveJoin(ctx, session, Join{Server: server, Portal: true, Mark: Mark(person, own, server, value, answer)})
}

// AnswerJoin keeps the end of a session's device at a sign-in page, and returns the answer for the portal of the server that's named.
func (s *Store) AnswerJoin(ctx context.Context, session, person, portal, own, value string) (string, error) {
	answer := rand.Text()
	return answer, s.SaveJoin(ctx, session, Join{Server: portal, Mark: Mark(person, portal, own, value, answer)})
}

// SaveJoin stores an end for the device that a session is on. That has one for each Server, so a new one takes the place of the last. A
// certificate is no portal's end, so that column has the time of the sign-in that showed it.
func (s *Store) SaveJoin(ctx context.Context, session string, j Join) error {
	ctx, cancel := context.WithTimeout(ctx, joinsWait)
	defer cancel()
	return one(s.db.ExecContext(ctx, "REPLACE INTO joins (device, server, portal, mark) SELECT device, ?1, CASE ?1 WHEN '' THEN created ELSE ?2 END, ?3 FROM sessions WHERE id = ?4 AND device <> ''",
		j.Server, j.Portal, j.Mark, session))
}

// Joins returns the ends of joins, the marks of certificates, both or nothing, as this server recorded them itself. A certificate counts only
// from the device's last sign-in: one that couldn't be saved leaves none, not the one before.
func (s *Store) Joins(ctx context.Context, joins, certificates bool) ([]Join, error) {
	if !joins && !certificates {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, joinsWait)
	defer cancel()
	return query(ctx, s.read, func(rows *sql.Rows, j *Join) error {
		return rows.Scan(&j.Device, &j.Person, &j.Server, &j.Portal, &j.Mark)
	}, `SELECT id, person, server, server <> '' AND portal, mark FROM joins JOIN devices ON id = device
		WHERE mark <> '' AND CASE server WHEN '' THEN ? AND expires = portal + ? ELSE ? END`, certificates, CookieLifetime.Milliseconds(), joins)
}

// ForgetJoins deletes the ends of joins, the marks of certificates, both or nothing, also those that other servers told.
func (s *Store) ForgetJoins(ctx context.Context, joins, certificates bool) error {
	const told = `UPDATE peers SET sessions = (SELECT json_group_array(json_remove(value, '$.' || ?1)) FROM json_each(sessions))
		WHERE sessions LIKE '%"' || ?1 || '":%'`
	var failed error
	for _, part := range []struct {
		off        bool
		own, field string
	}{{joins, "DELETE FROM joins WHERE server <> ''", "joined"}, {certificates, "DELETE FROM joins WHERE server = ''", "certificate"}} {
		if part.off {
			failed = errors.Join(failed, s.execJoins(ctx, part.own), s.execJoins(ctx, told, part.field))
		}
	}
	return failed
}

// purgeJoins forgets those of devices that are gone.
func (s *Store) purgeJoins(ctx context.Context) error {
	return s.execJoins(ctx, "DELETE FROM joins WHERE device NOT IN (SELECT id FROM devices)")
}

// execJoins makes one change, for which nothing else waits long.
func (s *Store) execJoins(ctx context.Context, change string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, joinsWait)
	defer cancel()
	_, err := s.db.ExecContext(ctx, change, args...)
	return err
}
