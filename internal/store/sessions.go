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
	// Device is this person's ID for the browser, and Since when they first signed in there. Both are empty if an older version made the
	// session, which then belongs to no device.
	Device string `json:"device,omitempty"`
	Since  int64  `json:"since,omitempty"`
	// Certificate is the Mark of the client certificate that the device showed last, and Joined that of its join with the portal of the server
	// that's told. Both are beta, only shown, and only ever set in what servers tell each other. A Join has this server's own.
	Certificate string `json:"certificate,omitempty"`
	Joined      string `json:"joined,omitempty"`
	// New says that this sign-in was the first there. Only CreateSession sets it.
	New bool `json:"-"`
	// Name is what they call the device, for them alone.
	Name string `json:"-"`
	// Address is where the sign-in came from. It stays on this server.
	Address string `json:"-"`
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
			"UPDATE cookies SET browser = ? WHERE browser = ?",
		} {
			if _, err := tx.ExecContext(ctx, move, hash(id), hash(old)); err != nil {
				return err
			}
		}
		return nil
	})
}

// SignIn is one use of a passkey in a browser, as Session has it.
type SignIn struct {
	Browser string
	// Shared is what the Store's method of that name returned.
	Shared         string
	Person         string
	Passkey        []byte
	Agent, Address string
	Portal         bool
	Request        string
	Length         time.Duration
}

// CreateSession starts a session. Only ID, Created, Device, Since and New are set in what it returns.
func (s *Store) CreateSession(ctx context.Context, in SignIn) (made Session, err error) {
	made.ID, made.Created = rand.Text(), now()
	expires := made.Created + in.Length.Milliseconds()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		// The portal shows one person. Anyone before them must not reappear when they sign out.
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE browser = ? AND portal AND ?", hash(in.Browser), in.Portal); err != nil {
			return err
		}
		if err := useDevice(ctx, tx, in, &made); err != nil {
			return err
		}
		// Elsewhere, signing in again replaces nothing: apps keep the older session.
		err := one(tx.ExecContext(ctx, `INSERT INTO sessions
			(id, browser, portal, person, passkey, agent, created, used, reusable, expires, request, device, address) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
			WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE person = ?)`,
			made.ID, hash(in.Browser), in.Portal, in.Person, in.Passkey, in.Agent, made.Created, made.Created, expires, expires, in.Request, made.Device, in.Address, in.Person))
		if errors.Is(err, ErrNotFound) {
			return ErrBlocked
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id IN
			(SELECT id FROM sessions WHERE person = ? ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?)`, in.Person, maxSessions); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE passkeys SET used = ? WHERE id = ?", made.Created, in.Passkey)
		return err
	})
	return made, err
}

// selectSessions selects what Session holds.
const selectSessions = `SELECT s.id, s.person, agent, portal, s.created, max(used, s.created), passkey, reusable, s.expires, request,
	(SELECT coalesce(group_concat(DISTINCT app), '') FROM grants WHERE session = s.id),
	coalesce(d.id, ''), coalesce(d.created, 0), coalesce(d.name, ''), address FROM sessions s LEFT JOIN devices d ON d.id = s.device `

// scanSession reads a row of selectSessions.
func scanSession(rows *sql.Rows, s *Session) error {
	var apps string
	var passkey []byte
	err := rows.Scan(&s.ID, &s.Person, &s.Agent, &s.Portal, &s.Created, &s.Used, &passkey, &s.Reusable, &s.Expires, &s.Request, &apps,
		&s.Device, &s.Since, &s.Name, &s.Address)
	s.Passkey = PasskeyHash(passkey)
	if apps != "" {
		s.Apps = strings.Split(apps, ",")
	}
	return err
}

// BrowserSessions returns the sessions a browser can still use, newest first.
func (s *Store) BrowserSessions(ctx context.Context, browser string, portal bool) ([]Session, error) {
	return query(ctx, s.read, scanSession, selectSessions+"WHERE browser = ? AND portal = ? AND reusable > ? ORDER BY s.created DESC, s.rowid DESC",
		hash(browser), portal, now())
}

// Sessions returns every session that hasn't ended, newest first.
func (s *Store) Sessions(ctx context.Context) ([]Session, error) { return s.Newest(ctx, -1) }

// Newest returns the first of Sessions, at most count, without reading the rest into memory. A count below 0 is no limit.
func (s *Store) Newest(ctx context.Context, count int) ([]Session, error) {
	return query(ctx, s.read, scanSession, selectSessions+"WHERE s.expires > ? ORDER BY s.created DESC, s.rowid DESC LIMIT ?", now(), count)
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

// EndElsewhere asks another server to end some of its sessions.
func (s *Store) EndElsewhere(ctx context.Context, peer string, ids ...string) error {
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO endings (peer, session) SELECT ?, value FROM json_each(?) WHERE true ON CONFLICT DO NOTHING", peer, string(raw))
	return err
}

// EndSessions ends sessions that another server asks to end.
func (s *Store) EndSessions(ctx context.Context, ids []string) ([]Session, error) {
	raw, err := json.Marshal(ids)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	return query(ctx, s.db, func(rows *sql.Rows, one *Session) error { return rows.Scan(&one.ID, &one.Person) },
		"DELETE FROM sessions WHERE id IN (SELECT value FROM json_each(?)) RETURNING id, person", string(raw))
}
