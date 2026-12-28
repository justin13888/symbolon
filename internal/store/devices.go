package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"time"
)

// CookieLifetime is how long a browser keeps its cookie after a sign-in. Browsers allow no longer, and it must outlast every session.
const CookieLifetime = 400 * 24 * time.Hour

// maxDevices is per person, as maxSessions is.
const maxDevices = 100

// Shared returns what the devices of everyone who uses a browser have in common. Ask before the passkey's answer is checked: that fails if
// another tab has renewed the cookie by then, so two that sign in at once get the same, though neither finds it stored.
func (s *Store) Shared(ctx context.Context, browser string) (string, error) {
	first := hex.EncodeToString(hash("device " + browser)[:16])
	var shared string
	// A copy of the first cookie, from before the sign-in that renewed it, must not lead to the device.
	err := s.read.QueryRowContext(ctx, `SELECT coalesce((SELECT shared FROM cookies WHERE browser = ?1),
		CASE WHEN EXISTS (SELECT 1 FROM cookies WHERE shared = ?2) THEN ?3 ELSE ?2 END)`, hash(browser), first, rand.Text()).Scan(&shared)
	return shared, err
}

// useDevice sets a person's device for a sign-in, since when they've had it, which is then for a new one, and whether it's new. Times don't
// say that: two sign-ins may be from one millisecond.
func useDevice(ctx context.Context, tx *sql.Tx, in SignIn, made *Session) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO cookies (browser, shared) VALUES (?, ?) ON CONFLICT DO NOTHING", hash(in.Browser), in.Shared); err != nil {
		return err
	}
	id := rand.Text()
	if err := tx.QueryRowContext(ctx, `INSERT INTO devices (id, person, shared, created, expires, certificate) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (shared, person) DO UPDATE SET expires = excluded.expires, certificate = excluded.certificate RETURNING id, created`,
		id, in.Person, in.Shared, made.Created, made.Created+CookieLifetime.Milliseconds(), in.Certificate).Scan(&made.Device, &made.Since); err != nil {
		return err
	}
	made.New = made.Device == id
	_, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE id IN
		(SELECT id FROM devices WHERE person = ? ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET ?)`, in.Person, maxDevices)
	return err
}

// RenameDevice sets what a person calls one of their devices.
func (s *Store) RenameDevice(ctx context.Context, person, id, name string) error {
	return one(s.db.ExecContext(ctx, "UPDATE devices SET name = ? WHERE id = ? AND person = ?", name, id, person))
}

// EndDevice ends every session of person on one device and everything they signed in to. The device stays known.
func (s *Store) EndDevice(ctx context.Context, person, id string) error {
	return one(s.db.ExecContext(ctx, "DELETE FROM sessions WHERE device = ? AND device <> '' AND person = ?", id, person))
}
