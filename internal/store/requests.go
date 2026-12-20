package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	requestLifetime  = 30 * time.Minute
	codeLifetime     = time.Minute
	ceremonyLifetime = 5 * time.Minute
)

// Grant is one app a session signed in to.
type Grant struct {
	ID      string
	Person  string
	App     string
	Scopes  []string
	Created int64
	Expires int64
}

// CreateRequest stores an app's sign-in request for one browser.
func (s *Store) CreateRequest(ctx context.Context, browser, data string) (string, error) {
	id := rand.Text()
	return id, pending(s.db.ExecContext(ctx,
		"INSERT INTO requests (id, browser, data, expires) SELECT ?, ?, ?, ? WHERE (SELECT count(*) FROM requests) < ?",
		id, hash(browser), data, now()+requestLifetime.Milliseconds(), maxPending))
}

func pending(result sql.Result, err error) error {
	if err = one(result, err); errors.Is(err, ErrNotFound) {
		return ErrBusy
	}
	return err
}

// Request returns the request's data, and its grant once someone has continued. It must come from the same browser.
func (s *Store) Request(ctx context.Context, browser, id string) (data string, grant *Grant, err error) {
	var grantID sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT data, "grant" FROM requests WHERE id = ? AND browser = ? AND expires > ?`,
		id, hash(browser), now()).Scan(&data, &grantID)
	if err != nil || !grantID.Valid {
		return data, nil, notFound(err)
	}
	grant, err = s.grant(ctx, "id = ?", grantID.String)
	return data, grant, err
}

// Continue signs a session in to the app that made the request. It works once per request.
func (s *Store) Continue(ctx context.Context, browser, request string, session Session, app string, scopes []string, length time.Duration) error {
	id, expires := rand.Text(), session.Created+length.Milliseconds()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := one(tx.ExecContext(ctx, "UPDATE sessions SET expires = max(expires, ?) WHERE id = ? AND browser = ?",
			expires, session.ID, hash(browser))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO grants (id, session, person, app, scopes, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?)",
			id, session.ID, session.Person, app, strings.Join(scopes, " "), session.Created, expires); err != nil {
			return err
		}
		return one(tx.ExecContext(ctx, `UPDATE requests SET "grant" = ? WHERE id = ? AND browser = ? AND "grant" IS NULL AND expires > ?`,
			id, request, hash(browser), now()))
	})
}

// SaveCode sets the request's code, once.
func (s *Store) SaveCode(ctx context.Context, request, code string) error {
	return one(s.db.ExecContext(ctx, `UPDATE requests SET code = ?, code_expires = ? WHERE id = ? AND "grant" IS NOT NULL AND code IS NULL`,
		hash(code), now()+codeLifetime.Milliseconds(), request))
}

// Redeem uses up a code. Presenting it again ends what the first use gave out, as RFC 6749 section 4.1.2 asks.
func (s *Store) Redeem(ctx context.Context, code string) (id, data string, grant *Grant, err error) {
	var grantID string
	err = s.db.QueryRowContext(ctx, `UPDATE requests SET redeemed = 1 WHERE code = ? AND redeemed = 0 AND code_expires > ?
		RETURNING id, data, "grant"`, hash(code), now()).Scan(&id, &data, &grantID)
	if errors.Is(err, sql.ErrNoRows) {
		err := one(s.db.ExecContext(ctx, `DELETE FROM grants WHERE id = (SELECT "grant" FROM requests WHERE code = ? AND redeemed = 1)`, hash(code)))
		if err == nil {
			err = ErrUsed
		}
		return "", "", nil, err
	}
	if err != nil {
		return "", "", nil, err
	}
	grant, err = s.grant(ctx, "id = ?", grantID)
	return id, data, grant, err
}

func (s *Store) grant(ctx context.Context, where string, arg any) (*Grant, error) {
	var g Grant
	var scopes string
	err := s.db.QueryRowContext(ctx, "SELECT id, person, app, scopes, created, expires FROM grants WHERE "+where+" AND expires > ?", arg, now()). //nolint:gosec // fixed conditions
																			Scan(&g.ID, &g.Person, &g.App, &scopes, &g.Created, &g.Expires)
	g.Scopes = strings.Fields(scopes)
	return &g, notFound(err)
}

// HasGrant reports whether a session already signed in to the app.
func (s *Store) HasGrant(ctx context.Context, session, app string) (has bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM grants WHERE session = ? AND app = ? AND expires > ?)",
		session, app, now()).Scan(&has)
	return has, err
}

// CreateRefresh gives a grant its refresh token.
func (s *Store) CreateRefresh(ctx context.Context, grant string) (string, error) {
	token := rand.Text()
	return token, one(s.db.ExecContext(ctx, "UPDATE grants SET refresh = ? WHERE id = ?", hash(token), grant))
}

// ByRefresh returns the grant a refresh token belongs to.
func (s *Store) ByRefresh(ctx context.Context, token string) (*Grant, error) {
	return s.grant(ctx, "refresh = ?", hash(token))
}

// CreateToken records an access token.
func (s *Store) CreateToken(ctx context.Context, grant string, expires time.Time) (string, error) {
	id := rand.Text()
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens (id, "grant", expires) VALUES (?, ?, ?)`, id, grant, expires.UnixMilli())
	return id, err
}

// ByToken returns the grant a live access token belongs to.
func (s *Store) ByToken(ctx context.Context, id string) (*Grant, error) {
	return s.grant(ctx, `id = (SELECT "grant" FROM tokens WHERE id = ? AND expires > unixepoch('subsec') * 1000)`, id)
}

// Ceremony is a passkey prompt waiting for its answer.
type Ceremony struct {
	// Purpose is what the answer allows, so a prompt for one action can't confirm another.
	Purpose string
	// Person is who is signed in or registering, or empty.
	Person string
	Data   string
}

// CreateCeremony stores a prompt for one browser.
func (s *Store) CreateCeremony(ctx context.Context, browser string, c Ceremony) (string, error) {
	id := rand.Text()
	return id, pending(s.db.ExecContext(ctx, "INSERT INTO ceremonies SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM ceremonies) < ?",
		id, hash(browser), c.Purpose, c.Person, c.Data, now()+ceremonyLifetime.Milliseconds(), maxPending))
}

// TakeCeremony returns a prompt and deletes it, so each is answered once.
func (s *Store) TakeCeremony(ctx context.Context, browser, id string) (c Ceremony, err error) {
	err = s.db.QueryRowContext(ctx, "DELETE FROM ceremonies WHERE id = ? AND browser = ? AND expires > ? RETURNING purpose, person, data",
		id, hash(browser), now()).Scan(&c.Purpose, &c.Person, &c.Data)
	return c, notFound(err)
}
