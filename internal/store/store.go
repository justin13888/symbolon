// Package store keeps the server's state in SQLite.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "modernc.org/sqlite" // the database driver
)

// Errors the store returns.
var (
	ErrNotFound = errors.New("not found")
	ErrBlocked  = errors.New("person is blocked")
	ErrUsed     = errors.New("already used")
	ErrTooMany  = errors.New("too many passkeys")
	ErrTooFew   = errors.New("the last two passkeys can't be removed")
	ErrTooLong  = errors.New("too long to store")
	ErrBusy     = errors.New("too many at once")
	ErrTokens   = errors.New("the machine has as many tokens as it may")
	ErrTaken    = errors.New("another account has this username or email, or this one is of the other kind")
	ErrOlder    = errors.New("older than what's stored")
	ErrPending  = errors.New("another change of this account waits for approval")
	ErrWaiting  = errors.New("this server waits for a list of every account")
	ErrPartial  = errors.New("the account has something that only a newer version can read")
	ErrOtherKey = errors.New("another process trusts another line key")
	ErrKnown    = errors.New("this passkey is already stored")
)

const (
	// maxPending bounds what people who haven't signed in can make the server store.
	maxPending = 10_000
	// maxPendingSize bounds each of them, in bytes.
	maxPendingSize = 8 << 10
	// MaxPasskeys bounds what one person may have.
	MaxPasskeys = 20
	// maxSessions is per person, so that nobody's sessions crowd out others in what the portal lists.
	maxSessions = 100
	// maxGrants is for one session and one app, so that what it did before never makes a later request cost much. It counts those that hold
	// a token and those that don't apart, so there may be twice as many.
	maxGrants = 100
)

// migrations are applied in order. The first makes a new database, with as many steps as oldest. Only ever append, and only ever add to the
// schema. TestStepsAreUnchanged pins each. One that an older version can't live with also sets metaOldest.
var migrations = []string{schema, laterSchema, saysSchema, machinesSchema, logoutsSchema, devicesSchema, machineKeysSchema, joinsSchema, auditSchema}

// latest is how many steps a database has had after all of them.
var latest = oldest + len(migrations) - 1

// schema is that of 0.6.
//
//go:embed schema.sql
var schema string

// laterSchema is the eighth step.
//
//go:embed later.sql
var laterSchema string

// saysSchema is the ninth.
//
//go:embed says.sql
var saysSchema string

// machinesSchema is the tenth.
//
//go:embed machines.sql
var machinesSchema string

// logoutsSchema is the eleventh.
//
//go:embed logouts.sql
var logoutsSchema string

// devicesSchema is the twelfth.
//
//go:embed devices.sql
var devicesSchema string

// machineKeysSchema is the thirteenth.
//
//go:embed machinekeys.sql
var machineKeysSchema string

// joinsSchema is the fourteenth.
//
//go:embed joins.sql
var joinsSchema string

// auditSchema is the fifteenth.
//
//go:embed audit.sql
var auditSchema string

// Store is the database. Its methods are safe for concurrent use, also by another process.
type Store struct {
	db   *sql.DB // one connection, for writes
	read *sql.DB // refuses writes

	// Writes that need no session wait here, so that a flood of them can't hold up those that do.
	requests, prompts, machines turns

	key string // names the line key, once Trust has set it
}

// turns lets a few wait, and turns the rest away.
type turns chan struct{}

// maxWaiting is how many of each kind may wait. Every write waits for the disk, for a few milliseconds.
const maxWaiting = 8

// take does the work, or returns ErrBusy at once.
func (t turns) take(do func() error) error {
	select {
	case t <- struct{}{}:
		defer func() { <-t }()
		return do()
	default:
		return ErrBusy
	}
}

// Open opens the database at path for a server, creating or migrating it.
func Open(ctx context.Context, path string) (*Store, error) {
	s, err := opened(ctx, path, true)
	if err != nil {
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	return s, nil
}

// OpenAsIs opens the database at path for any other command, which neither creates nor migrates it.
func OpenAsIs(ctx context.Context, path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	s, err := opened(ctx, path, false)
	if err != nil {
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	return s, nil
}

// opened does the work of both. It looks before it opens the file for writing, which alone may change it.
func opened(ctx context.Context, path string, migrate bool) (*Store, error) {
	steps, err := look(ctx, path)
	if err != nil {
		return nil, err
	}
	if !migrate && steps < latest {
		return nil, ErrUnmigrated
	}
	db, err := connect(path, "rwc", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// SQLite lets a waiting writer starve, so writes queue here instead. With four connections, four people signing in
	// at once made some wait five seconds and fail.
	db.SetMaxOpenConns(1)
	// Reads wait for no writer, not even another process's.
	read, err := connect(path, "rwc", "query_only(1)")
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	read.SetMaxOpenConns(4)
	s := &Store{db: db, read: read, requests: make(turns, maxWaiting), prompts: make(turns, maxWaiting), machines: make(turns, maxWaiting)}
	if steps < latest {
		if err := s.migrate(ctx, path); err != nil {
			return nil, errors.Join(err, s.Close())
		}
	}
	return s, nil
}

// connect returns a pool of connections to the file at path. The mode is SQLite's: ro, or rwc to write and create it.
func connect(path, mode string, pragmas ...string) (*sql.DB, error) {
	dsn := url.URL{Scheme: "file", Opaque: path, RawQuery: url.Values{
		"mode":    {mode},
		"_txlock": {"immediate"},
		"_pragma": append([]string{"busy_timeout(5000)"}, pragmas...),
	}.Encode()}
	return sql.Open("sqlite", dsn.String())
}

// migrate brings the schema up to date, in one transaction, after a snapshot of what was there.
func (s *Store) migrate(ctx context.Context, path string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var version int // another process may have migrated it just now
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if version >= latest {
			return nil
		}
		if version > 0 {
			if err := snapshot(ctx, path); err != nil {
				return err
			}
		}
		for _, step := range migrations[max(version-oldest+1, 0):] {
			if _, err := tx.ExecContext(ctx, step); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", latest))
		return err
	})
}

// Close closes the database.
func (s *Store) Close() error { return errors.Join(s.read.Close(), s.db.Close()) }

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.read.QueryRowContext(ctx, "SELECT 1 FROM sqlite_schema LIMIT 1").Scan(&one)
}

// tx runs do in one write transaction.
func (s *Store) tx(ctx context.Context, do func(*sql.Tx) error) error {
	return within(ctx, s.db, nil, do)
}

// view is tx for reading one moment's data, which keeps no writer waiting.
func (s *Store) view(ctx context.Context, do func(*sql.Tx) error) error {
	return within(ctx, s.read, &sql.TxOptions{ReadOnly: true}, do)
}

// within does the work in one transaction.
func within(ctx context.Context, db *sql.DB, options *sql.TxOptions, do func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return err
	}
	if err := do(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// Purge deletes everything that has expired, portal sessions left idle, and what's left of devices whose people are gone.
func (s *Store) Purge(ctx context.Context) error {
	return errors.Join(s.purge(ctx), s.purgeJoins(ctx))
}

// purge is Purge for all that isn't beta.
func (s *Store) purge(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, table := range []string{"tokens", "machine_tokens", "requests", "grants", "sessions", "ceremonies", "pushed", "proofs", "pending", "invites", "devices"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE expires <= ?", now()); err != nil { //nolint:gosec // fixed names
				return err
			}
		}
		for _, gone := range []string{
			"DELETE FROM devices WHERE person NOT IN (SELECT id FROM accounts)",
			"DELETE FROM cookies WHERE shared NOT IN (SELECT shared FROM devices)",
		} {
			if _, err := tx.ExecContext(ctx, gone); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE portal AND max(used, created) <= ?", now()-PortalIdle.Milliseconds())
		return err
	})
}

// now returns the time as the database stores it.
func now() int64 { return time.Now().UnixMilli() }

// hash is how secrets are stored and looked up.
func hash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// queryer is a database or a transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// query collects one value per row.
func query[T any](ctx context.Context, db queryer, scan func(*sql.Rows, *T) error, sql string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // Err below reports what matters
	var all []T
	for rows.Next() {
		var one T
		if err := scan(rows, &one); err != nil {
			return nil, err
		}
		all = append(all, one)
	}
	return all, rows.Err()
}

// one turns an update that touched no row into ErrNotFound.
func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// notFound turns a query without a row into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
