package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/justin13888/symbolon/internal/facts"
)

// Errors for a database that's left as it is.
var (
	ErrForeign    = errors.New("this isn't a database of symbolon's, so nothing was changed. Correct the path in the configuration")
	ErrTooOld     = errors.New("this is from 0.5 or before, so nothing was changed: go through 0.6.1 first. If it's from before 0.3, that deletes its passkeys and blocks, so start with a new one")
	ErrTooNew     = errors.New("a newer version changed this so that this one can't use it, and nothing was changed. Start that version, or a later one")
	ErrUnmigrated = errors.New("this is from an older version, and only `symbolon serve` upgrades it. Start that first")
)

// oldest is how many steps a database must have had: those of 0.6.
const oldest = 7

// ours are columns that every version's database has, so that no other program's is sent through 0.6.1, which would change it.
var ours = []string{"blocks.person", "ceremonies.purpose", "grants.refresh", "meta.key", "passkeys.credential", "requests.code_expires"}

// metaOldest is how many steps a version must know to use the database. A step that an older version can't live with sets it. 0.6 doesn't
// look at it.
const metaOldest = "oldest"

// releases has how many steps the last database of each release had, in order. The last one is for this version.
var releases = []struct {
	steps int
	name  string
}{{7, "0.6"}, {10, "0.7.0-rc.1"}, {14, "0.7.0-rc.2"}, {15, "0.7"}}

// look returns how many steps the database at path has had, or 0 for a new one. It writes nothing, and fails for a database that this
// version must leave alone.
func look(ctx context.Context, path string) (steps int, err error) {
	if _, err := os.Stat(path); err != nil { //nolint:gosec // the path is the deploy's own setting
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return 0, err
	}
	db, err := connect(path, "ro")
	if err != nil {
		return 0, err
	}
	err = within(ctx, db, &sql.TxOptions{ReadOnly: true}, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&steps); err != nil {
			return err
		}
		has, err := columns(ctx, tx)
		if err != nil || steps == 0 && len(has) == 0 {
			return err
		}
		// The mark comes first, since a later version may also have taken away what's looked for below.
		if steps > 0 && len(without([]string{"meta.key", "meta.value"}, has)) == 0 {
			var known bool
			if err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?), 0) <= ?", metaOldest, latest).Scan(&known); err != nil {
				return err
			}
			if !known {
				return ErrTooNew
			}
		}
		needs := ours
		if steps >= oldest {
			if needs, err = made(ctx, min(steps, latest)); err != nil {
				return err
			}
		}
		if steps < 1 || len(without(needs, has)) > 0 {
			return ErrForeign
		}
		if steps < oldest {
			return ErrTooOld
		}
		return nil
	})
	if fault, ok := errors.AsType[*sqlite.Error](err); ok && fault.Code() == sqlite3.SQLITE_NOTADB {
		err = ErrForeign
	}
	return steps, errors.Join(err, db.Close())
}

// columns returns every column there is, with its table.
func columns(ctx context.Context, db queryer) ([]string, error) {
	return query(ctx, db, scanText, "SELECT t.name || '.' || c.name FROM sqlite_schema t JOIN pragma_table_info(t.name) c WHERE t.type = 'table' ORDER BY 1")
}

// made returns the columns that a database has after so many steps, which are oldest or more.
func made(ctx context.Context, steps int) ([]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()      //nolint:errcheck // it's in memory
	db.SetMaxOpenConns(1) // each connection would have its own
	if _, err := db.ExecContext(ctx, strings.Join(migrations[:steps-oldest+1], ";")); err != nil {
		return nil, err
	}
	return columns(ctx, db)
}

// without returns what's in all but not in some.
func without(all, some []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(one string) bool { return slices.Contains(some, one) })
}

// Trial is what starting this version on a database would do.
type Trial struct {
	// From is the release that the database is from, or empty for a new one.
	From string
	// Gains are the tables and columns that it would get.
	Gains []string
	// Back is the oldest release that could use it afterwards, and Lost the newest that couldn't. Either may be empty.
	Back, Lost string
	// Waits means that the server would wait for a baseline.
	Waits bool
	// Peers are what the other servers said last.
	Peers []Peer
	// Warnings are about the accounts.
	Warnings []string
}

// Try does to a copy of the database at path what a server does when it starts. The copy is beside it for that long, since the server needs
// as much room there, and may write there only.
func Try(ctx context.Context, path string, key facts.Key, audience string, peers []string) (t *Trial, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("database %s: %w", path, err)
		}
	}()
	steps, err := look(ctx, path)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".symbolon-check-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	t = &Trial{}
	copied := filepath.Join(dir, "copy.db")
	var before []string
	if steps > 0 {
		if err := duplicate(ctx, path, copied); err != nil {
			return nil, err
		}
		if before, err = made(ctx, min(steps, latest)); err != nil {
			return nil, err
		}
	}
	s, err := Open(ctx, copied)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if err := s.Trust(ctx, key, audience); err != nil {
		return nil, err
	}
	if steps > 0 {
		after, err := made(ctx, latest)
		if err != nil {
			return nil, err
		}
		t.Gains = without(after, before)
		if err = s.way(ctx, steps, t); err != nil {
			return nil, err
		}
	}
	wait, err := s.Wait(ctx)
	if err != nil {
		return nil, err
	}
	t.Waits = wait != ""
	if t.Warnings, err = s.Warnings(ctx); err != nil {
		return nil, err
	}
	for _, name := range peers {
		said, err := s.Peer(ctx, name)
		if err != nil {
			return nil, err
		}
		t.Peers = append(t.Peers, said)
	}
	return t, nil
}

// way says which release a database with so many steps is from, and which can use what's there now.
func (s *Store) way(ctx context.Context, steps int, t *Trial) error {
	t.From = "a later version"
	for _, one := range slices.Backward(releases) {
		if one.steps >= steps {
			t.From = one.name
		}
	}
	mark, err := get(ctx, s.read, metaOldest)
	if err != nil {
		return err
	}
	known, _, _, err := s.Facts(ctx)
	if err != nil {
		return err
	}
	var needs int
	if mark != "" {
		if _, err := fmt.Sscan(mark, &needs); err != nil {
			return err
		}
	}
	for _, one := range slices.Backward(releases[:len(releases)-1]) {
		if needs > one.steps || one.steps == oldest && (known.Partial() || len(facts.Needs(known.Lines...)) > 0) { // 0.6 can read nothing that came later
			t.Lost = one.name
			break
		}
		t.Back = one.name
	}
	return nil
}
