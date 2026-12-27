package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Errors for a database that's left as it is.
var (
	ErrForeign    = errors.New("this isn't a database of symbolon's, so nothing was changed. Correct the path in the configuration")
	ErrTooOld     = errors.New("this is from before 0.3, when accounts were in a file. An upgrade would delete its passkeys and blocks, so nothing was changed. Start with a new database")
	ErrTooNew     = errors.New("a newer version changed this so that this one can't use it, and nothing was changed. Start that version, or a later one")
	ErrUnmigrated = errors.New("this is from an older version, and only `symbolon serve` upgrades it. Start that first")
)

// oldest is how many steps a database must have had. The second deletes every passkey and block, so no old one may get it.
const oldest = 2

// metaOldest is how many steps a version must know to use the database. A step that an older version can't live with sets it. 0.6 doesn't
// look at it.
const metaOldest = "oldest"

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
		needs, err := made(ctx, min(max(steps, 1), len(migrations)))
		if err != nil {
			return err
		}
		if steps < 1 || len(without(needs, has)) > 0 {
			return ErrForeign
		}
		if steps < oldest {
			return ErrTooOld
		}
		var known bool
		if err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?), 0) <= ?", metaOldest, len(migrations)).Scan(&known); err == nil && !known {
			return ErrTooNew
		}
		return err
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

// made returns the columns that a database has after so many steps.
func made(ctx context.Context, steps int) ([]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()      //nolint:errcheck // it's in memory
	db.SetMaxOpenConns(1) // each connection would have its own
	if _, err := db.ExecContext(ctx, strings.Join(migrations[:steps], ";")); err != nil {
		return nil, err
	}
	return columns(ctx, db)
}

// without returns what's in all but not in some.
func without(all, some []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(one string) bool { return slices.Contains(some, one) })
}
