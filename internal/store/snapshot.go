package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Snapshot is where the server puts a copy of the database at path before it changes the schema.
func Snapshot(path string) string { return path + ".snapshot" }

// snapshot takes the place of the last one only once it's complete and on the disk. The caller holds the lock for writing, so there's one
// at a time, and nothing is written between it and the change.
func snapshot(ctx context.Context, path string) error {
	unfinished := Snapshot(path) + ".new"
	err := os.Remove(unfinished) //nolint:gosec // from a server that was killed
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		err = duplicate(ctx, path, unfinished)
	}
	if err == nil {
		err = os.Rename(unfinished, Snapshot(path)) //nolint:gosec // beside the configured database
	}
	if err == nil {
		err = persist(filepath.Dir(path))
	}
	if err != nil {
		_ = os.Remove(unfinished) //nolint:gosec // the same
		return fmt.Errorf("nothing was changed, since there's no snapshot: %w", err)
	}
	return nil
}

// duplicate writes the database at path, as it's now, to a new file that only this user can read.
func duplicate(ctx context.Context, path, to string) error {
	file, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // beside the configured database
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	db, err := connect(path, "ro")
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "VACUUM INTO ?", to)
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}
	return persist(to) // SQLite doesn't
}

// persist puts a file or directory on the disk.
func persist(path string) error {
	file, err := os.Open(path) //nolint:gosec // beside the configured database
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
