package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/justin13888/symbolon/internal/trail"
)

const (
	// metaTrail is the trail.End of the last entry, whether or not it's still there.
	metaTrail = "trail"
	// metaKeep is trail.keep in seconds, and since when it's been that.
	metaKeep = "keep"
	// copiesOf reads a peer's in the order in which they came. It uses no index, or SQLite would first sort all of them in memory.
	copiesOf = "SELECT text FROM copies WHERE +peer = ?1 ORDER BY id"
)

// ErrTrailFull means that the trail takes nothing more until enough of it has expired.
var ErrTrailFull = errors.New("the audit trail is full")

// trailEnds is where the trail begins and ends.
type trailEnds struct {
	// first is 0 if there's no entry.
	first, last int64
	// hash is what the next entry must say of the last.
	hash string
}

// size returns how many entries there are.
func (e trailEnds) size() int64 {
	if e.first == 0 {
		return 0
	}
	return e.last - e.first + 1
}

// span returns where the trail begins and ends. If someone deleted the last entries, their numbers stay missing.
func span(ctx context.Context, db queryer) (e trailEnds, err error) {
	var text string
	if _, err := query(ctx, db, func(rows *sql.Rows, _ *struct{}) error { return rows.Scan(&e.first, &e.last, &text) },
		"SELECT (SELECT min(number) FROM trail), number, text FROM trail ORDER BY number DESC LIMIT 1"); err != nil {
		return e, err
	}
	if e.first > 0 {
		e.hash = trail.Hash(text)
	}
	said, err := get(ctx, db, metaTrail)
	var number int64
	var hash string
	if _, bad := fmt.Sscan(said, &number, &hash); err == nil && bad == nil && number >= e.last {
		e.last, e.hash = number, hash
	}
	return e, err
}

// chain writes entries after the last one. Each expires by when it was written, which may be a day after it happened, so that others can tell what
// can't have expired yet.
func chain(ctx context.Context, tx *sql.Tx, end *trailEnds, entries ...trail.Entry) error {
	for _, e := range entries {
		e.Number, e.Before = end.last+1, end.hash
		text, err := e.Text()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO trail (number, time, text) VALUES (?, ?, ?)", e.Number, now(), text); err != nil {
			return err
		}
		end.first, end.last, end.hash = cmp.Or(end.first, e.Number), e.Number, trail.Hash(text)
	}
	return set(ctx, tx, metaTrail, trail.End(end.last, end.hash))
}

// wasFull reports whether the trail said that it's full, and took nothing since but that some of it expired.
func wasFull(ctx context.Context, tx *sql.Tx) (bool, error) {
	last, err := query(ctx, tx, scanText, "SELECT text ->> 'event' FROM trail WHERE text ->> 'event' <> ? ORDER BY number DESC LIMIT 1", trail.Shortened)
	return len(last) > 0 && last[0] == trail.Full, err
}

// Record adds entries to the trail, which may have as many as limit, and returns how many it took. The last one that fits says that it's
// full. After that it takes none until there's room for a hundredth, or each that expired would make another gap.
func (s *Store) Record(ctx context.Context, entries []trail.Entry, limit int64) (took int, err error) {
	var full bool
	err = s.tx(ctx, func(tx *sql.Tx) error {
		end, err := span(ctx, tx)
		if err != nil {
			return err
		}
		was, err := wasFull(ctx, tx)
		if err != nil {
			return err
		}
		room := limit - end.size()
		if took = len(entries); room > int64(took) && (!was || room > limit/100) {
			return chain(ctx, tx, &end, entries...)
		}
		took, full = 0, true
		if room < 1 || was {
			return nil
		}
		took = int(room) - 1
		at := time.Now().UTC().Truncate(time.Millisecond)
		return chain(ctx, tx, &end, append(entries[:took:took], trail.Entry{ID: rand.Text(), Server: entries[0].Server, Event: trail.Full, Time: at})...)
	})
	if err != nil {
		return 0, err
	}
	if full {
		err = ErrTrailFull
	}
	return took, err
}

// Settled reports whether trail.keep has been the same for an hour, also if this server was started again meanwhile. Until then the other servers may
// not have heard of a shorter one, and what expired would be missing for them.
func (s *Store) Settled(ctx context.Context, keep time.Duration) (bool, error) {
	said, err := get(ctx, s.read, metaKeep)
	var was, since int64
	_, _ = fmt.Sscan(said, &was, &since) // or none
	at, is := now(), int64(keep.Seconds())
	if err != nil || is == was && since <= at { // or the clock was ahead
		return err == nil && at-since > time.Hour.Milliseconds(), err
	}
	return false, s.tx(ctx, func(tx *sql.Tx) error { return set(ctx, tx, metaKeep, fmt.Sprint(is, at)) })
}

// Shorten deletes entries from before the time, and has a new one say so. That's once a day at most, so each may stay that much longer.
func (s *Store) Shorten(ctx context.Context, server string, before time.Time) error {
	var due bool // or each look would wait for the disk
	if err := s.read.QueryRowContext(ctx, "SELECT coalesce((SELECT time FROM trail ORDER BY number LIMIT 1), ?1) < ?1",
		before.Add(-24*time.Hour).UnixMilli()).Scan(&due); err != nil || !due {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		end, err := span(ctx, tx)
		if err != nil {
			return err
		}
		// Every entry before the first that's to stay, so that no hole is left if the clock was ever wrong.
		var last int64
		gone, err := query(ctx, tx, func(rows *sql.Rows, text *string) error { return rows.Scan(&last, text) }, `SELECT number, text FROM trail WHERE number < coalesce((SELECT number FROM trail WHERE time >= ? ORDER BY number LIMIT 1), ?)
			ORDER BY number DESC LIMIT 1`, before.UnixMilli(), end.last+1)
		if err != nil || len(gone) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM trail WHERE number <= ?", last); err != nil {
			return err
		}
		at := time.Now().UTC().Truncate(time.Millisecond)
		return chain(ctx, tx, &end, trail.Entry{ID: rand.Text(), Server: server, Event: trail.Shortened, Time: at, Target: trail.End(last, trail.Hash(gone[0]))})
	})
}

// Noted returns, once, what the database noted by itself: which sessions ended, that a version without a trail ran, and how much more there was.
// It returns the oldest 500, so that nothing else waits long. The rest is for the next time.
func (s *Store) Noted(ctx context.Context) (all []trail.Entry, err error) {
	var some bool // or each look would wait for the disk
	if err := s.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM noted)").Scan(&some); err != nil || !some {
		return nil, err
	}
	_, err = query(ctx, s.db, func(rows *sql.Rows, _ *struct{}) error {
		var raw []byte
		var more int
		e := trail.Entry{ID: rand.Text()}
		if err := errors.Join(rows.Scan(&raw, &more), json.Unmarshal(raw, &e)); err != nil {
			return err
		}
		id, err := hex.DecodeString(e.Passkey)
		if len(id) > 0 {
			e.Passkey = PasskeyHash(id)
		}
		if all = append(all, e); more > 0 {
			all = append(all, trail.Entry{ID: rand.Text(), Event: trail.Missed, Person: e.Person, Time: e.Time, Times: more})
		}
		return err
	}, "DELETE FROM noted WHERE number IN (SELECT number FROM noted ORDER BY number LIMIT 500) RETURNING text, more")
	return all, err
}

// Trail gives each entry's text to do, from the oldest on, and returns the trail.End that they must have. For a peer it does the same with what
// this server has of that one's trail, as it came, and returns what the peer signed last too, with the signature in the next line.
func (s *Store) Trail(ctx context.Context, peer string, do func(text string) error) (end, said string, err error) {
	from := "SELECT text FROM trail WHERE ?1 = '' ORDER BY number"
	if peer != "" {
		from = copiesOf
	}
	err = s.view(ctx, func(tx *sql.Tx) error {
		at, err := follows(ctx, tx, peer)
		if end, said = at.place, at.said; peer == "" && err == nil {
			end, err = get(ctx, tx, metaTrail)
		}
		if err != nil {
			return err
		}
		_, err = query(ctx, tx, func(rows *sql.Rows, _ *struct{}) error {
			var text string
			return errors.Join(rows.Scan(&text), do(text))
		}, from, peer)
		return err
	})
	return end, said, err
}

// TrailSize returns how many entries the trail has.
func (s *Store) TrailSize(ctx context.Context) (int64, error) {
	end, err := span(ctx, s.read)
	return end.size(), err
}

// History returns up to so many entries with numbers under before, newest first: those about or by a person, or everyone's if that's empty.
func (s *Store) History(ctx context.Context, person string, before int64, count int) ([]trail.Entry, error) {
	from := "SELECT number, text FROM trail WHERE number < ?1 "
	const newest = "ORDER BY number DESC LIMIT ?2"
	if person != "" { // each half has its index, or SQLite would read all that there is of the person
		from = "SELECT * FROM (" + from + "AND text ->> 'person' = ?3 " + newest + ") UNION SELECT * FROM (" +
			from + "AND text ->> 'by' = ?3 AND text ->> 'app' IS NULL " + newest + ") " // or it's an app that has the same ID
	}
	return query(ctx, s.read, func(rows *sql.Rows, e *trail.Entry) error {
		var raw []byte
		return errors.Join(rows.Scan(&e.Number, &raw), json.Unmarshal(raw, e))
	}, from+newest, before, count, person)
}
