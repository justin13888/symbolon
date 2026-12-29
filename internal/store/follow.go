package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/justin13888/symbolon/internal/trail"
)

// clocks is how far two servers' clocks may differ, and dayLong the least that one can be told to keep an entry.
const clocks, dayLong = time.Hour, 24 * time.Hour

// State returns what this server can say of its own trail to a peer that has it up to a number, with as many of the entries after that as fit in
// so many bytes.
func (s *Store) State(ctx context.Context, has, room int64) (m trail.Message, err error) {
	err = s.view(ctx, func(tx *sql.Tx) error {
		end, err := span(ctx, tx)
		if err != nil {
			return err
		}
		m.Wrong, m.Has, m.First, m.Last, m.End = s.wrong.Load(), has, end.first, end.last, trail.End(end.last, end.hash)
		m.Hash = end.hash
		if has != end.last { // it may be gone, but the next one still names it
			if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(text ->> 'before'), '') FROM trail WHERE number = ? + 1", has).Scan(&m.Hash); err != nil {
				return err
			}
		}
		there, err := query(ctx, tx, scanText, "SELECT text FROM trail WHERE number = ?", has)
		if err != nil {
			return err
		}
		if len(there) > 0 {
			m.Hash = trail.Hash(there[0])
		}
		var last int64
		m.Texts, err = query(ctx, tx, func(rows *sql.Rows, text *string) error { return rows.Scan(&last, text) },
			`SELECT number, text FROM (SELECT number, text, sum(length(text) + 1) OVER (ORDER BY number) AS size FROM trail
				WHERE number > ?1 AND number <= (SELECT min(number) FROM trail WHERE number > ?1) + ?2) WHERE size <= ?3`, has, trail.MaxSent-1, room)
		if len(m.Texts) > 0 {
			m.End = trail.End(last, trail.Hash(m.Texts[len(m.Texts)-1]))
		}
		return err
	})
	return m, err
}

// followed is what's known of a peer's trail.
type followed struct {
	place, said         string
	copied              bool
	heard, newest, size int64
}

// follows returns that, or nothing yet.
func follows(ctx context.Context, db queryer, peer string) (at followed, err error) {
	_, err = query(ctx, db, func(rows *sql.Rows, _ *struct{}) error {
		return rows.Scan(&at.place, &at.said, &at.heard, &at.copied, &at.newest, &at.size)
	}, "SELECT place, said, heard, copied, newest, size FROM followed WHERE peer = ?", peer)
	return at, err
}

// Followed returns the last number that this server has of a peer's trail, and when it last heard of that, or 0 if never.
func (s *Store) Followed(ctx context.Context, peer string) (number, heard int64, err error) {
	at, err := follows(ctx, s.read, peer)
	number, _ = trail.Parse(at.place)
	return number, at.heard, err
}

// judge returns why a peer's trail isn't the one that this server followed, as in docs/trail.md, or nothing. An honest one only grows at its end,
// and loses only its oldest entries, once each has had its time. So this holds, whatever else a statement says:
//
//   - Neither its first, its last nor its End goes back.
//   - The entry that this server has last is the same, until it expires.
//   - One that expired unseen was written long enough ago. How long is what the peer said before it was gone, not what it says now.
//   - What comes follows on from there, and the peer's own check finds nothing.
func (at followed) judge(m trail.Message, now int64) string {
	number, hash := trail.Parse(at.place)
	end, last := trail.Parse(m.End)
	before, _ := trail.ReadMessage(at.said) // or none
	gone, written := at.heard > 0 && m.First > max(number+1, before.First), at.newest
	if m.First-1 > before.Last {
		written = at.heard // or later, since the peer didn't have it then
	}
	young := (now-written)/1000 < max(before.Keep, int64(dayLong.Seconds()))-int64(clocks.Seconds())
	if gone {
		hash = "" // nothing is left that has it
	}
	switch {
	case m.First < before.First, m.Last < before.Last, end < number:
		return "went_back"
	case m.Hash != "" && m.Hash != hash, end == number && last != hash:
		return "rewritten"
	case m.Hash != hash, gone && young:
		return "missing"
	case !m.Whole, m.Wrong && (!before.Wrong || at.heard/dayLong.Milliseconds() != now/dayLong.Milliseconds()): // or one would hide the next
		return "broken"
	case gone:
		return Expired
	}
	return ""
}

// Follow keeps what a peer said of its trail, once its signature was checked. It returns the End that this server had, and why the trail isn't the
// same any more, as in docs/trail.md, or nothing. full means that entries were left out: those of one peer may take room bytes. What's older
// than keep isn't stored either. Entries that no longer come count as withheld after patience, since a process that isn't told to send them may
// run beside one that is.
func (s *Store) Follow(ctx context.Context, peer string, m trail.Message, room int64, keep, patience time.Duration) (was, reason string, full bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		at, err := follows(ctx, tx, peer)
		number, _ := trail.Parse(at.place)
		if err != nil || number != m.Has {
			return err // two processes sent at once, so this one says nothing new
		}
		end, _ := trail.Parse(m.End)
		withheld := at.copied && len(m.Texts) == 0 && end > number
		if withheld && now()-at.heard < patience.Milliseconds() {
			return nil // it counts then, and not as heard
		}
		was, reason = at.place, at.judge(m, now())
		again := slices.Contains([]string{"went_back", "rewritten", "missing"}, reason)
		if again { // the first of them stay, so that the peer can't push out what proves it with more
			if _, err := tx.ExecContext(ctx, `INSERT INTO disputed (peer, time, was, now) SELECT ?1, ?2, ?3, ?4
				WHERE (SELECT count(*) FROM disputed WHERE peer = ?1) < ?5`, peer, now(), at.said, m.Signed+"\n"+m.Signature, maxDisputed); err != nil {
				return err
			}
		}
		if withheld && (reason == "" || reason == Expired) {
			reason = "withheld"
		}
		at.place, at.copied = m.End, len(m.Texts) > 0 || at.copied && !withheld
		if again && at.copied { // it sends everything again, so that what's different is there too
			at.place, at.newest, m.Texts = "", 0, nil
		}
		at.said, at.heard = m.Signed+"\n"+m.Signature, now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO followed (peer, place, said, heard, copied) VALUES (?1, ?2, ?3, ?4, ?5)
			ON CONFLICT (peer) DO UPDATE SET place = ?2, said = ?3, heard = ?4, copied = ?5`, peer, at.place, at.said, at.heard, at.copied); err != nil {
			return err
		}
		for i, text := range m.Texts {
			at.newest = max(at.newest, min(m.Entries[i].Time.UnixMilli(), now())) // so that they expire in order
			size := int64(len(text)) + 200                                        // as the triggers count it
			if old := at.newest < now()-keep.Milliseconds(); old || full || at.size+size > room {
				full = full || !old
				continue
			}
			added, err := tx.ExecContext(ctx, "INSERT INTO copies (peer, number, hash, time, text) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
				peer, m.Entries[i].Number, hash(text), at.newest, text)
			if err != nil {
				return err
			}
			count, _ := added.RowsAffected() // SQLite always knows
			at.size += count * size
		}
		_, err = tx.ExecContext(ctx, "UPDATE followed SET newest = ? WHERE peer = ?", at.newest, peer) // also of those that were left out
		return err
	})
	return was, reason, full, err
}

// Expired is the reason for entries that are gone, which is no alarm: this server was away for longer than the peer keeps them, or so that says.
const Expired = "expired"

// maxDisputed is how many pairs of statements that contradict each other are kept of a peer. Each has at most trail.MaxSigned twice.
const maxDisputed = 16

// Disputed returns what a peer signed before and after each time that its trail wasn't the same any more, with each signature in the next line.
// Whoever has both and the peer's key can prove it.
func (s *Store) Disputed(ctx context.Context, peer string) ([]string, error) {
	return query(ctx, s.read, scanText, "SELECT said FROM (SELECT id, 1 AS half, was AS said FROM disputed WHERE peer = ?1 UNION ALL SELECT id, 2, now FROM disputed WHERE peer = ?1) ORDER BY id, half", peer)
}

// Forget deletes what's from before the time and other servers', a thousand copies at once, so that nothing else waits long.
func (s *Store) Forget(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM copies WHERE id IN (SELECT id FROM copies WHERE time < ?1 ORDER BY time, id LIMIT 1000);
		DELETE FROM disputed WHERE time < ?1`, before.UnixMilli())
	return err
}

// Inspect checks this server's own trail, which takes seconds if that's long. Once it has found anything wrong, State says so to the others.
func (s *Store) Inspect(ctx context.Context) error {
	var c trail.Check
	var wrong []string
	end, _, err := s.Trail(ctx, "", func(text string) error {
		if _, bad := c.Next(text); bad != "" {
			wrong = append(wrong[:0], bad)
		}
		return nil
	})
	if err != nil {
		return err
	}
	wrong = append(wrong, c.Finish(end)...)
	if s.wrong.Store(len(wrong) > 0); len(wrong) > 0 {
		return fmt.Errorf("this server's audit trail isn't what was written: %s", wrong[0])
	}
	return nil
}
