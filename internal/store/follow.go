package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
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
	copied, alarmed     bool
	heard, newest, size int64
}

// follows returns that, or nothing yet.
func follows(ctx context.Context, db queryer, peer string) (at followed, err error) {
	_, err = query(ctx, db, func(rows *sql.Rows, _ *struct{}) error {
		return rows.Scan(&at.place, &at.said, &at.heard, &at.copied, &at.alarmed, &at.newest, &at.size)
	}, "SELECT place, said, heard, copied, alarmed, newest, size FROM followed WHERE peer = ?", peer)
	return at, err
}

// Followed returns the last number that this server has of a peer's trail, and when it last heard of that, or 0 if never.
func (s *Store) Followed(ctx context.Context, peer string) (number, heard int64, err error) {
	at, err := follows(ctx, s.read, peer)
	number, _ = trail.Parse(at.place)
	return number, at.heard, err
}

// judge returns why a peer's trail isn't the one that this server followed, as in docs/trail.md: all that holds, so that none hides another. An
// honest one only grows at its end, and loses only its oldest entries, once each has had its time. So this holds, whatever else a statement says:
//
//   - Neither its first, its last nor its End goes back.
//   - The entry that this server has last is the same, until it expires.
//   - Those that are gone were written long enough ago. Marks say when at the earliest, and how long is what the peer said before they were
//     gone, not what it says now. marked is what they say of the newest that's gone.
//   - What comes follows on from there, and the peer's own check finds nothing.
func (at followed) judge(m trail.Message, marked, now int64) (reasons []string) {
	number, hash := trail.Parse(at.place)
	end, last := trail.Parse(m.End)
	before, _ := trail.ReadMessage(at.said) // or none
	if m.First > number {
		marked = max(marked, at.newest)
	}
	if m.First-1 > before.Last { // the peer didn't have it then
		marked = max(marked, at.heard)
	}
	gone := m.First > before.First
	young := gone && (now-marked)/1000 < max(before.Keep, int64(dayLong.Seconds()))-int64(clocks.Seconds())
	unseen := gone && at.heard > 0 && m.First > number+1
	if unseen {
		hash = "" // nothing is left that has it
	}
	back := m.First < before.First || m.Last < before.Last || end < number
	other := !back && (m.Hash != "" && m.Hash != hash || end == number && last != hash)
	for _, one := range []struct {
		reason string
		holds  bool
	}{
		{"went_back", back},
		{"rewritten", other},
		{"missing", young || !back && !other && m.Hash != hash},
		{"broken", !m.Whole || m.Wrong && (!before.Wrong || at.heard/dayLong.Milliseconds() != now/dayLong.Milliseconds())}, // or one would hide the next
		{KeepsLess, m.Keep < before.Keep},
		{Expired, unseen && !young},
	} {
		if one.holds {
			reasons = append(reasons, one.reason)
		}
	}
	return reasons
}

// written returns the time before which a peer hadn't written the entry with a number or any later one, or 0 if nothing says.
func written(ctx context.Context, tx *sql.Tx, peer string, number int64) (time int64, err error) {
	err = tx.QueryRowContext(ctx, "SELECT coalesce((SELECT time FROM marks WHERE peer = ? AND number <= ? ORDER BY number DESC LIMIT 1), 0)", peer, number).Scan(&time)
	return time, err
}

// mark notes such a time, unless that says less than a thousandth of keep more than what's there. Later numbers have later times, so it looks at
// no more of them than it replaces.
func mark(ctx context.Context, tx *sql.Tx, peer string, number, time, keep int64) error {
	if known, err := written(ctx, tx, peer, number); err != nil || time-known < max(keep, int64(dayLong.Seconds())) { // as milliseconds
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM marks WHERE peer = ?1 AND number >= ?2
			AND number < coalesce((SELECT number FROM marks WHERE peer = ?1 AND number >= ?2 AND time > ?3 ORDER BY number LIMIT 1), 9223372036854775807);
		INSERT INTO marks (peer, number, time) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING`, peer, number, time)
	return err
}

// rewind puts back all that this server noted of a peer, by as much as its clock was ahead, if that shows by now. Since when it was, nobody knows,
// so at worst entries go that much too early without an alarm. Otherwise there'd be a false one long after.
func (at *followed) rewind(ctx context.Context, tx *sql.Tx, peer string) error {
	ahead := at.heard - now()
	if ahead <= 0 {
		return nil
	}
	at.heard, at.newest = at.heard-ahead, at.newest-ahead
	_, err := tx.ExecContext(ctx, `UPDATE marks SET time = time - ?2 WHERE peer = ?1;
		UPDATE followed SET heard = ?3, newest = ?4 WHERE peer = ?1`, peer, ahead, at.heard, at.newest)
	return err
}

// differs returns the trail.End of a copy that this server has in place of an entry, or nothing if it has the same one too, or none. A hostile
// peer can have sent any number of versions, so it reads only one.
func differs(ctx context.Context, tx *sql.Tx, peer, text string, number int64) (string, error) {
	was, err := query(ctx, tx, scanText, `SELECT coalesce((SELECT number || ' ' || lower(hex(hash)) FROM copies WHERE peer = ?1 AND number = ?2 ORDER BY hash LIMIT 1), '')
		WHERE NOT EXISTS (SELECT 1 FROM copies WHERE peer = ?1 AND number = ?2 AND hash = ?3)`, peer, number, hash(text))
	return strings.Join(was, ""), err
}

// Follow keeps what a peer said of its trail, once its signature was checked. It returns the End that this server had, or for "differs" the
// first copy that isn't the same, and why the trail isn't the one it was, as in docs/trail.md. All else waits for this, so what it does for each
// entry may not depend on how much is stored. Entries that don't fit together aren't stored. full means that entries were left out: those of one
// peer may take room bytes. What's older than keep isn't stored either. Entries that no longer come count as withheld after patience, since a
// process that isn't told to send them may run beside one that is.
func (s *Store) Follow(ctx context.Context, peer string, m trail.Message, room int64, keep, patience time.Duration) (was string, reasons []string, full bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		at, err := follows(ctx, tx, peer)
		number, _ := trail.Parse(at.place)
		if err != nil || number != m.Has {
			return err // two processes sent at once, so this one says nothing new
		}
		if err := at.rewind(ctx, tx, peer); err != nil {
			return err
		}
		end, _ := trail.Parse(m.End)
		withheld := at.copied && len(m.Texts) == 0 && end > number
		if withheld && now()-at.heard < patience.Milliseconds() {
			return nil // it counts then, and not as heard
		}
		marked, err := written(ctx, tx, peer, m.First-1)
		if err != nil {
			return err
		}
		was, reasons = at.place, at.judge(m, marked, now())
		again := slices.ContainsFunc(reasons, func(r string) bool { return r == "went_back" || r == "rewritten" || r == "missing" })
		if again { // the first of them stay, so that the peer can't push out what proves it with more
			if _, err := tx.ExecContext(ctx, `INSERT INTO disputed (peer, time, was, now) SELECT ?1, ?2, ?3, ?4
				WHERE (SELECT count(*) FROM disputed WHERE peer = ?1) < ?5`, peer, now(), at.said, m.Signed+"\n"+m.Signature, maxDisputed); err != nil {
				return err
			}
		}
		if withheld {
			reasons = append(reasons, "withheld")
		}
		at.alarmed = at.alarmed || again
		began := !at.copied && len(m.Texts) > 0 && at.alarmed && at.size > 0 // it sent none when there was an alarm
		at.place, at.copied = m.End, len(m.Texts) > 0 || at.copied && !withheld
		if at.copied && again || began { // it sends everything again, so that what's different is there too
			at.place, at.newest, m.Texts = "", 0, nil
		}
		if !m.Whole { // or it could put in copies that nothing signed covers
			m.Texts = nil
		}
		at.said, at.heard = m.Signed+"\n"+m.Signature, now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO followed (peer, place, said, heard, copied, alarmed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
			ON CONFLICT (peer) DO UPDATE SET place = ?2, said = ?3, heard = ?4, copied = ?5, alarmed = ?6`, peer, at.place, at.said, at.heard, at.copied, at.alarmed); err != nil {
			return err
		}
		if err := mark(ctx, tx, peer, m.Last+1, at.heard, m.Keep); err != nil {
			return err
		}
		for i, text := range m.Texts {
			at.newest = max(at.newest, min(m.Entries[i].Time.UnixMilli(), now())) // so that they expire in order
			if err := mark(ctx, tx, peer, m.Entries[i].Number, at.newest, m.Keep); err != nil {
				return err
			}
			if at.alarmed { // the first that differs says it all, since each that follows has its hash
				other, err := differs(ctx, tx, peer, text, m.Entries[i].Number)
				if err != nil {
					return err
				}
				if other != "" {
					was, reasons, at.alarmed = other, append(reasons, "differs"), false
				}
			}
			size := int64(len(text)) + 200 // as the triggers count it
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
		_, err = tx.ExecContext(ctx, `UPDATE followed SET newest = ?2, alarmed = ?3 WHERE peer = ?1;
			DELETE FROM marks WHERE peer = ?1 AND number < (SELECT number FROM marks WHERE peer = ?1 ORDER BY number DESC LIMIT 1 OFFSET ?4)`,
			peer, at.newest, at.alarmed, maxMarks-1) // newest is also of those that were left out
		return err
	})
	return was, reasons, full, err
}

const (
	// Expired is the reason for entries that are gone, which is no alarm: this server was away for longer than the peer keeps them.
	Expired = "expired"
	// KeepsLess is no alarm either: the peer now keeps entries for less long, so the others may see more of them go.
	KeepsLess = "keeps_less"
	// maxMarks bounds those of one peer. Half as many cover all that it keeps, unless it kept that for less long before.
	maxMarks = 2000
)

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
