package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/trail"
)

const (
	year     = 365 * 24 * time.Hour
	patience = 5 * time.Minute
	plenty   = 1 << 20 // bytes
)

// follower is a server that hears of another one's trail, with its entries if it's trusted.
type follower struct {
	*Store
	trusted bool
	keep    time.Duration // of the one that it hears of
}

// ask returns what the other one says next, as it arrives.
func (f *follower) ask(t *testing.T, from *Store) trail.Message {
	t.Helper()
	has, _, err := f.Followed(t.Context(), "one")
	check(t, err, nil)
	return f.asks(t, from, has)
}

// asks is ask for a server that says it has so many entries.
func (f *follower) asks(t *testing.T, from *Store, has int64) trail.Message {
	t.Helper()
	room := int64(0)
	if f.trusted {
		room = plenty
	}
	m := must[trail.Message](t)(from.State(t.Context(), has, room))
	m.Keep = int64(f.keep.Seconds())
	text := string(must[[]byte](t)(json.Marshal(m.Statement)))
	return must[trail.Message](t)(trail.ReadMessage(strings.Join(append([]string{text, "signature"}, m.Texts...), "\n")))
}

// hear follows what the other one says until there's no more, and returns the reasons why its trail isn't the same.
func (f *follower) hear(t *testing.T, from *Store) (reasons []string) {
	t.Helper()
	for range 10 {
		m := f.ask(t, from)
		_, reason, full, err := f.Follow(t.Context(), "one", m, plenty, year, patience)
		if check(t, err, nil); full {
			t.Error("it's full")
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
		if has, _, _ := f.Followed(t.Context(), "one"); has == m.Last {
			return reasons
		}
	}
	t.Fatal("it never has all")
	return nil
}

// copies returns the numbers of what it has.
func (f *follower) copies(t *testing.T) (all []int64) {
	t.Helper()
	_, _, err := f.Trail(t.Context(), "one", func(text string) error {
		var e trail.Entry
		all = append(all, 0)
		err := json.Unmarshal([]byte(text), &e)
		all[len(all)-1] = e.Number
		return err
	})
	check(t, err, nil)
	return all
}

// both runs a test for a server that gets the entries, and for one that doesn't.
func both(t *testing.T, do func(t *testing.T, f *follower)) {
	for _, trusted := range []bool{true, false} {
		t.Run(fmt.Sprintf("trusted=%v", trusted), func(t *testing.T) { do(t, &follower{open(t), trusted, year}) })
	}
}

// later pretends that this server last heard of the other one so long ago.
func (f *follower) later(t *testing.T, by time.Duration) {
	t.Helper()
	run(t, f.db, fmt.Sprintf("UPDATE followed SET heard = heard - %d", by.Milliseconds()))
}

// rewrite writes a trail that nothing is wrong with by itself, with so many entries. That's what a thief would do.
func rewrite(t *testing.T, s *Store, count int, event string) {
	t.Helper()
	run(t, s.db, "DELETE FROM trail; DELETE FROM meta WHERE key = 'trail'")
	if count == 0 {
		return
	}
	all := happened(count, 0)
	for i := range all {
		all[i].Event = event
	}
	must[int](t)(s.Record(t.Context(), all, 100))
	if len(whole(t, s)) != count {
		t.Fatal("the thief made a mistake")
	}
}

// TestOthersNoticeTampering changes a server's trail in each way that leaves nothing wrong with it, or that only its own check sees. Another
// server notices each, also if it was down meanwhile and more was added.
func TestOthersNoticeTampering(t *testing.T) {
	const middle = "DELETE FROM trail WHERE number = 3"
	for name, c := range map[string]struct {
		change func(t *testing.T, s *Store)
		want   string
		later  string // once more was added than there was, if that's another one
	}{
		"written again": {func(t *testing.T, s *Store) { rewrite(t, s, 5, "signed_on") }, "rewritten", ""},
		"and longer":    {func(t *testing.T, s *Store) { rewrite(t, s, 8, "signed_on") }, "rewritten", ""},
		"and shorter":   {func(t *testing.T, s *Store) { rewrite(t, s, 2, "signed_on") }, "went_back", "rewritten"},
		"all gone":      {func(t *testing.T, s *Store) { rewrite(t, s, 0, "") }, "went_back", "rewritten"},
		"the last gone": {func(t *testing.T, s *Store) { run(t, s.db, "DELETE FROM trail WHERE number = 5") }, "broken", ""},
		"and hidden": {func(t *testing.T, s *Store) {
			run(t, s.db, "DELETE FROM trail WHERE number > 3; DELETE FROM meta WHERE key = 'trail'")
		}, "went_back", "rewritten"},
		"one gone in between": {func(t *testing.T, s *Store) { run(t, s.db, middle) }, "broken", ""},
		"one changed in place": {func(t *testing.T, s *Store) {
			run(t, s.db, "DROP TRIGGER trail_stays; UPDATE trail SET text = replace(text, 'signed_in', 'signed_on') WHERE number = 2")
		}, "broken", ""},
		"the oldest gone": {func(t *testing.T, s *Store) { run(t, s.db, "DELETE FROM trail WHERE number < 3") }, "broken", ""},
		"more than it had seen": {func(t *testing.T, s *Store) {
			must[int](t)(s.Record(t.Context(), happened(5, 0), 100))
			run(t, s.db, "DELETE FROM trail WHERE number < 9")
		}, "missing", ""},
	} {
		for _, more := range []int{0, 6} {
			t.Run(fmt.Sprintf("%s, then %d more", name, more), func(t *testing.T) {
				both(t, func(t *testing.T, f *follower) {
					s := open(t)
					must[int](t)(s.Record(t.Context(), happened(5, 0), 100))
					if got := f.hear(t, s); len(got) > 0 {
						t.Fatalf("nothing was changed: %q", got)
					}
					c.change(t, s)
					if more > 0 {
						must[int](t)(s.Record(t.Context(), happened(more, 0), 100))
						f.later(t, 48*time.Hour)
					}
					_ = s.Inspect(t.Context()) // as it does every hour
					want := c.want
					if more > 0 && c.later != "" {
						want = c.later
					}
					if got := f.hear(t, s); len(got) == 0 || got[0] != want {
						t.Errorf("got %q, not %s", got, want)
					}
					if f.trusted && !slices.Equal(f.copies(t)[:5], []int64{1, 2, 3, 4, 5}) {
						t.Errorf("what it had is gone: %v", f.copies(t))
					}
					// It's said once, and later it's said again if it's done again.
					if got := f.hear(t, s); len(got) > 0 {
						t.Errorf("it's said again: %q", got)
					}
				})
			})
		}
	}
}

// TestOldTrailComesBack puts an old copy of the database in place, which is a whole trail.
func TestOldTrailComesBack(t *testing.T) {
	both(t, func(t *testing.T, f *follower) {
		path := filepath.Join(t.TempDir(), "old.db")
		s := open(t)
		must[int](t)(s.Record(t.Context(), happened(3, 0), 100))
		run(t, s.db, "VACUUM INTO '"+path+"'")
		must[int](t)(s.Record(t.Context(), happened(3, 0), 100))
		f.hear(t, s)
		old := openAt(t, path)
		if got := f.hear(t, old); !slices.Equal(got, []string{"went_back"}) {
			t.Errorf("got %q", got)
		}
		must[int](t)(old.Record(t.Context(), happened(5, 0), 100))
		if got := f.hear(t, old); len(got) > 0 {
			t.Errorf("it goes on from there, and got %q", got)
		}
		if f.trusted && !slices.Equal(f.copies(t), []int64{1, 2, 3, 4, 5, 6, 4, 5, 6, 7, 8}) { // both of what differs
			t.Errorf("it has %v", f.copies(t))
		}
	})
}

// TestHonestTrailRaisesNoAlarm has all that can happen to a trail, or to the one that follows it, without anyone at fault.
func TestHonestTrailRaisesNoAlarm(t *testing.T) {
	quiet := func(t *testing.T, f *follower, s *Store, when string, want ...string) {
		t.Helper()
		check(t, s.Inspect(t.Context()), nil)
		if got := f.hear(t, s); !slices.Equal(got, want) {
			t.Errorf("%s: got %q", when, got)
		}
	}
	both(t, func(t *testing.T, f *follower) {
		s, ctx := open(t), t.Context()
		quiet(t, f, s, "an empty one")
		must[int](t)(s.Record(ctx, happened(20, 300*24*time.Hour), 10000))
		quiet(t, f, s, "the first")
		must[int](t)(s.Record(ctx, happened(20, 200*24*time.Hour), 10000))
		must[int](t)(s.Record(ctx, happened(2500, 0), 10000)) // more than one message has
		quiet(t, f, s, "many")
		check(t, s.Shorten(ctx, "", time.Now().Add(-250*24*time.Hour)), nil)
		quiet(t, f, s, "some that it had have expired")

		// It was away for so long that what it lacks has expired too.
		must[int](t)(s.Record(ctx, happened(10, 48*time.Hour), 10000))
		must[int](t)(s.Record(ctx, happened(5, 0), 10000))
		run(t, s.db, "DROP TRIGGER trail_stays; UPDATE trail SET time = time - 100000000 WHERE number < (SELECT max(number) - 4 FROM trail)")
		check(t, s.Shorten(ctx, "", time.Now().Add(-24*time.Hour)), nil)
		f.later(t, year)
		quiet(t, f, s, "it was away", Expired)

		// So has what one keeps that's told to keep less.
		must[int](t)(s.Record(ctx, happened(10, 0), 10000))
		run(t, s.db, "UPDATE trail SET time = time - 1000 * 3600 * 100")
		must[int](t)(s.Record(ctx, happened(1, 0), 10000))
		check(t, s.Shorten(ctx, "", time.Now().Add(-48*time.Hour)), nil)
		f.keep = 48 * time.Hour
		f.later(t, 24*time.Hour)
		quiet(t, f, s, "it keeps less", Expired)

		// Two processes that share the database send the same.
		must[int](t)(s.Record(ctx, happened(5, -time.Hour), 10000)) // by a clock that's ahead
		m := f.ask(t, s)
		for i := range 2 {
			if was, reason, _, err := f.Follow(ctx, "one", m, plenty, year, patience); err != nil || reason != "" || (was == "") != (i == 1) {
				t.Errorf("the same twice: %q, %v", reason, err)
			}
		}
		quiet(t, f, s, "after that")
	})
}

// TestEntriesStopComing has a server no longer send its entries. While it's replaced, one process may do so and the other not.
func TestEntriesStopComing(t *testing.T) {
	f, s, ctx := &follower{open(t), true, year}, open(t), t.Context()
	hear := func(trusted bool) string {
		t.Helper()
		must[int](t)(s.Record(ctx, happened(1, 0), 100))
		f.trusted = trusted
		_, reason, _, err := f.Follow(ctx, "one", f.ask(t, s), plenty, year, patience)
		check(t, err, nil)
		return reason
	}
	for i, trusted := range []bool{false, true, false, false, true, false} {
		if got := hear(trusted); got != "" {
			t.Errorf("message %d: %s", i, got)
		}
	}
	if !slices.Equal(f.copies(t), []int64{2, 3, 4, 5}) { // from when it was trusted on, and none is lost while both run
		t.Errorf("it has %v", f.copies(t))
	}
	f.later(t, patience)
	if got := hear(false); got != "withheld" {
		t.Errorf("got %q", got)
	}
	if got := hear(false); got != "" {
		t.Errorf("then %q", got)
	}
}

// TestCopiesAreBounded has a server send all that it can. It gets its own room, and nobody else's, and changes nothing that's there.
func TestCopiesAreBounded(t *testing.T) {
	s, ctx := open(t), t.Context()
	must[int](t)(s.Record(ctx, happened(3, 0), 100))
	own := must[trailEnds](t)(span(ctx, s.db))
	follow := func(peer string, m trail.Message, keep time.Duration) (string, bool) {
		t.Helper()
		_, reason, full, err := s.Follow(ctx, peer, m, 5000, keep, patience)
		check(t, err, nil)
		return reason, full
	}
	honest, hostile := open(t), open(t)
	must[int](t)(honest.Record(ctx, happened(3, 0), 100))
	f := &follower{s, true, year}
	follow("two", f.asks(t, honest, 0), year)
	size := func(peer string) (bytes, count int64) {
		t.Helper()
		check(t, s.db.QueryRowContext(ctx, "SELECT size, (SELECT count(*) FROM copies WHERE peer = ?1) FROM followed WHERE peer = ?1", peer).Scan(&bytes, &count), nil)
		return bytes, count
	}
	wasSize, wasCount := size("two")
	filled := false
	for i := range 20 { // each time another trail
		rewrite(t, hostile, 9, fmt.Sprint("event", i))
		for range 2 {
			_, full := follow("one", f.ask(t, hostile), year)
			filled = filled || full
		}
	}
	if bytes, count := size("one"); !filled || bytes > 5000 || bytes < 4000 || count < 5 {
		t.Errorf("full: %v, with %d entries of %d bytes", filled, count, bytes)
	}
	if bytes, count := size("two"); bytes != wasSize || count != wasCount || count != 3 {
		t.Errorf("another's: %d entries of %d bytes, not %d of %d", count, bytes, wasCount, wasSize)
	}
	if is := must[trailEnds](t)(span(ctx, s.db)); is != own || len(whole(t, s)) != 3 {
		t.Errorf("its own trail was %+v, and is %+v", own, is)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE copies SET text = ''"); err == nil {
		t.Error("the table takes a change")
	}
	// They go after this server's own time, whatever they say of theirs, and make room.
	check(t, s.Forget(ctx, time.Now().Add(-time.Hour)), nil)
	if _, count := size("two"); count != 3 {
		t.Error("they're gone too soon")
	}
	check(t, s.Forget(ctx, time.Now().Add(time.Hour)), nil)
	for _, peer := range []string{"one", "two"} {
		if bytes, count := size(peer); bytes != 0 || count != 0 {
			t.Errorf("%s still has %d entries of %d bytes", peer, count, bytes)
		}
	}
	old := open(t)
	must[int](t)(old.Record(ctx, happened(3, 48*time.Hour), 100))
	follow("three", f.asks(t, old, 0), 24*time.Hour)
	if _, count := size("three"); count != 0 {
		t.Error("it stores what it would delete at once")
	}
}

// TestAnyNumberIsAnswered has a server lie about what it has. It gets a bounded message, and without trust nothing but numbers and hashes.
func TestAnyNumberIsAnswered(t *testing.T) {
	s := open(t)
	must[int](t)(s.Record(t.Context(), happened(1500, 0), 10000))
	both(t, func(t *testing.T, f *follower) {
		for _, has := range []int64{0, -1, -1 << 63, 3, 1499, 1500, 1501, 1<<63 - 1} {
			m := f.asks(t, s, has)
			if !f.trusted && len(m.Texts) > 0 || len(m.Texts) > trail.MaxSent || m.Last != 1500 {
				t.Errorf("%d: %d entries of %d", has, len(m.Texts), m.Last)
			}
			if wants := has < 1500; f.trusted && wants != (len(m.Texts) > 0) {
				t.Errorf("%d: %d entries", has, len(m.Texts))
			}
		}
	})
	if m := must[trail.Message](t)(s.State(t.Context(), 0, 1000)); len(m.Texts) < 2 || len(strings.Join(m.Texts, "\n")) > 1000 {
		t.Errorf("%d entries in 1000 bytes", len(m.Texts))
	}
}
