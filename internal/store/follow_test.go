package store

import (
	"database/sql"
	"encoding/json"
	"errors"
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
		_, why, full, err := f.Follow(t.Context(), "one", m, plenty, year, patience)
		if check(t, err, nil); full {
			t.Error("it's full")
		}
		reasons = append(reasons, why...)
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
	run(t, f.db, fmt.Sprintf("UPDATE followed SET heard = heard - %d, newest = newest - %[1]d; UPDATE marks SET time = time - %[1]d", by.Milliseconds()))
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
					if got := f.hear(t, s); !slices.Contains(got, want) {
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

// TestExpiredTooEarly has a server lose its oldest entries, and say that they expired. This one notices, also if it had followed them long
// ago. Without copies it only knows that an entry was written after the message before it, which is a day here.
func TestExpiredTooEarly(t *testing.T) {
	const day = 24 * time.Hour
	both(t, func(t *testing.T, f *follower) {
		s, ctx := open(t), t.Context()
		f.hear(t, s)
		for range 400 { // days, each with an entry that's heard of
			must[int](t)(s.Record(ctx, happened(1, 0), 10000))
			if got := f.hear(t, s); len(got) > 0 {
				t.Fatalf("nothing was changed: %q", got)
			}
			run(t, f.db, fmt.Sprintf("DROP TRIGGER IF EXISTS copies_stay; UPDATE copies SET time = time - %d", day.Milliseconds()))
			f.later(t, day)
		}
		for _, c := range []struct {
			upTo int64
			want []string
		}{{36, nil}, {38, []string{"missing"}}, {39, []string{"missing"}}, {399, []string{"missing"}}} {
			run(t, s.db, fmt.Sprintf("DELETE FROM trail WHERE number <= %d", c.upTo))
			if got := f.hear(t, s); !slices.Equal(got, c.want) {
				t.Errorf("up to %d: got %q, not %q", c.upTo, got, c.want)
			}
		}
	})
}

// TestEntriesTellTheirAge has a server send entries from before this one first heard of its trail, and then lose them.
func TestEntriesTellTheirAge(t *testing.T) {
	for upTo, want := range map[int][]string{5: nil, 6: {"missing"}, 9: {"missing"}} {
		s, f := open(t), &follower{open(t), true, year}
		wrote(t, s, 5, 366*24*time.Hour, 100)
		wrote(t, s, 5, 300*24*time.Hour, 100)
		must[int](t)(s.Record(t.Context(), happened(5, 0), 100))
		f.hear(t, s)
		run(t, s.db, fmt.Sprintf("DELETE FROM trail WHERE number <= %d", upTo))
		if got := f.hear(t, s); !slices.Equal(got, want) {
			t.Errorf("up to %d: got %q", upTo, got)
		}
	}
}

// TestMarksAreBounded has a server say whatever fills this one's marks. An honest one that's never quiet needs a thousand for as long as it keeps.
func TestMarksAreBounded(t *testing.T) {
	const day = 24 * 3600 * 1000
	s, at := open(t), now()-3*year.Milliseconds()
	statement := must[trail.Message](t)(trail.ReadMessage(`{"end":"0 "}` + "\nsignature")) // after which the oldest go
	count := func(peer string) (all int, oldest int64) {
		t.Helper()
		check(t, s.db.QueryRowContext(t.Context(), "SELECT count(*), min(time) FROM marks WHERE peer = ?", peer).Scan(&all, &oldest), nil)
		return all, oldest
	}
	check(t, s.tx(t.Context(), func(tx *sql.Tx) error {
		for i := range int64(5000) {
			if err := errors.Join(mark(t.Context(), tx, "honest", i, at+i*year.Milliseconds()/2500, int64(year.Seconds())), mark(t.Context(), tx, "hostile", i, at+i*day, -1)); err != nil {
				return err
			}
		}
		return nil
	}), nil)
	for _, peer := range []string{"honest", "hostile"} {
		_, _, _, err := s.Follow(t.Context(), peer, statement, plenty, year, patience)
		check(t, err, nil)
	}
	if all, oldest := count("honest"); all > maxMarks || oldest > at+year.Milliseconds() {
		t.Errorf("%d marks, the oldest %v after the first", all, time.Duration(oldest-at)*time.Millisecond)
	}
	if all, _ := count("hostile"); all > maxMarks {
		t.Errorf("a hostile one has %d", all)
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
		want := []string{}
		if f.trusted {
			want = append(want, "differs")
		}
		if got := f.hear(t, old); !slices.Equal(got, want) {
			t.Errorf("it goes on from there, and got %q", got)
		}
		if f.trusted && !slices.Equal(f.copies(t), []int64{1, 2, 3, 4, 5, 6, 4, 5, 6, 7, 8}) { // both of what differs
			t.Errorf("it has %v", f.copies(t))
		}
	})
}

// chainAgain changes entries of a trail, and then writes all of it again, so that nothing is wrong with it by itself.
func chainAgain(t *testing.T, s *Store, change string) {
	t.Helper()
	run(t, s.db, "DROP TRIGGER IF EXISTS trail_stays; "+change)
	var all []trail.Entry
	_, _, err := s.Trail(t.Context(), "", func(text string) error {
		all = append(all, trail.Entry{})
		return json.Unmarshal([]byte(text), &all[len(all)-1])
	})
	check(t, err, nil)
	run(t, s.db, "DELETE FROM trail; DELETE FROM meta WHERE key = 'trail'")
	must[int](t)(s.Record(t.Context(), all, 10000))
}

// TestFirstThatDiffers does the same with a server that lacks some copies, or has several of one entry. It names the first that isn't the same as
// any of its copies, and only that one.
func TestFirstThatDiffers(t *testing.T) {
	for name, c := range map[string]struct {
		have  string // what's done to its copies
		lacks []int64
		stops bool // the peer sends no entries when the alarm comes, and does again later
	}{
		"all":                            {"", nil, false},
		"from later on":                  {"DELETE FROM copies WHERE number < 4", []int64{1, 2, 3}, false}, // as if they expired, or send_to was set then
		"not some, for lack of room":     {"DELETE FROM copies WHERE number IN (1, 3, 6, 7)", []int64{1, 3, 6, 7}, false},
		"several of each":                {"INSERT INTO copies (peer, number, hash, time, text) SELECT peer, number, randomblob(32), time, text FROM copies", nil, false},
		"none sent when it was put back": {"", nil, true},
	} {
		for _, from := range []int64{1, 6, 9} { // the backup has 8
			t.Run(fmt.Sprintf("%s, changed from %d on", name, from), func(t *testing.T) {
				f, s, ctx := &follower{open(t), true, year}, open(t), t.Context()
				must[int](t)(s.Record(ctx, happened(8, 0), 100))
				path := filepath.Join(t.TempDir(), "old.db")
				run(t, s.db, "VACUUM INTO '"+path+"'")
				must[int](t)(s.Record(ctx, happened(5, 0), 100))
				f.hear(t, s)
				run(t, f.db, c.have+";")
				back := openAt(t, path)
				chainAgain(t, back, fmt.Sprintf("UPDATE trail SET text = json_set(text, '$.person', '2') WHERE number >= %d", from))
				if c.stops {
					must[int](t)(s.Record(ctx, happened(1, 0), 100))
					f.later(t, patience)
					f.trusted = false
					f.hear(t, s)
				}
				_, reasons, _, err := f.Follow(ctx, "one", f.ask(t, back), plenty, year, patience)
				if check(t, err, nil); !slices.Contains(reasons, "went_back") || slices.Contains(reasons, "differs") {
					t.Fatalf("got %q", reasons)
				}
				f.trusted = true
				must[int](t)(back.Record(ctx, happened(7, 0), 100))
				want := from
				for slices.Contains(c.lacks, want) {
					want++
				}
				var got []int64
				for range 4 {
					was, reasons, _, err := f.Follow(ctx, "one", f.ask(t, back), plenty, year, patience)
					if check(t, err, nil); slices.Contains(reasons, "differs") {
						number, _ := trail.Parse(was)
						got = append(got, number)
					}
				}
				if !slices.Equal(got, []int64{want}) {
					t.Errorf("got %v, not %d", got, want)
				}
			})
		}
	}
}

// TestStoredCostsNothing has as much stored as a hostile peer can bring about, and more. What a message has done with it takes about
// as long as with nothing stored.
func TestStoredCostsNothing(t *testing.T) {
	s, empty, ctx := open(t), open(t), t.Context()
	run(t, s.db, `INSERT INTO followed (peer, place, said, heard, copied, alarmed) VALUES ('one', '', '', 0, 1, 1);
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
		INSERT INTO copies (peer, number, hash, time, text) SELECT 'one', 5, randomblob(32), i, '' FROM n;
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
		INSERT INTO marks (peer, number, time) SELECT 'one', 10000 + i, 1000000000000 + i FROM n`)
	for what, do := range map[string]func(tx *sql.Tx, i int64) error{
		"differs": func(tx *sql.Tx, i int64) error {
			_, err := differs(ctx, tx, "one", fmt.Sprint(i), 5)
			return err
		},
		"mark": func(tx *sql.Tx, i int64) error { return mark(ctx, tx, "one", i, i*100_000_000, 0) },
	} {
		took := func(s *Store) time.Duration {
			began, undo := time.Now(), errors.New("undo it, so that the next time does the same")
			check(t, s.tx(ctx, func(tx *sql.Tx) error {
				for i := range int64(trail.MaxSent) {
					if err := do(tx, i); err != nil {
						return err
					}
				}
				return undo
			}), undo)
			return time.Since(began)
		}
		least, most := took(empty), took(s)
		for range 2 { // the machine may have paused
			if most > 10*least {
				least, most = min(least, took(empty)), min(most, took(s))
			}
		}
		if t.Logf("%s took %v, and %v with nothing stored", what, most, least); most > 10*least {
			t.Errorf("%s took %v, and %v with nothing stored", what, most, least)
		}
	}
	for _, step := range must[[]string](t)(query(ctx, s.read, func(rows *sql.Rows, text *string) error {
		var none any
		return rows.Scan(&none, &none, &none, text)
	}, "EXPLAIN QUERY PLAN "+copiesOf, "one")) {
		if strings.Contains(step, "TEMP") {
			t.Errorf("audit --server holds all of them in memory: %s", step)
		}
	}
}

// TestClockThatWasAhead has this server's clock run 26 hours ahead for days. Once it's right again, what expires honestly much later is no
// alarm, also if the last entry that came meanwhile said it was from the future, and what goes early still is.
func TestClockThatWasAhead(t *testing.T) {
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		after time.Duration
		gone  int // of the four that came meanwhile, one a day
		want  []string
	}{
		"the first had a year":                    {year - 3*day, 1, nil},
		"the third had all but two days":          {year - 3*day, 3, []string{"missing"}},
		"the last, from the future, had its year": {year, 4, nil},
	} {
		t.Run(name, func(t *testing.T) {
			both(t, func(t *testing.T, f *follower) {
				s, ctx := open(t), t.Context()
				f.hear(t, s)
				for range 4 {
					f.later(t, day)
					must[int](t)(s.Record(ctx, happened(1, 0), 100)) // now by the clock that's ahead
					f.hear(t, s)
				}
				f.later(t, -26*time.Hour)
				if got := f.hear(t, s); len(got) > 0 {
					t.Errorf("once it's right: got %q", got)
				}
				f.later(t, c.after)
				must[int](t)(s.Record(ctx, happened(1, 0), 100))
				run(t, s.db, fmt.Sprintf("DELETE FROM trail WHERE number <= %d", c.gone))
				if got := f.hear(t, s); !slices.Equal(got, c.want) {
					t.Errorf("got %q, not %q", got, c.want)
				}
			})
		})
	}
}

// TestChangedWhileSentAgain has a backup put back, which is an expected alarm, and someone use that to change what was there long before. The
// server with copies names the first that isn't the same: after what the backup had if nobody did, and earlier if someone did.
func TestChangedWhileSentAgain(t *testing.T) {
	for name, c := range map[string]struct {
		change string
		where  int64
	}{
		"by nobody":            {"", 1201},
		"one in the middle":    {"UPDATE trail SET text = json_set(text, '$.person', '2') WHERE number = 1100", 1100},
		"the first":            {"UPDATE trail SET text = json_set(text, '$.person', '2') WHERE number = 1", 1},
		"one that's too old":   {"UPDATE trail SET text = json_set(text, '$.time', '2001-01-01T00:00:00Z') WHERE number = 1", 1},
		"all, from the second": {"UPDATE trail SET text = json_set(text, '$.person', '2') WHERE number > 1", 2},
	} {
		t.Run(name, func(t *testing.T) {
			f, s, ctx := &follower{open(t), true, year}, open(t), t.Context()
			must[int](t)(s.Record(ctx, happened(1200, 0), 10000)) // more than one message has
			path := filepath.Join(t.TempDir(), "old.db")
			run(t, s.db, "VACUUM INTO '"+path+"'")
			must[int](t)(s.Record(ctx, happened(9, 0), 10000))
			f.hear(t, s)
			back := openAt(t, path)
			if _, reasons, _, err := f.Follow(ctx, "one", f.ask(t, back), plenty, year, patience); err != nil || !slices.Equal(reasons, []string{"went_back"}) {
				t.Fatalf("got %q, %v", reasons, err)
			}
			if c.change != "" {
				chainAgain(t, back, c.change)
			}
			must[int](t)(back.Record(ctx, happened(3, 0), 10000))
			var at []int64
			for range 4 {
				was, reasons, _, err := f.Follow(ctx, "one", f.ask(t, back), plenty, year, patience)
				if check(t, err, nil); slices.Contains(reasons, "differs") {
					number, _ := trail.Parse(was)
					at = append(at, number)
				} else if len(reasons) > 0 {
					t.Errorf("got %q", reasons)
				}
			}
			if !slices.Equal(at, []int64{c.where}) {
				t.Errorf("the first that differs is %v, not %d", at, c.where)
			}
			// Another alarm has all of it sent once more, and that's nothing new.
			run(t, f.db, "UPDATE followed SET place = '', newest = 0")
			if got := f.hear(t, back); len(got) > 0 && name != "one that's too old" { // so there's still no copy of it
				t.Errorf("sent again: got %q", got)
			}
		})
	}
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
		f.later(t, year)
		must[int](t)(s.Record(ctx, happened(20, 300*24*time.Hour), 10000))
		quiet(t, f, s, "the first")
		must[int](t)(s.Record(ctx, happened(20, 200*24*time.Hour), 10000))
		must[int](t)(s.Record(ctx, happened(2500, 0), 10000)) // more than one message has
		quiet(t, f, s, "many")
		f.later(t, 250*24*time.Hour) // when this one had heard of the first 40
		run(t, s.db, "DROP TRIGGER trail_stays; UPDATE trail SET time = time - 1000 * 3600 * 24 * 370 WHERE number < 21")
		check(t, s.Shorten(ctx, "", time.Now().Add(-250*24*time.Hour)), nil)
		quiet(t, f, s, "some that it had have expired")

		// It was away for so long that what it lacks has expired too.
		wrote(t, s, 10, 400*24*time.Hour, 10000)
		must[int](t)(s.Record(ctx, happened(5, 0), 10000))
		run(t, s.db, "UPDATE trail SET time = time - 1000 * 3600 * 24 * 400 WHERE number < (SELECT max(number) - 4 FROM trail)")
		check(t, s.Shorten(ctx, "", time.Now().Add(-year)), nil)
		f.later(t, 390*24*time.Hour)
		quiet(t, f, s, "it was away", Expired)

		// The other one is told to keep less, and says so before anything goes.
		run(t, s.db, "UPDATE trail SET time = time - 1000 * 3600 * 100")
		f.later(t, 100*time.Hour)
		must[int](t)(s.Record(ctx, happened(1, 0), 10000))
		f.keep = 48 * time.Hour
		quiet(t, f, s, "it keeps less", KeepsLess)
		check(t, s.Shorten(ctx, "", time.Now().Add(-48*time.Hour)), nil)
		quiet(t, f, s, "so some are gone")
		f.keep = year
		quiet(t, f, s, "and more")

		// Two processes that share the database send the same.
		must[int](t)(s.Record(ctx, happened(5, -time.Hour), 10000)) // by a clock that's ahead
		m := f.ask(t, s)
		for i := range 2 {
			if was, reasons, _, err := f.Follow(ctx, "one", m, plenty, year, patience); err != nil || len(reasons) > 0 || (was == "") != (i == 1) {
				t.Errorf("the same twice: %q, %v", reasons, err)
			}
		}
		quiet(t, f, s, "after that")
	})
}

// TestExpiryAfterAnAlarm has a server send everything again after an alarm, while its oldest entries expire. That's no second one.
func TestExpiryAfterAnAlarm(t *testing.T) {
	s, f := open(t), &follower{open(t), true, year}
	wrote(t, s, 5, 2*year, 100)
	must[int](t)(s.Record(t.Context(), happened(5, 0), 100))
	f.hear(t, s)
	run(t, s.db, "DELETE FROM trail WHERE number = 10; DELETE FROM meta WHERE key = 'trail'")
	_, reasons, _, err := f.Follow(t.Context(), "one", f.ask(t, s), plenty, year, patience)
	if check(t, err, nil); !slices.Equal(reasons, []string{"went_back"}) {
		t.Fatalf("got %q", reasons)
	}
	check(t, s.Shorten(t.Context(), "", time.Now().Add(-year)), nil)
	if got := f.hear(t, s); !slices.Equal(got, []string{Expired, "differs"}) { // it wrote another one in place of the last
		t.Errorf("got %q", got)
	}
}

// TestBacklogExpires has a server catch up so slowly that what it lacks expires meanwhile. Entries that are younger than that are missing.
func TestBacklogExpires(t *testing.T) {
	for age, want := range map[time.Duration]string{366 * 24 * time.Hour: Expired, 300 * 24 * time.Hour: "missing"} {
		s, f := open(t), &follower{open(t), true, year}
		wrote(t, s, 1500, age, 10000)
		m := f.ask(t, s)
		_, reasons, _, err := f.Follow(t.Context(), "one", m, plenty, 2*year, patience)
		if check(t, err, nil); len(reasons) > 0 || len(m.Texts) != trail.MaxSent {
			t.Fatalf("%d entries, and %q", len(m.Texts), reasons)
		}
		must[int](t)(s.Record(t.Context(), happened(1, 0), 10000))
		check(t, s.Shorten(t.Context(), "", time.Now().Add(-age+25*time.Hour)), nil)
		if got := f.hear(t, s); !slices.Equal(got, []string{want}) {
			t.Errorf("after %v: got %q", age, got)
		}
	}
}

// TestEveryStatement has a peer say all that can differ from what it said before, in every combination: to a server that gets entries and to one
// that doesn't, that has all there was or lacks some, after a minute and after an absence. What an honest server can say is no alarm, and anything
// else is. What it says of its clock and of how long it keeps entries from now on makes no difference.
func TestEveryStatement(t *testing.T) {
	const day, place, oldest = 24 * time.Hour, 10, 3
	now, kept := time.Now(), 30*day
	var ends, others [32]string
	var texts [32]string
	for number := 1; number < len(texts); number++ {
		_, before := trail.Parse(ends[number-1])
		texts[number] = must[string](t)((trail.Entry{Number: int64(number), Before: before, ID: "x", Time: now}).Text())
		ends[number], others[number] = trail.End(int64(number), trail.Hash(texts[number])), trail.End(int64(number), trail.Hash("another"))
	}
	hash := func(end string) string { _, hash := trail.Parse(end); return hash }
	message := func(s trail.Statement, texts ...string) (trail.Message, error) {
		return trail.ReadMessage(strings.Join(append([]string{string(must[[]byte](t)(json.Marshal(s))), "signature"}, texts...), "\n"))
	}
	honest, alarms := 0, 0
	var marked time.Duration // ago
	try := func(had int, away, age time.Duration, s trail.Statement, sent []string, copies bool) {
		m, err := message(s, sent...)
		if err != nil {
			if s.First <= s.Last {
				t.Fatalf("%+v: %v", s, err)
			}
			return
		}
		at := followed{place: ends[place], heard: now.Add(-away).UnixMilli(), newest: now.Add(-age).UnixMilli()}
		before, err := message(trail.Statement{First: oldest, Last: int64(had), Keep: int64(kept.Seconds()), End: ends[place]})
		check(t, err, nil)
		at.said = before.Signed + "\n" + before.Signature

		// Whether an honest server can say this. Entries go once they're old enough, by whatever tells most of the newest that's gone.
		first, last := int(s.First), int(s.Last)
		written := marked
		if first > place {
			written = min(written, age)
		}
		if first-1 > had {
			written = min(written, away)
		}
		can := first >= oldest && last >= had && (first == oldest || written >= kept-time.Hour)
		if first <= place+1 {
			can = can && s.Hash == hash(ends[place])
		} else {
			can = can && s.Hash == ""
		}
		if len(sent) == 0 {
			can = can && (s.End == ends[last] || last > place && s.End == others[last]) // which nothing shows yet
		} else {
			end, _ := trail.Parse(s.End)
			can = can && int(end) <= last && slices.Equal(sent, texts[max(place+1, first):end+1]) && s.End == ends[end]
		}
		can = can && !s.Wrong
		want := map[bool]string{true: "none", false: "an alarm"}[can]
		reasons := at.judge(m, now.Add(-marked).UnixMilli(), now.UnixMilli())
		alarm := slices.ContainsFunc(reasons, func(r string) bool { return r != Expired && r != KeepsLess })
		if alarm == can || can && slices.Contains(reasons, Expired) != (first > place+1) || slices.Contains(reasons, KeepsLess) != (s.Keep < before.Keep) {
			t.Errorf("it had up to %d, %v ago, the newest from %v ago, a mark from %v ago, copies: %v. %+v with %d entries: got %q, not %s", had, away, age, marked, copies, s, len(sent), reasons, want)
		}
		if can {
			honest++
		} else {
			alarms++
		}
	}
	for i := range 4 {
		copies := i < 2
		marked = []time.Duration{40 * day, 25 * day}[i%2]
		for _, had := range []int{place, 20} {
			for _, away := range []time.Duration{time.Minute, 25 * day, kept - time.Hour/2} {
				for _, age := range []time.Duration{away, 40 * day} {
					if !copies && (had > place || age > away) {
						continue // it never lacks any that there were
					}
					for _, first := range []int{0, 2, 3, 8, 11, 12, 20, 21, 25} {
						for _, last := range []int{0, 9, 10, 15, 20, 26} {
							for _, at := range []string{hash(ends[place]), hash(others[place]), ""} {
								for _, keep := range []time.Duration{day, 2 * kept} {
									s := trail.Statement{First: int64(first), Last: int64(last), Hash: at, Has: place, Keep: int64(keep.Seconds()), Time: now.Add(-keep)}
									for _, wrong := range []bool{false, true} {
										s.Wrong = wrong
										for _, end := range []string{ends[last], others[last], ends[9], ends[max(last-1, 1)], ends[last+1]} {
											if s.End = end; end == "" {
												s.End = trail.End(0, "")
											}
											try(had, away, age, s, nil, copies)
										}
										from := max(place+1, first)
										if !copies || wrong || last <= from+1 {
											continue
										}
										all := texts[from : last+1]
										s.End = ends[last+1] // which is more than it says that there are
										try(had, away, age, s, texts[from:last+2], copies)
										for _, sent := range [][]string{all, all[1:], all[:len(all)-1], append([]string{all[0]}, all[2:]...), append([]string{texts[from-1]}, all...)} {
											s.End = ends[last]
											try(had, away, age, s, sent, copies)
											s.End = ends[last-1]
											try(had, away, age, s, sent, copies)
											s.End = others[last]
											try(had, away, age, s, sent, copies)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if t.Logf("%d that an honest server can say, and %d that none can", honest, alarms); honest < 500 || alarms < 10_000 {
		t.Error("that's too few")
	}
}

// TestAlarmsAreNamed has the reason for each way of going wrong, also if there are several, and after the first message of all.
func TestAlarmsAreNamed(t *testing.T) {
	f := &follower{open(t), false, year}
	say := func(has int64, hash string, first, last int64, end string, wrong bool) string {
		t.Helper()
		text := string(must[[]byte](t)(json.Marshal(trail.Statement{Has: has, Hash: hash, First: first, Last: last, End: end, Wrong: wrong, Keep: 86400})))
		_, reasons, _, err := f.Follow(t.Context(), "one", must[trail.Message](t)(trail.ReadMessage(text+"\nsignature")), plenty, year, patience)
		check(t, err, nil)
		return strings.Join(reasons, " ")
	}
	a, b := trail.Hash("a"), trail.Hash("b")
	for i, one := range []struct {
		got, want string
	}{
		{say(0, "", 1, 5, trail.End(5, a), false), ""},
		{say(5, a, 1, 4, trail.End(4, b), false), "went_back"}, // D1: with the right hash
		{say(4, b, 1, 4, trail.End(4, a), false), "rewritten"},
		{say(4, "", 9, 9, trail.End(9, a), true), "missing broken"},
		{say(9, a, 9, 9, trail.End(9, a), true), ""}, // known since that
		{say(9, a, 2, 9, trail.End(9, a), true), "went_back"},
		{say(9, a, 9, 12, trail.End(3, a), true), "went_back missing broken"},
		{say(3, a, 9, 12, trail.End(12, a), true), ""},
	} {
		if one.got != one.want {
			t.Errorf("message %d: got %q, not %q", i, one.got, one.want)
		}
	}
	// That it's broken is said again each day, since more may be wrong by then.
	f.later(t, 48*time.Hour)
	if got := say(12, "", 20, 20, trail.End(20, a), true); got != "broken expired" {
		t.Errorf("got %q", got)
	}
	if got := say(20, a, 20, 20, trail.End(20, a), true); got != "" {
		t.Errorf("the same day: got %q", got)
	}
	f.later(t, 24*time.Hour)
	if got := say(20, a, 20, 20, trail.End(20, a), true); got != "broken" {
		t.Errorf("a day later: got %q", got)
	}
	// No server can be told to keep less than a day.
	run(t, f.db, "UPDATE followed SET said = replace(said, '86400', '1')")
	f.later(t, time.Hour)
	if got := say(20, "", 30, 30, trail.End(30, a), false); got != "missing" {
		t.Errorf("it says that it keeps nothing: got %q", got)
	}
}

// TestEntriesStopComing has a server no longer send its entries. While it's replaced, one process may do so and the other not.
func TestEntriesStopComing(t *testing.T) {
	f, s, ctx := &follower{open(t), true, year}, open(t), t.Context()
	hear := func(trusted bool) string {
		t.Helper()
		must[int](t)(s.Record(ctx, happened(1, 0), 100))
		f.trusted = trusted
		_, reasons, _, err := f.Follow(ctx, "one", f.ask(t, s), plenty, year, patience)
		check(t, err, nil)
		return strings.Join(reasons, " ")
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
	// That what's missing may have expired doesn't hide it.
	hear(true)
	must[int](t)(s.Record(ctx, happened(3, 0), 100))
	run(t, s.db, "DELETE FROM trail WHERE number < (SELECT max(number) FROM trail)")
	f.later(t, 2*year)
	if got := hear(false); got != "expired withheld" {
		t.Errorf("after an absence: got %q", got)
	}
}

// TestDisputedIsKept has two servers' trails change over and over. What each signed before and after the first times stays for as long as an entry.
func TestDisputedIsKept(t *testing.T) {
	both(t, func(t *testing.T, f *follower) {
		ctx := t.Context()
		s := open(t)
		must[int](t)(s.Record(ctx, happened(3, 0), 100))
		f.hear(t, s)
		disputed := func() []string {
			t.Helper()
			return must[[]string](t)(f.Disputed(ctx, "one"))
		}
		if got := disputed(); len(got) > 0 {
			t.Fatalf("nothing was changed, and it keeps %q", got)
		}
		signed, err := follows(ctx, f.db, "one")
		check(t, err, nil)
		rewrite(t, s, 2, "signed_on")
		f.hear(t, s)
		first := disputed()
		if len(first) != 2 || first[0] != signed.said || !strings.Contains(first[1], `"last":2`) || !strings.HasSuffix(first[1], "\nsignature") {
			t.Fatalf("it keeps %q", first)
		}
		for i := range 2 * maxDisputed {
			rewrite(t, s, 2, fmt.Sprint(i))
			f.hear(t, s)
		}
		if got := disputed(); len(got) != 2*maxDisputed || !slices.Equal(got[:2], first) {
			t.Errorf("it keeps %d", len(got))
		}
		if got := must[[]string](t)(f.Disputed(ctx, "two")); len(got) > 0 {
			t.Errorf("of another one it has %q", got)
		}
		check(t, f.Forget(ctx, time.Now().Add(-time.Hour)), nil)
		if len(disputed()) == 0 {
			t.Error("it's gone too soon")
		}
		check(t, f.Forget(ctx, time.Now().Add(time.Hour)), nil)
		if got := disputed(); len(got) > 0 {
			t.Errorf("%d stay for good", len(got))
		}
	})
}

// TestCopiesAreBounded has a server send all that it can. It gets its own room, and nobody else's, and changes nothing that's there.
func TestCopiesAreBounded(t *testing.T) {
	s, ctx := open(t), t.Context()
	must[int](t)(s.Record(ctx, happened(3, 0), 100))
	own := must[trailEnds](t)(span(ctx, s.db))
	follow := func(peer string, m trail.Message, keep time.Duration) bool {
		t.Helper()
		_, _, full, err := s.Follow(ctx, peer, m, 5000, keep, patience)
		check(t, err, nil)
		return full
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
			full := follow("one", f.ask(t, hostile), year)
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
	ahead := open(t)
	must[int](t)(ahead.Record(ctx, happened(3, -48*time.Hour), 100))
	follow("four", f.asks(t, ahead, 0), year)
	check(t, s.Forget(ctx, time.Now().Add(time.Minute)), nil)
	if _, count := size("four"); count != 0 {
		t.Error("they stay longer if they say that they're from tomorrow")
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
