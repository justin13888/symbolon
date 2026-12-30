package store

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
)

// happened returns entries for as many events, so long ago.
func happened(count int, ago time.Duration) (all []trail.Entry) {
	for i := range count {
		all = append(all, trail.Entry{ID: fmt.Sprint(i), Time: time.Now().Add(-ago), Event: "signed_in", Person: "1"})
	}
	return all
}

// wrote has a server write entries, and then pretends that it did so long ago.
func wrote(t *testing.T, s *Store, count int, ago time.Duration, limit int64) {
	t.Helper()
	must[int](t)(s.Record(t.Context(), happened(count, ago), limit))
	run(t, s.db, fmt.Sprintf("DROP TRIGGER IF EXISTS trail_stays; UPDATE trail SET time = time - %d WHERE number > (SELECT max(number) FROM trail) - %d", ago.Milliseconds(), count))
}

// wrong returns the entries, and what a check finds wrong with them.
func wrong(t *testing.T, s *Store) (all []trail.Entry, wrong []string) {
	t.Helper()
	var c trail.Check
	end, _, err := s.Trail(t.Context(), "", func(text string) error {
		e, bad := c.Next(text)
		if all = append(all, e); bad != "" {
			wrong = append(wrong, bad)
		}
		return nil
	})
	check(t, err, nil)
	return all, append(wrong, c.Finish(end)...)
}

// whole is wrong for a trail that nobody touched.
func whole(t *testing.T, s *Store) []trail.Entry {
	t.Helper()
	all, bad := wrong(t, s)
	if len(bad) > 0 {
		t.Fatalf("nothing was changed: %q", bad)
	}
	return all
}

// What someone does to the database shows, also once more was added. That the table refuses a change only stops a mistake.
func TestTrailShowsTampering(t *testing.T) {
	for name, change := range map[string]string{
		"changed":          "DROP TRIGGER trail_stays; UPDATE trail SET text = replace(text, 'signed_in', 'signed_on') WHERE number = 3",
		"the last changed": "DROP TRIGGER trail_stays; UPDATE trail SET text = replace(text, 'signed_in', 'signed_on') WHERE number = 5",
		"removed":          "DELETE FROM trail WHERE number = 3",
		"the first gone":   "DELETE FROM trail WHERE number < 3",
		"the last gone":    "DELETE FROM trail WHERE number > 3",
		"all gone":         "DELETE FROM trail",
		"put in between":   "DELETE FROM trail WHERE number = 3; INSERT INTO trail SELECT 3, time, replace(text, '\"number\":2', '\"number\":3') FROM trail WHERE number = 2",
	} {
		s := open(t)
		took, err := s.Record(t.Context(), happened(5, 0), 100)
		if check(t, err, nil); took != 5 || len(whole(t, s)) != 5 {
			t.Fatalf("took %d", took)
		}
		if _, err := s.db.ExecContext(t.Context(), "UPDATE trail SET text = '{}'"); err == nil {
			t.Error("the table takes a change")
		}
		run(t, s.db, change)
		for range 2 {
			if _, bad := wrong(t, s); len(bad) == 0 {
				t.Errorf("%s: it doesn't show", name)
			}
			must[int](t)(s.Record(t.Context(), happened(1, 0), 100))
		}
	}
}

// Two servers may share a database during a swap.
func TestTwoWriteOneTrail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	both := []*Store{openAt(t, path), openAt(t, path)}
	var done sync.WaitGroup
	for _, s := range both {
		done.Go(func() {
			for range 50 {
				if _, err := s.Record(t.Context(), happened(2, 0), 1000); err != nil {
					t.Error(err)
				}
			}
		})
	}
	done.Wait()
	if got := len(whole(t, both[0])); got != 200 {
		t.Errorf("%d entries", got)
	}
}

func TestFullTrailSaysSo(t *testing.T) {
	s, ctx := open(t), t.Context()
	wrote(t, s, 60, 48*hour, 100)
	took, err := s.Record(ctx, happened(60, 0), 100)
	check(t, err, ErrTrailFull)
	all := whole(t, s)
	if took != 39 || len(all) != 100 || all[99].Event != trail.Full {
		t.Fatalf("it took %d, so that there are %d, and the last is %+v", took, len(all), all[len(all)-1])
	}
	for range 3 {
		took, err := s.Record(ctx, happened(1, 0), 100)
		if check(t, err, ErrTrailFull); took != 0 {
			t.Error("it took one more")
		}
	}
	// One more place isn't enough to go on: it would be full again at once, and say so again.
	if _, err := s.Record(ctx, happened(1, 0), 101); !errors.Is(err, ErrTrailFull) {
		t.Errorf("got %v", err)
	}
	check(t, s.Shorten(ctx, "", time.Now().Add(-hour)), nil)
	if took := must[int](t)(s.Record(ctx, happened(5, 0), 100)); took != 5 || len(whole(t, s)) != 46 || must[int64](t)(s.TrailSize(ctx)) != 46 {
		t.Errorf("it took %d", took)
	}
}

// Once full, it stays so until a hundredth has expired, however many days that takes, and says so once.
func TestFullTrailWaitsForRoom(t *testing.T) {
	s, ctx := open(t), t.Context()
	const limit, aDay = 1000, 4 // of which each day's shortening takes one
	day := func(n int) time.Time { return time.Now().Add(time.Duration(n-100) * 24 * time.Hour) }
	for n := range 30 {
		wrote(t, s, aDay, time.Since(day(n)), limit)
	}
	_, err := s.Record(ctx, happened(limit, 0), limit)
	check(t, err, ErrTrailFull)
	for n := 1; ; n++ {
		check(t, s.Shorten(ctx, "", day(n).Add(time.Hour)), nil)
		room := limit - must[int64](t)(s.TrailSize(ctx))
		took, err := s.Record(ctx, happened(1, 0), limit)
		if room > limit/100 {
			if check(t, err, nil); took != 1 || n < 3 {
				t.Errorf("on day %d, with room for %d, it took %d", n, room, took)
			}
			break
		}
		if check(t, err, ErrTrailFull); took != 0 {
			t.Fatalf("on day %d, with room for %d, it took %d", n, room, took)
		}
	}
	full := 0
	for _, e := range whole(t, s) {
		if e.Event == trail.Full {
			full++
		}
	}
	if full != 1 {
		t.Errorf("it said %d times that it's full", full)
	}
}

func TestTrailExpires(t *testing.T) {
	s, ctx := open(t), t.Context()
	keep := time.Now().Add(-100 * hour)
	check(t, s.Shorten(ctx, "", keep), nil)
	wrote(t, s, 3, 120*hour, 100)
	check(t, s.Shorten(ctx, "", keep), nil)
	if got := len(whole(t, s)); got != 3 { // not a day over yet
		t.Fatalf("%d entries", got)
	}
	run(t, s.db, "DELETE FROM trail; DELETE FROM meta WHERE key = 'trail'")
	wrote(t, s, 3, 130*hour, 100)
	wrote(t, s, 2, 110*hour, 100)
	must[int](t)(s.Record(ctx, happened(4, 0), 100))
	for range 2 {
		check(t, s.Shorten(ctx, "", keep), nil)
		all := whole(t, s)
		if len(all) != 5 || all[0].Number != 6 || all[4].Event != trail.Shortened {
			t.Fatalf("got %+v", all)
		}
	}
	// Later, nothing else has happened.
	check(t, s.Shorten(ctx, "", time.Now().Add(48*hour)), nil)
	if all := whole(t, s); len(all) != 1 || all[0].Number != 11 {
		t.Errorf("got %+v", all)
	}
	// What was counted for a day, or waited for the disk, has its time from when it's written. Another server may not have seen it yet.
	run(t, s.db, "UPDATE trail SET time = 0")
	must[int](t)(s.Record(ctx, happened(1, 200*hour), 100))
	check(t, s.Shorten(ctx, "", keep), nil)
	if all := whole(t, s); len(all) != 2 || all[0].Number != 12 {
		t.Errorf("what was just written has expired: %+v", all)
	}
}

// That a version without a trail started or changed an account shows, and that one had the database before. What this one does isn't taken for that.
// The statement is that of 0.6 to 0.7.0-rc.2.
func TestOlderVersionIsNoted(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	check(t, s.Trust(ctx, testkit.LineKey().Public(), testkit.RPID), nil) // as each start does
	if got := must[[]trail.Entry](t)(s.Noted(ctx)); len(got) > 0 {
		t.Fatalf("this version is taken for an older one: %+v", got)
	}
	noted := func(when string) {
		t.Helper()
		got := must[[]trail.Entry](t)(s.Noted(ctx))
		if len(got) != 1 || got[0].Event != trail.OlderVersion || got[0].ID == "" || time.Since(got[0].Time).Abs() > time.Minute {
			t.Errorf("%s: %+v", when, got)
		}
		if again := must[[]trail.Entry](t)(s.Noted(ctx)); len(again) > 0 {
			t.Errorf("%s: it comes twice: %+v", when, again)
		}
	}
	run(t, s.db, "INSERT INTO meta (key, value) VALUES ('written', 'x') ON CONFLICT (key) DO UPDATE SET value = 'x'")
	noted("while it runs")

	path := filepath.Join(t.TempDir(), "test.db")
	db := must[*sql.DB](t)(connect(path, "rwc"))
	run(t, db, strings.Join(migrations[:len(migrations)-2], ";")+"; INSERT INTO meta (key, value) VALUES ('written', 'x'); PRAGMA user_version = 14")
	check(t, db.Close(), nil)
	s = openAt(t, path)
	noted("before the upgrade")
}

// However a session ends before its time, the trail has it.
func TestEveryEndIsNoted(t *testing.T) {
	for name, end := range map[string]func(s *Store, session string) error{
		"by itself":       func(s *Store, session string) error { return s.EndSession(t.Context(), "1", session) },
		"passkey removed": func(s *Store, _ string) error { return s.RemovePasskey(t.Context(), "1", []byte("a")) },
		"blocked":         func(s *Store, _ string) error { return s.Block(t.Context(), "1") },
		"account removed": func(s *Store, _ string) error {
			return s.Learn(t.Context(), []facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.RemoveAccount, Who: "1"})}, nil)
		},
		"another server": func(s *Store, session string) error {
			_, err := s.EndSessions(t.Context(), []string{session})
			return err
		},
		"everything": func(s *Store, _ string) error {
			_, err := s.EndEverything(t.Context())
			return err
		},
	} {
		s := openSeeded(t)
		addPasskeys(t, s, "1", "a", "b", "c")
		session, _ := signIn(t, s, "1", "a")
		check(t, end(s, session), nil)
		got := must[[]trail.Entry](t)(s.Noted(t.Context()))
		if len(got) != 1 || got[0].Event != "session_closed" || got[0].Person != "1" || got[0].Session != session || got[0].Passkey != PasskeyHash([]byte("a")) || got[0].Device == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A version that never reads what was noted, after going back, can't fill the disk with it. How much is missing shows, and whose, sessions still
// end, and nobody's are missing for what others do.
func TestNotedIsBounded(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a")
	session, _ := signIn(t, s, "1", "a")
	for _, person := range []string{"'2'", "NULL"} {
		run(t, s.db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200)
			INSERT INTO noted (text) SELECT json_object('event', 'session_closed', 'person', `+person+`) FROM n`)
	}
	check(t, s.EndSession(t.Context(), "1", session), nil)
	if left := must[[]Session](t)(s.Sessions(t.Context())); len(left) > 0 {
		t.Errorf("a session goes on: %+v", left)
	}
	had, missed := map[string]int{}, map[string]int{}
	for {
		all := must[[]trail.Entry](t)(s.Noted(t.Context()))
		if len(all) == 0 {
			break
		}
		if len(all) > 502 {
			t.Fatalf("%d at once", len(all))
		}
		for _, e := range all {
			if e.Event == trail.Missed {
				missed[e.Person] += e.Times
			} else {
				had[e.Person]++
			}
		}
	}
	if fmt.Sprint(had, missed) != "map[:1000 1:1 2:1000] map[:200 2:200]" {
		t.Errorf("there were %v, and %v were missed", had, missed)
	}
}

func TestHistoryIsOnesOwn(t *testing.T) {
	s, ctx := open(t), t.Context()
	must[int](t)(s.Record(ctx, []trail.Entry{
		{ID: "a", Person: "1"}, {ID: "b", Person: "2"}, {ID: "c", Person: "2", By: "1"}, {ID: "d", Person: "4", By: "3", App: "3"}, {ID: "e", Person: "1"},
	}, 100))
	ids := func(person string, before int64, count int) string {
		var all []string
		for _, e := range must[[]trail.Entry](t)(s.History(ctx, person, before, count)) {
			all = append(all, e.ID)
		}
		return strings.Join(all, " ")
	}
	for want, got := range map[string]string{
		"e c a": ids("1", 100, 10), "c b": ids("2", 100, 10), "e d c b a": ids("", 100, 10), "e c": ids("1", 100, 2), "a": ids("1", 3, 10), "": ids("3", 100, 10),
	} {
		if got != want {
			t.Errorf("got %q, not %q", got, want)
		}
	}
}

// A page of someone's history takes no longer if they have a lot, or anyone could keep the database busy by asking for their own.
func TestHistoryIsQuick(t *testing.T) {
	s, ctx := open(t), t.Context()
	run(t, s.db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000) INSERT INTO trail (number, time, text)
		SELECT i, i, json_object('number', i, 'person', CASE i % 3 WHEN 0 THEN '2' ELSE '1' END, 'by', CASE i % 3 WHEN 0 THEN '1' END) FROM n`)
	took := func(person string) time.Duration {
		began := time.Now()
		for range 20 {
			if got := must[[]trail.Entry](t)(s.History(ctx, person, 59_000, 100)); len(got) != 100 || got[0].Number != 58_999 || got[99].Number != 58_900 {
				t.Fatalf("%d entries for %q: %+v", len(got), person, got)
			}
		}
		return time.Since(began)
	}
	everyone, one := took(""), took("1")
	for range 4 { // the machine may have paused
		if one > 10*everyone {
			everyone, one = min(everyone, took("")), min(one, took("1"))
		}
	}
	if one > 10*everyone {
		t.Errorf("one person's takes %s, and everyone's %s", one, everyone)
	}
}

// The room that trail.md and the example of a configuration say the trail takes, with entries that have as much as those of a sign-in.
func TestTrailTakesItsRoom(t *testing.T) {
	const count = 5000
	s := openSeeded(t)
	size := func() (pages int64) {
		t.Helper()
		check(t, s.read.QueryRowContext(t.Context(), "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size").Scan(&pages), nil)
		return pages
	}
	before := size()
	for range count / 1000 {
		var some []trail.Entry
		for range 1000 {
			some = append(some, trail.Entry{
				ID: rand.Text(), Time: time.Now(), Server: "auth.example.com", Event: "app_opened", Person: "1", Session: rand.Text(), Device: rand.Text(), Passkey: "0123456789abcdef",
				App: "notes", SID: SID(rand.Text(), "notes"), Request: rand.Text(), Redirect: "https://notes.example.com/callback", Client: "198.51.100.7",
				Agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
			})
		}
		must[int](t)(s.Record(t.Context(), some, 2*count))
	}
	each := (size() - before) / count
	for file, want := range map[string]string{
		"../../docs/trail.md":       fmt.Sprintf("There may be 500,000, which take about %d MB", (each*500_000/1e6+99)/100*100),
		"../../config.example.toml": fmt.Sprintf("at about %d bytes each", (each+50)/100*100),
	} {
		if text := string(must[[]byte](t)(os.ReadFile(file))); !strings.Contains(text, want) {
			t.Errorf("%s doesn't say %q: %d bytes each", file, want, each)
		}
	}
}
