package store

import (
	"errors"
	"fmt"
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

// wrong returns the entries, and what a check finds wrong with them.
func wrong(t *testing.T, s *Store) (all []trail.Entry, wrong []string) {
	t.Helper()
	var c trail.Check
	end, err := s.Trail(t.Context(), func(text string) error {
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
	must[int](t)(s.Record(ctx, happened(60, 48*time.Hour), 100))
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

func TestTrailExpires(t *testing.T) {
	s, ctx := open(t), t.Context()
	keep := time.Now().Add(-100 * hour)
	check(t, s.Shorten(ctx, "", keep), nil)
	must[int](t)(s.Record(ctx, happened(3, 120*hour), 100))
	check(t, s.Shorten(ctx, "", keep), nil)
	if got := len(whole(t, s)); got != 3 { // not a day over yet
		t.Fatalf("%d entries", got)
	}
	run(t, s.db, "DELETE FROM trail; DELETE FROM meta WHERE key = 'trail'")
	must[int](t)(s.Record(ctx, happened(3, 130*hour), 100))
	must[int](t)(s.Record(ctx, happened(2, 110*hour), 100))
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
}

// What a version without a trail does shows, and what this one does isn't taken for that. The statements are those of 0.6 and 0.7.0-rc.1.
func TestOlderVersionIsNoted(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a", "b", "c")
	session, _ := signIn(t, s, "1", "a")
	check(t, s.Trust(ctx, testkit.LineKey().Public(), testkit.RPID), nil) // as each start does
	if got := must[[]trail.Entry](t)(s.Noted(ctx)); len(got) > 0 {
		t.Fatalf("this version is taken for an older one: %+v", got)
	}

	run(t, s.db, `INSERT INTO sessions (id, browser, portal, person, passkey, agent, created, used, reusable, expires, request)
		SELECT 'old', x'00', 0, '1', id, 'agent', created, created, 9999999999999, 9999999999999, '' FROM passkeys WHERE id = CAST('b' AS BLOB)`)
	run(t, s.db, `INSERT INTO grants (id, session, person, app, scopes, created, expires) VALUES ('g', '`+session+`', '1', 'notes', '', 1, 9999999999999)`)
	run(t, s.db, "INSERT INTO meta (key, value) VALUES ('written', 'x') ON CONFLICT (key) DO UPDATE SET value = 'x'")
	got := must[[]trail.Entry](t)(s.Noted(ctx))
	if len(got) != 3 || got[0].Event != "signed_in" || got[0].Session != "old" || got[0].Passkey != PasskeyHash([]byte("b")) ||
		got[1].Event != "app_opened" || got[1].Session != session || got[1].SID != SID(session, "notes") || got[2].Event != trail.OlderVersion {
		t.Fatalf("got %+v", got)
	}
	for _, e := range got {
		if !e.Older || e.ID == "" || time.Since(e.Time) > time.Minute || time.Since(e.Time) < -time.Minute {
			t.Errorf("got %+v", e)
		}
	}
	if again := must[[]trail.Entry](t)(s.Noted(ctx)); len(again) > 0 {
		t.Errorf("they come twice: %+v", again)
	}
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
		"another server": func(s *Store, session string) error { return s.EndSessions(t.Context(), []string{session}) },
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

// A version that never reads what was noted, after going back, can't fill the disk with it. That more is missing shows, and sessions still end.
func TestNotedIsBounded(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a")
	session, _ := signIn(t, s, "1", "a")
	run(t, s.db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000) INSERT INTO noted (text) SELECT '{\"event\":\"older_version\",\"time\":\"2026-10-01T00:00:00.000Z\"}' FROM n")
	check(t, s.EndSession(t.Context(), "1", session), nil)
	if left := must[[]Session](t)(s.Sessions(t.Context())); len(left) > 0 {
		t.Errorf("a session goes on: %+v", left)
	}
	got := must[[]trail.Entry](t)(s.Noted(t.Context()))
	if len(got) != 501 || got[500].Event != trail.Missed || !got[500].Older {
		t.Errorf("%d entries, up to %+v", len(got), got[len(got)-1])
	}
	all := 500
	for {
		more := must[[]trail.Entry](t)(s.Noted(t.Context()))
		if len(more) == 0 {
			break
		}
		if all += len(more); len(more) > 500 {
			t.Fatalf("%d at once", len(more))
		}
	}
	if all != 10_000 {
		t.Errorf("%d in all", all)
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
