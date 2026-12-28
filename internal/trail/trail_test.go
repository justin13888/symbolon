package trail

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// chained returns so many entries as they'd be stored.
func chained(t *testing.T, count int) (texts []string) {
	t.Helper()
	before := ""
	for i := range count {
		raw, err := json.Marshal(Entry{Number: int64(i + 1), Before: before, ID: fmt.Sprint("id", i), Event: "signed_in", Person: "1"})
		if err != nil {
			t.Fatal(err)
		}
		texts, before = append(texts, string(raw)), Hash(string(raw))
	}
	return texts
}

// checked returns what's wrong with the entries, if the trail must end there.
func checked(texts []string, end string) (wrong []string) {
	var c Check
	for _, text := range texts {
		if _, bad := c.Next(text); bad != "" {
			wrong = append(wrong, bad)
		}
	}
	return append(wrong, c.Finish(end)...)
}

func TestTamperingShows(t *testing.T) {
	const count = 6
	end := End(count, Hash(chained(t, count)[count-1]))
	if wrong := checked(chained(t, count), end); len(wrong) > 0 {
		t.Fatalf("nothing was changed: %q", wrong)
	}
	if wrong := checked(nil, ""); len(wrong) > 0 {
		t.Errorf("a new trail: %q", wrong)
	}
	// What a later version adds to an entry counts too, and doesn't keep this one from checking it.
	if later := []string{`{"number":1,"before":"","id":"a","event":"new","more":{"what":1}}`}; len(checked(later, End(1, Hash(later[0])))) > 0 {
		t.Error("an entry of a later version")
	}
	for name, change := range map[string]func([]string) []string{
		"one changed":        func(all []string) []string { all[2] = strings.Replace(all[2], `"1"`, `"2"`, 1); return all },
		"the first changed":  func(all []string) []string { all[0] = strings.Replace(all[0], `"1"`, `"2"`, 1); return all },
		"the last changed":   func(all []string) []string { all[5] = strings.Replace(all[5], `"1"`, `"2"`, 1); return all },
		"one removed":        func(all []string) []string { return slices.Delete(all, 2, 3) },
		"the first removed":  func(all []string) []string { return all[1:] },
		"the last removed":   func(all []string) []string { return all[:5] },
		"all removed":        func([]string) []string { return nil },
		"one there twice":    func(all []string) []string { return slices.Insert(all, 2, all[2]) },
		"two swapped":        func(all []string) []string { all[2], all[3] = all[3], all[2]; return all },
		"one put in between": func(all []string) []string { return slices.Insert(all, 2, strings.Replace(all[1], `"id1"`, `"x"`, 1)) },
		"one put in, renumbered": func(all []string) []string {
			all[2] = strings.Replace(all[2], `"number":3`, `"number":4`, 1)
			return all
		},
		"one that isn't one": func(all []string) []string { all[3] = "{"; return all },
		"one added":          func(all []string) []string { return append(all, `{"number":7,"before":"`+Hash(all[5])+`"}`) },
	} {
		if wrong := checked(change(chained(t, count)), end); len(wrong) == 0 {
			t.Errorf("%s doesn't show", name)
		}
	}
}

// What a stranger's browser calls itself can't turn around or hide what a terminal shows, and is still there in full.
func TestTextIsPlain(t *testing.T) {
	agent := "a\u202eb\u2066c\u009b2Jd\x7fe\u200bf\x1b[2Jg\n\"\\é😀"
	text, err := Entry{Agent: agent}.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte(text) {
		if b < ' ' || b > '~' {
			t.Errorf("it has a %#x: %s", b, text)
		}
	}
	var c Check
	if got, bad := c.Next(text); bad != "" || got.Agent != agent {
		t.Errorf("%q, and %q", got.Agent, bad)
	}
}

// Those that expired are missing from the start, but only up to where an entry says so.
func TestExpiredIsNotMissing(t *testing.T) {
	all := chained(t, 5)
	gone := End(2, Hash(all[1]))
	raw, _ := json.Marshal(Entry{Number: 6, Before: Hash(all[4]), Event: Shortened, Target: gone})
	all = append(all, string(raw))
	end := End(6, Hash(string(raw)))
	if wrong := checked(all[2:], end); len(wrong) > 0 {
		t.Errorf("two expired: %q", wrong)
	}
	for _, more := range []int{1, 3, 5} {
		if wrong := checked(all[more:], end); len(wrong) == 0 {
			t.Errorf("%d are missing, and nothing says so", more)
		}
	}
}

// at returns an entry as something would make it now.
func at(event, person, session, agent string) Entry {
	return Entry{ID: event + agent, Time: time.Now(), Event: event, Person: person, Session: session, Client: "192.0.2.1", Agent: agent}
}

// TestFloodIsCounted has a stranger and then a member do the same thing in ever new ways. Each stays within a bound, nothing goes uncounted,
// and what others do in the meantime is still listed. What's beyond the bound is listed once.
func TestFloodIsCounted(t *testing.T) {
	const flood = 50_000
	for name, one := range map[string]struct {
		make func(i int) Entry
		most int
	}{
		"strangers":         {func(i int) Entry { return at("sign_in_failed", "", "", fmt.Sprint(i)) }, perStranger + 1},
		"naming people":     {func(i int) Entry { return at("sign_in_failed", fmt.Sprint(i), "", "") }, perStranger + 1},
		"naming machines":   {func(i int) Entry { return at("machine_refused", fmt.Sprint(i), "", "") }, perStranger + 1},
		"someone's session": {func(i int) Entry { return at("app_opened", "2", "s", fmt.Sprint(i)) }, perPerson + 1},
		"ever new sessions": {func(i int) Entry { return at("signed_in", "2", fmt.Sprint(i), "") }, perPerson + perPlace + 1},
		"ever new people": {func(i int) Entry {
			e := at("change_asked", fmt.Sprint(i), "s", "")
			e.By = "2"
			return e
		}, perPerson + perPlace + 1},
		"the same every time": {func(int) Entry { return at("token_used", "2", "s", "same") }, 1},
	} {
		var l Log
		total := 0
		for i := range flood {
			l.Add(one.make(i))
		}
		blocked := at("sign_in_failed", "3", "", "")
		blocked.Reason = "blocked"
		l.Add(blocked)
		l.Add(at("signed_in", "1", "s", ""))
		listed := l.Take(false)
		if len(listed) != one.most+2 {
			t.Errorf("%s: %d entries, not %d", name, len(listed), one.most+2)
		}
		for _, e := range append(listed, l.Take(true)...) {
			total += max(e.Times, 1)
		}
		if total != flood+2 {
			t.Errorf("%s: %d of %d are counted", name, total, flood+2)
		}
		if left := l.Take(true); len(left) > 0 {
			t.Errorf("%s: %d entries come twice", name, len(left))
		}
		if len(l.seen) > 0 {
			t.Errorf("%s: %d are remembered for good", name, len(l.seen))
		}
	}
}

// Repeats go to the entry that they repeat, with when they were.
func TestRepeatsNameTheFirst(t *testing.T) {
	var l Log
	first := at("token_used", "1", "s", "a")
	id := l.Add(first)
	for range 3 {
		if got := l.Add(at("token_used", "1", "s", "a")); got != id {
			t.Fatalf("got %q, not %q", got, id)
		}
	}
	l.Add(at("token_used", "1", "s", "b")) // from elsewhere, so it's listed
	if got := l.Take(false); len(got) != 2 {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	got := l.Take(true)
	if len(got) != 1 || got[0].Times != 3 || got[0].Cause != id || got[0].ID == id || got[0].First.Before(first.Time) || got[0].Last.Before(got[0].First) {
		t.Errorf("got %+v", got)
	}
}

// Someone with a stolen session does one thing again and again, so that what they do next is only counted. Whatever is new in that is listed all
// the same, whole, whether it's another app, session, device, address or target.
func TestFloodHidesNothingNew(t *testing.T) {
	next := func(event string) Entry {
		e := at(event, "2", "s1", rand.Text())
		e.Device, e.App, e.SID, e.Target, e.Request, e.Redirect, e.Change, e.Was, e.Is = "d1", "notes", "x1", "t1", rand.Text(), rand.Text(), rand.Text(), rand.Text(), rand.Text()
		e.ID = e.Request
		return e
	}
	for name, change := range map[string]func(*Entry){
		"app":         func(e *Entry) { e.App, e.SID = "ledger", "x2" },
		"session":     func(e *Entry) { e.Session, e.SID = "s2", "x2" },
		"device":      func(e *Entry) { e.Device = "d2" },
		"address":     func(e *Entry) { e.Client = "192.0.2.2" },
		"network":     func(e *Entry) { e.Client = "2001:db8:2::1" },
		"target":      func(e *Entry) { e.Target = "t2" },
		"person":      func(e *Entry) { e.Person, e.By = "3", "2" },
		"passkey":     func(e *Entry) { e.Passkey = "p2" },
		"other event": func(e *Entry) { e.Event = "session_ended" },
	} {
		var l Log
		has := func(want Entry) bool {
			return slices.ContainsFunc(l.Take(false), func(e Entry) bool { e.Server = ""; return e == want })
		}
		for i := range 5000 {
			e := next("app_opened")
			if name == "network" { // most have as many addresses as they like in their own
				e.Client = fmt.Sprintf("2001:db8:1:%x::%x", i, i)
			}
			l.Add(e)
		}
		if same := next("app_opened"); name != "network" && (l.Add(same) == same.ID || has(same)) {
			t.Errorf("%s: the flood is still listed", name)
		}
		e := next("app_opened")
		change(&e)
		if id := l.Add(e); id != e.ID || !has(e) {
			t.Errorf("a new %s isn't listed", name)
		}
		if again := l.Add(e); again != e.ID {
			t.Errorf("a new %s again goes to %q", name, again)
		}
		if more := l.Take(true); !slices.ContainsFunc(more, func(s Entry) bool {
			return s.Cause == e.ID && s.Times == 1 && s.App == e.App && s.Session == e.Session && s.Device == e.Device && s.Target == e.Target
		}) {
			t.Errorf("a new %s again isn't counted: %+v", name, more)
		}
	}

	// With a passkey they can sign in as often as they like. Even that doesn't hide an app.
	var l Log
	for range 20_000 {
		e := next("app_opened")
		e.Session, e.Device = rand.Text(), rand.Text()
		l.Add(e)
	}
	e := next("app_opened")
	if e.App = "ledger"; l.Add(e) != e.ID {
		t.Error("ever new sessions hide an app")
	}
	if other := at("signed_in", "3", "s3", ""); l.Add(other) != other.ID {
		t.Error("they hide what others do")
	}
}

// Apps ask about tokens all day, so that's counted for a day. When someone ends the session after a theft, its last use is there at once.
func TestTokensAreCountedForADay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Log
		for _, session := range []string{"stolen", "other"} {
			l.Add(at("token_used", "1", session, ""))
			l.Add(at("app_opened", "1", session, ""))
		}
		l.Take(false)
		for range 5 * 60 {
			time.Sleep(time.Minute)
			l.Add(at("token_used", "1", "stolen", ""))
			l.Add(at("token_used", "1", "other", ""))
		}
		used := time.Now()
		if got := l.Take(false); len(got) != 0 {
			t.Errorf("got %+v", got)
		}
		time.Sleep(time.Minute)
		l.Add(at("session_closed", "1", "stolen", ""))
		got := l.Take(false)
		if len(got) != 2 || got[0].Event != "token_used" || got[0].Session != "stolen" || got[0].Times != 300 || !got[0].Last.Equal(used) || !got[0].First.Before(used) {
			t.Errorf("got %+v", got)
		}
		time.Sleep(19 * time.Hour)
		if got = l.Take(false); len(got) != 1 || got[0].Session != "other" || got[0].Times != 300 || !got[0].Last.Equal(used) {
			t.Errorf("got %+v", got)
		}
	})
}

// A year has room for as many people as trail.md says: with two devices, on each of which five apps are opened in the morning, and renew and ask
// every five minutes until evening.
func TestYearHasRoom(t *testing.T) {
	const days = 28
	entries := 0
	synctest.Test(t, func(t *testing.T) {
		var l Log
		for day := range days {
			for minute := range 24 * 60 / 5 {
				for device := range 2 {
					session := fmt.Sprint(day, "-", device)
					if minute == 0 {
						l.Add(at("passkey_asked", "", "", fmt.Sprint(device)))
						l.Add(at("signed_in", "1", session, ""))
					}
					for app := range 5 {
						events := []string{"token_renewed", "token_used"}
						if minute == 0 {
							events = []string{"app_opened", "token_issued", "token_used"}
						} else if minute > 12*60/5 {
							events = nil
						}
						for _, event := range events {
							e := at(event, "1", session, "")
							e.App = fmt.Sprint(app)
							l.Add(e)
						}
					}
				}
				entries += len(l.Take(false))
				time.Sleep(5 * time.Minute)
			}
		}
	})
	people := 500_000 * days / 365 / entries
	if text, err := os.ReadFile("../../docs/trail.md"); err != nil || !strings.Contains(string(text), fmt.Sprintf("enough for about %d people", people/5*5)) {
		t.Errorf("trail.md doesn't say %d people, who make %d entries in %d days each: %v", people, entries, days, err)
	}
}

// Once the trail is half full, only the first of what strangers do is listed, and people's as before.
func TestCrowdedTrailCountsStrangers(t *testing.T) {
	var l Log
	l.Crowded(true)
	for i := range 100 {
		l.Add(at("sign_in_failed", "", "", fmt.Sprint(i)))
	}
	l.Add(at("signed_in", "1", "s", ""))
	l.Add(Entry{Event: "server_started"})
	if got := l.Take(false); len(got) != 3 {
		t.Errorf("%d entries: %+v", len(got), got)
	}
	if got := l.Take(true); len(got) != 1 || got[0].Times != 99 {
		t.Errorf("got %+v", got)
	}
}

// However much is repeated, all of it is counted.
func TestMissedCountsAll(t *testing.T) {
	var l Log
	const most = 3000
	total := 0
	written := func(entries []Entry) {
		if len(entries) > maxWaiting {
			t.Errorf("%d at once", len(entries))
		}
		for _, e := range entries {
			if total += max(e.Times, 1); e.Event == Missed {
				t.Errorf("%d were missed", e.Times)
			}
		}
	}
	synctest.Test(t, func(t *testing.T) {
		for range 7 { // more is repeated than may wait at once, but that alone loses nothing
			for i := range most {
				l.Add(at("app_opened", fmt.Sprint(i), "s", ""))
				if i%500 == 0 {
					written(l.Take(false))
				}
			}
		}
		time.Sleep(time.Hour)
		for range most / maxWaiting {
			written(l.Take(false))
		}
		if total != 7*most {
			t.Errorf("%d of %d are there", total, 7*most)
		}
		// Those that can't be written count for as many as they stand for.
		for range 4 {
			l.Add(at("app_opened", "1", "s", ""))
		}
		l.Return(l.Take(true), false)
		if got := l.Take(false); len(got) != 1 || got[0].Event != Missed || got[0].Times != 4 {
			t.Errorf("got %+v", got)
		}
	})
}

// If nothing can be written, memory has a bound, and an entry says how many were lost.
func TestMemoryIsBounded(t *testing.T) {
	var l Log
	const people = maxSeen * 2
	for i := range people {
		l.Add(at("signed_in", fmt.Sprint(i), "s", ""))
	}
	for range 3 {
		if len(l.waiting) != maxWaiting || len(l.seen) != maxSeen {
			t.Fatalf("%d wait, and %d are remembered", len(l.waiting), len(l.seen))
		}
		l.Return(l.Take(false), true)
	}
	got := l.Take(false)
	if last := got[len(got)-1]; last.Event != Missed || last.Times+maxWaiting != people {
		t.Errorf("got %+v", last)
	}
	l.Return(got, false)
	if got := l.Take(false); len(got) != 1 || got[0].Times != people {
		t.Errorf("after losing all: %+v", got)
	}
}
