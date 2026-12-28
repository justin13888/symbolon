package trail

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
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
		"strangers":         {func(i int) Entry { return at("sign_in_failed", "", "", fmt.Sprint(i)) }, made},
		"naming people":     {func(i int) Entry { return at("sign_in_failed", fmt.Sprint(i), "", "") }, made},
		"naming machines":   {func(i int) Entry { return at("machine_refused", fmt.Sprint(i), "", "") }, made},
		"someone's session": {func(i int) Entry { return at("app_opened", "2", "s", fmt.Sprint(i)) }, made},
		"ever new sessions": {func(i int) Entry { return at("signed_in", "2", fmt.Sprint(i), "") }, sessions},
		"ever new networks": {func(i int) Entry {
			e := at("app_opened", "2", "s", "")
			e.Client = fmt.Sprintf("2001:db8:%x::1", i)
			return e
		}, made},
		"making up people": {func(i int) Entry {
			e := at("change_asked", fmt.Sprint(i), "s", "")
			e.By, e.Unknown = "2", true
			return e
		}, made},
		"making up passkeys": {func(i int) Entry {
			e := at("sign_in_failed", "2", "s", "")
			e.Passkey = fmt.Sprint(i)
			return e
		}, made},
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
		var listed []Entry
		for more := l.Take(false); len(more) > 0; more = l.Take(false) {
			listed = append(listed, more...)
		}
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
		if l.Take(true); len(l.rooms) > 0 {
			t.Errorf("%s: something is remembered for good", name)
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
		l.Add(e)
		if more := l.Take(true); !slices.ContainsFunc(more, func(s Entry) bool {
			return s.Times > 0 && s.Event == e.Event && s.App == e.App && s.Session == e.Session && s.Device == e.Device
		}) {
			t.Errorf("a new %s again isn't counted: %+v", name, more)
		}
	}

	// Whatever fails or is made up uses up nothing that what succeeds needs, however often: not even its details.
	var l Log
	for i := range 20_000 {
		for _, event := range []string{"sign_in_failed", "change_asked", "app_refused"} {
			e := next(event)
			e.Client, e.Unknown = fmt.Sprintf("2001:db8:%x::1", i), true
			switch event {
			case "sign_in_failed":
				e.Passkey = rand.Text()
			case "change_asked":
				e.App, e.Person, e.By = "", rand.Text(), "2"
			case "app_refused":
				e.App = rand.Text()
			}
			l.Add(e)
		}
		l.Add(at("sign_in_failed", rand.Text(), "", rand.Text())) // and a stranger
	}
	if e := next("app_opened"); l.Add(e) != e.ID {
		t.Error("what's made up hides what an app was opened with")
	}
	known := next("change_asked")
	if known.App, known.Person, known.By = "", "3", "2"; l.Add(known) != known.ID {
		t.Error("people who are made up hide one who isn't")
	}

	// With a passkey they can sign in as often as they like. Even that doesn't hide an app.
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

// Whoever has a passkey makes as many sessions and devices as they like, and ends each. That uses up neither what exists, nor networks and browsers.
func TestSessionsUseUpNothingElse(t *testing.T) {
	var l Log
	add := func(event string, change func(*Entry)) (Entry, bool) {
		e := at(event, "2", rand.Text(), "same")
		e.ID, e.Device, e.App, e.Passkey, e.Request = rand.Text(), rand.Text(), "notes", "p1", rand.Text()
		change(&e)
		return e, l.Add(e) == e.ID
	}
	needed := 0
	for i := range 3 * sessions { // each signs in, opens an app and signs out
		session, listed := rand.Text(), 0
		for _, event := range []string{"signed_in", "app_opened", "token_issued", "session_ended", "session_closed"} {
			if _, is := add(event, func(e *Entry) { e.Session, e.Target = session, "" }); is {
				listed++
			}
		}
		if listed > 0 {
			needed = i + 1
		}
	}
	says(t, "trail.md", "About %d sign-ins that day", needed)
	says(t, "goals.md", "a passkey with about %d sign-ins", needed)
	for range 3 * sessions {
		for _, event := range []string{"session_ended", "device_renamed", "change_asked"} {
			add(event, func(e *Entry) { e.Target = rand.Text() })
		}
	}
	if _, listed := add("app_opened", func(*Entry) {}); listed {
		t.Error("another session is still listed")
	}
	for name, change := range map[string]func(*Entry){
		"app":     func(e *Entry) { e.App = "ledger" },
		"account": func(e *Entry) { e.Person, e.By, e.App = "3", "2", "" },
		"passkey": func(e *Entry) { e.Passkey = "p2" },
		"network": func(e *Entry) { e.Client = "192.0.2.2" },
		"browser": func(e *Entry) { e.Agent = "another" },
	} {
		for _, event := range []string{"app_opened", "session_ended", "change_asked"} {
			if e, listed := add(event, change); !listed {
				t.Errorf("a new %s isn't: %+v", name, e)
			}
		}
	}
}

// Signing out makes no room for more, or whoever has a passkey could fill the trail by doing it again and again.
func TestEndingSessionsMakesNoRoom(t *testing.T) {
	var l Log
	listed := 0
	for i := range 3 * sessions {
		l.Add(at("signed_in", "1", fmt.Sprint(i), ""))
		l.Add(at("session_closed", "1", fmt.Sprint(i), ""))
		listed += len(l.Take(false))
	}
	if listed > sessions+made {
		t.Errorf("%d entries", listed)
	}
}

// day returns entries for what an ordinary person does in the so-manieth five minutes of a day: on two devices, they open five apps in the
// morning, which renew and ask until evening.
func day(person string, day, slot int) (all []Entry) {
	for device := range 2 {
		session := fmt.Sprint(person, "-", day, "-", device)
		if slot == 0 {
			all = append(all, at("passkey_asked", "", "", fmt.Sprint(device)), at("signed_in", person, session, fmt.Sprint(device)))
		}
		for app := range 5 {
			events := []string{"token_renewed", "token_used"}
			if slot == 0 {
				events = []string{"app_opened", "token_issued", "token_used"}
			} else if slot > 12*12 {
				events = nil
			}
			for _, event := range events {
				e := at(event, person, session, "")
				if e.App = fmt.Sprint(app); event == "app_opened" {
					e.Agent, e.Request = fmt.Sprint(device), rand.Text()
				}
				all = append(all, e)
			}
		}
	}
	return all
}

// What a stolen session, whoever has a passkey, and a stranger can each cause.
var (
	bySession  = strings.Fields("app_opened app_refused portal_used passkey_asked sign_in_failed session_ended change_asked change_canceled app_request_refused token_issued token_renewed token_used token_revoked")
	byPasskey  = append(strings.Fields("signed_in session_closed passkey_added passkey_removed passkey_renamed device_renamed person_blocked code_replayed refresh_reused logout_taken logout_missed"), bySession...)
	byStranger = strings.Fields("passkey_asked sign_in_failed sign_in_canceled app_request_refused machine_refused machine_unknown line_refused line_malformed approver_refused proof_replayed peer_refused internal_error")
)

// flood does all that someone can to be listed, with five apps, and each thing twice so that it's repeated too. It's new in one way at a time,
// since it's listed once for all of them. Without a person, it's a stranger.
func flood(l *Log, events []string, person string) {
	text := strings.Repeat("x", 170)
	for _, event := range events {
		add := func(count int, change func(e *Entry, i int)) {
			for i := range count {
				e := at(event, person, "s", "")
				if e.App = "0"; person == "" {
					e.Session = ""
				}
				e.Redirect = text
				change(&e, i)
				l.Add(e)
				e.ID = rand.Text()
				l.Add(e)
			}
		}
		add(made, func(e *Entry, _ int) { e.Request = rand.Text() })
		if person != "" {
			add(5, func(e *Entry, i int) { e.App = fmt.Sprint(i) })
			add(made, func(e *Entry, i int) { e.Client = fmt.Sprintf("2001:db8:%x::1", i) })
			add(made, func(e *Entry, _ int) { e.Agent = rand.Text() + text })
		}
		if event == "signed_in" { // with real sessions, each of which they end
			add(sessions, func(e *Entry, _ int) { e.Session = rand.Text() })
			add(sessions, func(e *Entry, _ int) { e.Event, e.Target = "session_ended", rand.Text() })
		}
	}
}

// says fails unless a document has the words.
func says(t *testing.T, document, format string, values ...any) {
	t.Helper()
	text, err := os.ReadFile("../../docs/" + document)
	if want := fmt.Sprintf(format, values...); err != nil || !strings.Contains(string(text), want) {
		t.Errorf("%s doesn't say %q: %v", document, want, err)
	}
}

// If someone causes as much as they can every day, it takes as long to fill the trail as the documents say, and the alert is below that.
func TestNobodyFillsItQuickly(t *testing.T) {
	const days, warm = 8, 3 // after which each day is like the one before
	aDay := map[string]int{}
	for name, events := range map[string][]string{"session": bySession, "passkey": byPasskey, "stranger": byStranger} {
		synctest.Test(t, func(t *testing.T) {
			var l Log
			person, every := "1", 24
			if name == "stranger" {
				person, every = "", 1
			}
			listed := 0
			for hour := 0; hour < days*24; hour += every {
				if hour == warm*24 {
					listed = 0
				}
				for more := l.Take(false); len(more) > 0; more = l.Take(false) { // first, so that all of it is new again
					listed += len(more)
				}
				flood(&l, events, person)
				time.Sleep(time.Duration(every) * time.Hour)
			}
			aDay[name] = listed / (days - warm)
		})
	}
	const room = 500_000
	hundreds := func(count int) string { return fmt.Sprintf("%d,%d00", (count+99)/1000, (count+99)/100%10) }
	says(t, "trail.md", "With a stolen session that takes %d days, with a passkey %d", room/aDay["session"], room/aDay["passkey"])
	says(t, "trail.md", "Strangers take %d for the first half", room/2/aDay["stranger"])
	says(t, "trail.md", "at most %s entries a day with a stolen session, and %s with a passkey", hundreds(aDay["session"]), hundreds(aDay["passkey"]))
	says(t, "goals.md", "in %d days with a passkey", room/aDay["passkey"])
	says(t, "trail.md", "%d a day. One session", sessions)
	says(t, "trail.md", "%d a day for each event", made)
	const alert = 1000
	says(t, "trail.md", "grows by %s a day more than a week before", hundreds(alert))
	says(t, "deployment.md", "`delta(symbolon_trail_entries[1d]) - delta(symbolon_trail_entries[1d] offset 1w) > %d`", alert)
	for name, listed := range aDay {
		if listed < alert*5/4 {
			t.Errorf("a %s adds only %d a day, which raises no alert", name, listed)
		}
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

// A year has room for as many people as trail.md says.
func TestYearHasRoom(t *testing.T) {
	const days, warm = 28, 7
	entries := 0
	synctest.Test(t, func(t *testing.T) {
		var l Log
		for n := range days {
			if n == warm {
				entries = 0
			}
			for slot := range 24 * 12 {
				for _, e := range day("1", n, slot) {
					l.Add(e)
				}
				entries += len(l.Take(false))
				time.Sleep(5 * time.Minute)
			}
		}
	})
	aDay := entries / (days - warm)
	says(t, "trail.md", "enough for about %d people", 500_000/365/aDay/5*5)
	says(t, "trail.md", "makes about %d entries a day", (aDay+5)/10*10)
}

// Whatever ten accounts and strangers do, all at once, also while nothing can be written, and with 300 others there, what a person does is listed
// exactly as if they were alone. That's three days, with a cookie that's copied on the last.
func TestRoomsAreApart(t *testing.T) {
	did := func(others bool) (all []string) {
		synctest.Test(t, func(t *testing.T) {
			var l Log
			for n := range 3 {
				for slot := range 24 * 12 {
					if others && slot == 0 {
						for who := range 10 {
							flood(&l, byPasskey, fmt.Sprint("x", who))
						}
						flood(&l, byStranger, "")
					}
					for who := range 300 {
						if others && slot%48 == 0 {
							for _, e := range day(fmt.Sprint("y", who), n, slot) {
								l.Add(e)
							}
						}
					}
					for _, e := range day("1", n, slot) {
						l.Add(e)
					}
					if n == 2 && slot == 20 {
						copied := at("portal_used", "1", "1-2-0", "thief")
						copied.Client = "203.0.113.9"
						l.Add(copied)
					}
					taken := l.Take(false)
					if slot%50 == 0 { // as if the disk failed
						l.Return(taken, true)
						taken = nil
					}
					for _, e := range taken {
						if e.Person == "1" {
							all = append(all, fmt.Sprint(e.Time.UnixMilli(), e.Event, e.App, e.Session, e.Client, e.Agent, e.Times))
						}
					}
					time.Sleep(5 * time.Minute)
				}
			}
			for _, e := range l.Take(true) {
				if e.Person == "1" {
					all = append(all, fmt.Sprint(e.Time.UnixMilli(), e.Event, e.App, e.Session, e.Client, e.Agent, e.Times))
				}
				if e.Event == Missed {
					t.Errorf("%d were missed", e.Times)
				}
			}
		})
		slices.Sort(all)
		return all
	}
	alone, among := did(false), did(true)
	if !slices.Equal(alone, among) {
		t.Errorf("%d entries, and %d among others", len(alone), len(among))
	}
	if !slices.ContainsFunc(among, func(e string) bool { return strings.Contains(e, "203.0.113.9") }) {
		t.Error("the copied cookie doesn't show")
	}
}

// Once the trail is half full, only the first of what strangers do is listed, and people's as before.
func TestCrowdedTrailCountsStrangers(t *testing.T) {
	var l Log
	l.Crowded.Store(true)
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
	const people = 3000
	total := 0
	written := func(entries []Entry) {
		if len(entries) > batch {
			t.Errorf("%d at once", len(entries))
		}
		for _, e := range entries {
			if total += max(e.Times, 1); e.Event == Missed {
				t.Errorf("%d were missed", e.Times)
			}
		}
	}
	synctest.Test(t, func(t *testing.T) {
		for range 7 { // more is repeated than is written at once, but that alone loses nothing
			for i := range people {
				l.Add(at("app_opened", fmt.Sprint(i), "s", ""))
				if i%500 == 0 {
					written(l.Take(false))
				}
			}
		}
		time.Sleep(24 * time.Hour)
		for range people / batch {
			written(l.Take(false))
		}
		if total != 7*people {
			t.Errorf("%d of %d are there", total, 7*people)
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

// held returns how much memory in KiB what a log keeps takes, once do has filled it.
func held(do func(l *Log)) int64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var l Log
	do(&l)
	runtime.GC()
	runtime.ReadMemStats(&after)
	defer runtime.KeepAlive(&l)
	return (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 10
}

// Each account takes no more memory than trail.md says, also if nothing can be written for days while someone does all that they can.
func TestMemoryIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const people = 50
		ordinary := held(func(l *Log) {
			for slot := range 24 * 12 {
				for person := range people {
					for _, e := range day(fmt.Sprint(person), 1, slot) {
						l.Add(e)
					}
				}
				l.Take(false)
			}
		}) / people
		waiting := 0
		most := held(func(l *Log) {
			for n := range 6 {
				flood(l, byPasskey, "1")
				l.Return(l.Take(false), true)
				time.Sleep(24 * time.Hour)
				if now := len(l.rooms["1"].waiting); n > 0 && now != waiting {
					t.Errorf("%d wait after day %d, and %d a day before", now, n, waiting)
				} else {
					waiting = now
				}
			}
		})
		t.Logf("%d KiB for each of %d people, and %d KiB for one who floods", ordinary, people, most)
		if ordinary > 40 || most > 4<<10 || most < 2<<10 {
			t.Error("trail.md says something else")
		}
		says(t, "trail.md", "about %d KiB of memory for each person, and up to %d MiB for one who does all they can", 40, 4)
	})
}
