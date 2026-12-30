package trail

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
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
	const flood = 5000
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
		e.Device, e.App, e.SID, e.Target, e.Request, e.Redirect, e.Was, e.Is = "d1", "notes", "x1", "t1", rand.Text(), rand.Text(), rand.Text(), rand.Text()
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
		"person":      func(e *Entry) { e.Person, e.By, e.App = "3", "2", "" },
		"passkey":     func(e *Entry) { e.Passkey = "p2" },
		"other event": func(e *Entry) { e.Event = "session_ended" },
	} {
		var l Log
		has := func(want Entry) bool {
			return slices.ContainsFunc(l.Take(false), func(e Entry) bool { e.Server = ""; return e == want })
		}
		for i := range 1000 {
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
	for i := range 2000 {
		for _, event := range []string{"sign_in_failed", "change_asked", "app_refused"} {
			e := next(event)
			e.Client, e.Unknown = fmt.Sprintf("2001:db8:%x::1", i), true
			switch event {
			case "sign_in_failed":
				e.Passkey = rand.Text()
			case "change_asked":
				e.App, e.Person, e.By, e.Change = "", rand.Text(), "2", rand.Text()
			case "app_refused":
				e.App = rand.Text()
			}
			l.Add(e)
		}
		l.Add(at("sign_in_failed", rand.Text(), "", rand.Text())) // and a stranger
	}
	for range 2 { // the second is only new in its details
		if e := next("app_opened"); l.Add(e) != e.ID {
			t.Error("what's made up hides what an app was opened with")
		}
	}
	known := next("change_asked")
	if known.App, known.Person, known.By, known.Change = "", "3", "2", "c"; l.Add(known) != known.ID {
		t.Error("people who are made up hide one who isn't")
	}

	// With a passkey they can sign in as often as they like. Even that doesn't hide an app.
	for range 2000 {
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
	for i := range 3 * sessions { // each signs in, opens an app that gets a token, and signs out
		session, listed := rand.Text(), 0
		for _, event := range []string{"signed_in", "app_opened", "token_issued", "session_ended", "session_closed"} {
			if _, is := add(event, func(e *Entry) {
				if e.Session, e.Target = session, ""; event == "token_issued" {
					e.By = e.App
				}
			}); is {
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

// causes is who can cause each event, as trail.md says. The server's tests hold what they see against it.
var causes = func() map[string]string {
	text, err := os.ReadFile("../../docs/trail.md")
	if err != nil {
		panic(err)
	}
	all := map[string]string{}
	_, events, _ := strings.Cut(string(text), "\n## Events\n")
	for _, row := range regexp.MustCompile("(?m)^\\| (`[a-z_`, ]+) \\|.*\\| ([a-z, ]+) \\|$").FindAllStringSubmatch(events, -1) {
		for _, event := range strings.Split(strings.ReplaceAll(row[1], "`", ""), ", ") {
			all[event] = strings.ReplaceAll(row[2], ",", "")
		}
	}
	return all
}()

// by returns the events that someone can cause, such as "session", or an app or server with a name of its own: "app 1". "app 1 alone" is what that
// one does about nobody.
func by(who string) (events []string) {
	for event, all := range causes {
		if strings.HasSuffix(who, "alone") && event != "app_request_refused" && event != "proof_replayed" {
			continue
		}
		if slices.Contains(strings.Fields(all), strings.Fields(who)[0]) {
			events = append(events, event)
		}
	}
	slices.Sort(events)
	return events
}

// caused returns an entry about a person as the server makes it if someone causes it, the same each time but for its ID.
func caused(who, event, person string) Entry {
	e := at(event, person, "s", "same")
	e.ID = rand.Text()
	switch strings.Fields(who)[0] {
	case "session", "passkey":
		e.App = "0"
	case "admin":
		e.By = "idle" // which is an ID like any other
	case "app":
		e.App, e.By, e.SID = who, who, "sid"
	case "copy": // of what such an app has, or a machine's
		e.App = strings.Replace(who, "copy", "app", 1)
		if e.By, e.Reason = e.App, "proof_wrong_key"; event == "machine_refused" {
			e.Person, e.Session, e.App, e.By, e.Secret, e.Reason = "3", "", "", "", "secret", "assertion_replayed"
		}
	case "machine":
		e.Person, e.Session, e.App, e.Secret = "3", "", "0", "secret"
	case "server":
		e.Session, e.Peer = "", who
		switch event {
		case "line_used":
			e.Change = "change"
		case "person_blocked", "passkey_removed", "session_ended":
		default:
			e.Person = ""
		}
	case "line":
		e.Session, e.Change = "", "change"
	case "link":
		e.Session, e.Purpose = "", "invite"
	case "stranger":
		e.Person, e.Session = map[string]string{"machine_refused": "3"}[event], "" // whose name they give
	}
	if strings.HasSuffix(who, "alone") && e.By != "" { // about nobody, such as a token that has ended
		e.Person, e.Session, e.SID = "", "", ""
	}
	return e
}

// ways is how an entry can be new in what someone can have as much of as they like.
var ways = []struct {
	name   string
	change func(e *Entry, i int)
}{
	{"request", func(e *Entry, _ int) { e.Request = rand.Text() }},
	{"network", func(e *Entry, i int) { e.Client = fmt.Sprintf("2001:db8:%x::1", i) }},
	{"browser", func(e *Entry, _ int) { e.Agent = rand.Text() + strings.Repeat("x", 170) }},
	{"session", func(e *Entry, _ int) { e.Session = rand.Text() }},
}

// TestEveryoneUsesUpOnlyTheirOwn goes over every event, and everyone who can cause it. Each does all that they can, in ever new ways. Whatever anyone
// else causes then is listed whole, and so is the first thing about it that's new in any way.
func TestEveryoneUsesUpOnlyTheirOwn(t *testing.T) {
	for file, names := range map[string]string{"../telemetry/telemetry.go": ` Event += "([a-z_]+)"`, "entry.go": `= "([a-z_]+)"\n`} {
		text, err := os.ReadFile(file)
		found := regexp.MustCompile(names).FindAllStringSubmatch(string(text), -1)
		if err != nil || len(found) < 4 {
			t.Fatalf("%d events in %s: %v", len(found), file, err)
		}
		for _, name := range found {
			if causes[name[1]] == "" {
				t.Errorf("nothing says who causes %s", name[1])
			}
		}
	}
	// Whoever has the passkey is the person of the session too, so those two share.
	everyone := []string{"session", "passkey", "admin", "app 1", "app 2", "app 3 alone", "copy 1", "copy 3 alone", "machine", "server 1", "server 2", "line", "link", "stranger"}
	for _, flooder := range everyone {
		var flooded Log
		most := sessions
		for _, event := range by(flooder) {
			most += 3*made + 1
			for _, way := range ways {
				count := 2 * made
				if way.name == "session" {
					count = sessions
				}
				for i := range count {
					if e := caused(flooder, event, "1"); way.name != "session" || e.Session != "" {
						way.change(&e, i)
						flooded.Add(e)
					}
				}
			}
		}
		listed := 0
		for more := flooded.Take(false); len(more) > 0; more = flooded.Take(false) {
			listed += len(more)
		}
		if listed > most {
			t.Errorf("%d entries by %s, not %d", listed, flooder, most)
		}
		for _, who := range everyone {
			if who == flooder || strings.Contains("session passkey", who) && strings.Contains("session passkey", flooder) {
				continue
			}
			for _, event := range by(who) { // each as if it were the only one
				first, l := caused(who, event, "1"), Log{rooms: map[string]*room{}}
				for name, r := range flooded.rooms {
					l.rooms[name] = &room{seen: maps.Clone(r.seen), listed: maps.Clone(r.listed)}
				}
				if l.Add(first) != first.ID {
					t.Errorf("%s hides that %s caused %s", flooder, who, event)
				}
				for _, way := range ways {
					e := caused(who, event, "1")
					if way.change(&e, 1e6); (way.name != "session" || first.Session != "") && l.Add(e) != e.ID {
						t.Errorf("%s hides a new %s where %s caused %s", flooder, way.name, who, event)
					}
				}
			}
		}
	}
}

// What was approved for one account shows whole, however often a line is brought again.
func TestApprovedShows(t *testing.T) {
	var l Log
	for change := range 2 * made {
		for again := range 40 {
			for _, event := range []string{"line_used", "account_saved"} {
				e := caused("line", event, "1")
				if e.Change = fmt.Sprint(change); again == 0 {
					e.Was, e.Is = "name: \"A\"", "name: \"B\""
				}
				e.Client, e.Agent = fmt.Sprintf("2001:db8:%x::1", again), rand.Text()
				if l.Add(e) != e.ID && again == 0 {
					t.Fatalf("%s of change %d is only counted", event, change)
				}
			}
		}
	}
	if listed := len(l.Take(false)); listed > 2*2*2*made+3*few+fewSessions {
		t.Errorf("%d entries", listed)
	}
}

// A server tells this one of ever more blocks and changes, of the same person and with the change's own name. After a few they're only counted, and what is
// done here, or learned from another one, is listed all the same.
func TestLearnedIsBounded(t *testing.T) {
	var l Log
	listed := 0
	for i := range 10 * made {
		for _, event := range []string{"person_blocked", "line_used"} {
			e := caused("server 1", event, "1")
			e.Change = fmt.Sprint(i)
			if l.Add(e) == e.ID {
				listed++
			}
		}
	}
	if listed < 2 || listed > few+2 {
		t.Errorf("%d are listed", listed)
	}
	for _, who := range []string{"line", "server 2"} {
		if e := caused(who, "line_used", "1"); l.Add(e) != e.ID {
			t.Errorf("what's by a %s is only counted", who)
		}
	}
	if e := caused("admin", "person_blocked", "1"); l.Add(e) != e.ID {
		t.Error("a block that's made here is only counted")
	}
}

// Whoever has a session or the passkey can also have each app that they open do all that it can, and what a copy of its tokens can. That's five
// apps here.
var (
	apps      = []string{"0", "1", "2", "3", "4"}
	bySession = []string{"session", "app 0", "app 1", "app 2", "app 3", "app 4", "copy 0", "copy 1", "copy 2", "copy 3", "copy 4"}
	byPasskey = append([]string{"passkey"}, bySession...)
)

// listed returns what a constant of that type, or of any, may be in a file.
func listed(file, kind string) (all []string) {
	text, err := os.ReadFile("../" + file)
	if err != nil {
		panic(err)
	}
	for _, one := range regexp.MustCompile(`(?m)^\t\w+ +`+kind+` *= "([a-z_-]+)"`).FindAllStringSubmatch(string(text), -1) {
		all = append(all, one[1])
	}
	if len(all) < 5 {
		panic(file + " has only " + fmt.Sprint(all))
	}
	return all
}

// Every reason and purpose that there is, by who can cause it.
var (
	confirmed      = listed("web/portal.go", "")
	passkeyReasons = append(listed("passkey/passkey.go", ""), "another_account")
	machineReasons = append(listed("provider/machine.go", ""), "assertion_replayed")
	// provenReasons are what an app that proved itself is refused for, or whoever has a token of its.
	provenReasons = slices.DeleteFunc(listed("provider/usage.go", "reason"), func(reason string) bool {
		return slices.Contains([]string{
			"wrong_credentials", "two_methods", "assertion_malformed", "assertion_wrong_key", "assertion_claims", "assertion_time", "assertion_replayed",
			"repeated_parameter", "not_pushed", "pushed_request_ended", // which are strangers'
			"proof_replayed", // which has an event of its own
			"no_pkce",        // which is about nobody
		}, reason)
	})
)

// kinds is what an event can be about, or be refused for, if that exists, by who causes it. Anything else can be made up.
var kinds = map[string]struct{ apps, purposes, reasons []string }{
	"session passkey_asked":       {purposes: confirmed},
	"session sign_in_failed":      {purposes: confirmed, reasons: passkeyReasons},
	"session app_opened":          {apps: apps},
	"session app_refused":         {apps: apps},
	"session portal_refused":      {purposes: []string{"history", "people/block", "changes/suggest", "changes/cancel", "changes/request", "invites/new", "sessions/end", "devices/end"}},
	"passkey signed_in":           {apps: append(apps, "")},
	"passkey sign_in_failed":      {apps: append(apps, ""), reasons: []string{"blocked"}},
	"admin change_asked":          {purposes: []string{"set-account", "remove-account", "unblock", "invite"}},
	"admin change_canceled":       {purposes: []string{"set-account", "remove-account", "unblock"}},
	"admin person_blocked":        {purposes: []string{"block"}},
	"admin session_ended":         {purposes: []string{"end-session", "end-device"}},
	"app token_used":              {apps: apps},
	"app app_request_refused":     {reasons: provenReasons},
	"copy app_request_refused":    {reasons: provenReasons},
	"server line_used":            {purposes: []string{"set-account", "remove-account", "add-passkey", "start-over", "unblock", "baseline"}},
	"machine app_opened":          {apps: apps},
	"machine app_refused":         {apps: apps},
	"machine app_request_refused": {apps: apps, reasons: provenReasons},
	"machine machine_refused":     {reasons: machineReasons},
}

// flood does all that some can to be listed, and each thing twice so that it's repeated too. First it's new in one way at a time, since it's listed
// once for all of them, and then it's each thing that exists. An admin does all that they can to so many accounts.
func flood(l *Log, person string, accounts int, all ...string) {
	passkey := slices.Contains(all, "passkey")
	for _, who := range all {
		kind, _, _ := strings.Cut(who, " ")
		for _, event := range by(who) {
			if kind == "copy" && event == "machine_refused" || kind == "admin" && !passkey && slices.Contains([]string{"person_blocked", "session_ended"}, event) {
				continue
			}
			add := func(count int, change func(e *Entry, i int)) {
				for i := range count {
					e := caused(who, event, person)
					if kind == "admin" {
						e.Person, e.By = "a0", person
					}
					e.Redirect = strings.Repeat("x", 170)
					change(&e, i)
					l.Add(e)
					e.ID = rand.Text()
					l.Add(e)
				}
			}
			for _, way := range ways[:3] {
				add(made, way.change)
			}
			about := kinds[kind+" "+event]
			for _, app := range append(about.apps, "") {
				for _, purpose := range append(about.purposes, "") {
					for _, reason := range append(about.reasons, "") {
						if app == "" && about.apps != nil && event != "signed_in" || purpose == "" && about.purposes != nil || reason == "" && about.reasons != nil ||
							kind == "admin" && purpose == "invite" && !passkey {
							continue
						}
						exists := func(e *Entry, i int) {
							if e.Purpose, e.Reason = purpose, reason; about.apps != nil || kind == "session" {
								e.App = app
							}
							if kind == "admin" {
								e.Person = fmt.Sprint("a", i)
							}
							if reason == "blocked" {
								e.Session = ""
							}
						}
						add(map[bool]int{true: accounts, false: 1}[kind == "admin"], exists)
						if event == "signed_in" {
							add(1, func(e *Entry, i int) { exists(e, i); e.New, e.Portal = true, app == "" })
						}
						if all[0] == who && kind == "app" { // who can't make sessions, but each person has two devices
							add(1, func(e *Entry, i int) { exists(e, i); e.Session = "s2" })
						}
					}
				}
			}
			switch {
			case event == "portal_used":
				add(accounts, func(e *Entry, i int) { e.App, e.Purpose, e.Target = "", "history", fmt.Sprint("a", i) })
			case event == "signed_in": // with real sessions, each of which they end
				add(sessions, ways[3].change)
				add(sessions, func(e *Entry, _ int) { e.Event, e.Target = "session_ended", rand.Text() })
			case event == "token_issued" && passkey: // in each of those
				add(fewSessions, ways[3].change)
			}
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
	const days, warm = 5, 3 // after which each day is like the one before
	aDay := func(accounts int, all ...string) (listed int) {
		synctest.Test(t, func(t *testing.T) {
			var l Log
			every := 24
			if all[0] == "stranger" {
				every = 1
			}
			for hour := 0; hour < days*24; hour += every {
				if hour == warm*24 {
					listed = 0
				}
				for more := l.Take(false); len(more) > 0; more = l.Take(false) { // first, so that all of it is new again
					listed += len(more)
				}
				flood(&l, "1", accounts, all...)
				time.Sleep(time.Duration(every) * time.Hour)
			}
		})
		return listed / (days - warm)
	}
	const room = 500_000
	hundreds := func(count int) string {
		return strings.TrimPrefix(fmt.Sprintf("%d,%d00", (count+99)/1000, (count+99)/100%10), "0,")
	}
	session, passkey, stranger, machine := aDay(0, bySession...), aDay(0, byPasskey...), aDay(0, "stranger"), aDay(0, "machine")
	app, alone := aDay(0, "app 0", "copy 0"), aDay(0, "app 0 alone", "copy 0 alone")
	// admins returns that for an admin's, by how many accounts there are.
	admins := func(all ...string) func(accounts int) int {
		none, hundred := aDay(0, all...), aDay(100, all...)
		return func(accounts int) int { return none + (hundred-none)*accounts/100 }
	}
	admin, adminPasskey := admins(append([]string{"admin"}, bySession...)...), admins(append([]string{"admin"}, byPasskey...)...)
	account := admin(1) - admin(0)
	t.Logf("a day: %d with a session, %d with a passkey, %d with a machine's key, %d of strangers, %d by an app for each person and %d for none", session, passkey, machine, stranger, app, alone)
	t.Logf("an admin's with 100 accounts: %d with a session, %d with a passkey", admin(100), adminPasskey(100))
	says(t, "trail.md", "| A stolen session | %d days, with %s a day |", room/session, hundreds(session))
	says(t, "trail.md", "| A passkey | %d days, with %s a day |", room/passkey, hundreds(passkey))
	says(t, "trail.md", "| A machine's secret or key | %d days, with %s a day |", room/machine, hundreds(machine))
	says(t, "trail.md", "| Strangers | %d days for the first half", room/2/stranger)
	says(t, "trail.md", "can't use the passkey | %d days with 100 accounts, %d with 300 |", room/admin(100), room/admin(300))
	says(t, "trail.md", "| An admin's passkey | %d days with 100 accounts, %d with 300 |", room/adminPasskey(100), room/adminPasskey(300))
	says(t, "trail.md", "| %d days with 100 people, %d with 300 |", room/(100*app+alone), room/(300*app+alone))
	says(t, "trail.md", "about %d entries a day for each account", account)
	says(t, "trail.md", "about %d for each person", app)
	says(t, "goals.md", "in %d days with a passkey, in %d with an admin's if there are 100 accounts, and in %d with an app that 100 people use", room/passkey, room/adminPasskey(100), room/(100*app+alone))
	for _, who := range []string{"line", "link", "server 1"} {
		if one := aDay(0, who); one > app {
			t.Errorf("%s adds %d a day for each person, and an app only %d", who, one, app)
		}
	}
	says(t, "trail.md", "| %d a day. ", sessions)
	says(t, "trail.md", "an admin's, about %d accounts", sessions/(1+2*3))
	says(t, "trail.md", "%d a day for each event", made)
	says(t, "trail.md", "| %d times that day |", few)
	says(t, "trail.md", "| %d sessions that day |", fewSessions)
	says(t, "trail.md", "%d in place of %d, and %d in place of %d", few, made, fewSessions, sessions)
	const alert = 1000
	says(t, "trail.md", "grows by %s a day more than a week before", hundreds(alert))
	says(t, "deployment.md", "`delta(symbolon_trail_entries[1d]) - delta(symbolon_trail_entries[1d] offset 1w) > %d`", alert)
	for name, listed := range map[string]int{"a session": session, "a passkey": passkey, "strangers": stranger, "an app that 100 people use": 100 * app} {
		if listed < alert*5/4 {
			t.Errorf("%s adds only %d a day, which raises no alert", name, listed)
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

// A year has room for as many people as trail.md says, and a machine takes as much of it.
func TestYearHasRoom(t *testing.T) {
	const days, warm = 28, 7
	aDay := func(make func(n, slot int) []Entry) (entries int) {
		synctest.Test(t, func(t *testing.T) {
			var l Log
			for n := range days {
				if n == warm {
					entries = 0
				}
				for slot := range 24 * 12 {
					for _, e := range make(n, slot) {
						l.Add(e)
					}
					entries += len(l.Take(false))
					time.Sleep(5 * time.Minute)
				}
			}
		})
		return entries / (days - warm)
	}
	machine := aDay(func(_, slot int) []Entry {
		if slot%12 > 0 {
			return nil
		}
		used := caused("app 1", "token_used", "3")
		used.Session, used.SID = "", ""
		return []Entry{caused("machine", "app_opened", ""), used}
	})
	says(t, "trail.md", "every hour makes %d,000 a year", (machine*365+500)/1000)
	person := aDay(func(n, slot int) []Entry { return day("1", n, slot) })
	says(t, "trail.md", "enough for about %d people", 500_000/365/person/5*5)
	says(t, "trail.md", "makes about %d entries a day", (person+5)/10*10)
}

// Whatever two accounts and strangers do, all at once, also while nothing can be written, and with 300 others there, what a person does is listed
// exactly as if they were alone. That's three days, with a cookie that's copied on the last.
func TestRoomsAreApart(t *testing.T) {
	did := func(others bool) (all []string) {
		synctest.Test(t, func(t *testing.T) {
			var l Log
			for n := range 3 {
				for slot := range 24 * 12 {
					if others && slot == 0 {
						for who := range 2 {
							flood(&l, fmt.Sprint("x", who), 0, byPasskey...)
						}
						flood(&l, "", 0, "stranger")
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
				flood(l, "1", 0, byPasskey...)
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
