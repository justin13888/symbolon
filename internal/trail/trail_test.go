package trail

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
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
// and what others do in the meantime is still listed.
func TestFloodIsCounted(t *testing.T) {
	const flood = 50_000
	for name, one := range map[string]struct {
		make func(i int) Entry
		most int
	}{
		"strangers":           {func(i int) Entry { return at("sign_in_failed", "", "", fmt.Sprint(i)) }, perStranger},
		"naming people":       {func(i int) Entry { return at("sign_in_failed", fmt.Sprint(i), "", "") }, perStranger},
		"naming machines":     {func(i int) Entry { return at("machine_refused", fmt.Sprint(i), "", "") }, perStranger},
		"someone's session":   {func(i int) Entry { return at("app_opened", "2", "s", fmt.Sprint(i)) }, perPerson},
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

// Once the trail is half full, a stranger can add no more than one entry of each event an hour, and people as many as before.
func TestCrowdedTrailCountsStrangers(t *testing.T) {
	var l Log
	l.Crowded(true)
	for i := range 100 {
		l.Add(at("sign_in_failed", "", "", fmt.Sprint(i)))
	}
	l.Add(at("signed_in", "1", "s", ""))
	l.Add(Entry{Event: "server_started"})
	if got := l.Take(false); len(got) != 2 {
		t.Errorf("%d entries: %+v", len(got), got)
	}
	if got := l.Take(true); len(got) != 1 || got[0].Times != 100 {
		t.Errorf("got %+v", got)
	}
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
