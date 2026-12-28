package trail

import (
	"cmp"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// What may be listed, so that nobody can fill the trail or the memory. What's beyond is counted. Only an entry that has something new is listed,
// and what's new in a way that whoever sends it can make up has a limit of its own, which nothing else needs.
const (
	// perPerson is how many different things in all their sessions are listed for one person a day. One session can't use that up, since it has
	// so many only with hundreds of apps.
	perPerson = 1000
	// perEvent is how many networks, and how many details that anyone can make up, are listed for each person and event a day.
	perEvent = 50
	// perStranger is how many there may be of each event an hour that nobody had to prove anything for, together.
	perStranger = 30
	// most bounds the memory: so many are remembered, and may wait to be written. What can be made up gets half of that.
	most = 20_000
	// batch is how many are written at once, since a sign-in waits while the database is written.
	batch = 1000
)

// Log takes entries without ever waiting, and gives them to whoever writes them. If the same happens again, or too much does, one entry says
// later how often.
type Log struct {
	// Server is what every entry calls this one.
	Server string

	mu      sync.Mutex
	waiting []Entry
	missed  int
	// seen is what was listed lately, by what it has in common with its repeats. listed counts it by whose limit it's in.
	seen    map[Entry]*repeat
	listed  map[string]int
	crowded bool
}

// repeat is how often something happened again after it was listed as id, and until when that's counted.
type repeat struct {
	id, limit          string
	times              int
	until, first, last time.Time
}

// stranger reports whether whoever caused it had proved nothing, so that anyone can do it again and again.
func (e *Entry) stranger() bool {
	named := e.Event == "machine_refused" || e.Event == "sign_in_failed" && e.Reason != "blocked"
	return e.Client != "" && e.Session == "" && (e.Person == "" || named)
}

// who returns who did it: the person it's about, unless another account did.
func (e *Entry) who() string {
	if e.By != "" && e.App == "" && e.By != "idle" {
		return e.By
	}
	return e.Person
}

// network returns what whoever has an address can't easily leave. For IPv6 that's the first 48 bits, since many are given all the rest.
func network(address string) string {
	if a, err := netip.ParseAddr(address); err == nil && a.Is6() && !a.Is4In6() {
		return netip.PrefixFrom(a.WithZone(""), 48).Masked().String()
	}
	return address
}

// limit is how many entries may be listed for having a new key, and how many may be remembered by then.
type limit struct {
	key        Entry
	name       string
	most, room int
}

// limits returns what may be new about an entry, from the most to the least that it has in common with its repeats, and for how long that's
// remembered.
func (l *Log) limits(e Entry) ([]limit, time.Duration) {
	at := e.Time.Truncate(time.Hour)
	e.ID, e.Cause, e.Time = "", "", time.Time{}
	if e.stranger() {
		listed := perStranger
		if l.crowded {
			listed = 0
		}
		return []limit{{e, e.Event, listed, most / 2}, {Entry{Event: e.Event}, "", most, most}}, time.Hour
	}
	who := e.who()
	// What exists, whoever sends it. There's only so much of that.
	known := e
	known.Request, known.Redirect, known.Client, known.Agent, known.Change, known.Was, known.Is = "", "", "", "", "", "", ""
	if e.Unknown {
		known.Person, known.App, known.Target = "", "", ""
	}
	switch e.Event {
	case "sign_in_failed":
		known.Passkey = ""
	case "change_asked": // for a new passkey
		known.Target = ""
	}
	session := known
	if session.Target = ""; who != e.Person {
		session.Person = ""
	}
	known.Session, known.Device, known.SID = "", "", ""
	place := Entry{Event: e.Event, Person: session.Person, By: e.By, Session: e.Session, Client: network(e.Client)}
	if e.Event != "token_used" && e.Event != "token_renewed" { // apps do that all day long, for everyone
		e.Time = at
	}
	return []limit{
		{e, e.Event + " " + who, perEvent, most / 2},
		{session, "sessions of " + who, perPerson, most},
		{place, e.Event + " at " + who, perEvent, most / 2},
		{known, "", most, most},
	}, 24 * time.Hour
}

// Add takes an entry, and returns the ID of the one that says it, or nothing if there's no room.
func (l *Log) Add(e Entry) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen, l.listed = map[Entry]*repeat{}, map[string]int{}
	}
	var again *repeat
	listed := false
	limits, lasts := l.limits(e)
	for _, in := range limits {
		if known := l.seen[in.key]; known != nil {
			if again = cmp.Or(again, known); listed && known.times == 0 {
				known.until = time.Now().Add(lasts) // or what goes on would be listed again once a day for each of these
			}
		} else if l.listed[in.name] < in.most && len(l.seen) < in.room {
			l.seen[in.key] = &repeat{id: e.ID, limit: in.name, until: time.Now().Add(lasts)}
			l.listed[in.name]++
			listed = true
		}
	}
	switch {
	case listed:
		l.put(e)
		return e.ID
	case again == nil:
		l.missed++
		return ""
	}
	if again.times++; again.times == 1 {
		again.first = e.Time
	}
	again.last = e.Time
	return again.id
}

// put has an entry wait to be written. If there's no room, all that it stands for counts as missed.
func (l *Log) put(e Entry) {
	if len(l.waiting) >= most {
		l.missed += max(e.Times, 1)
		return
	}
	l.waiting = append(l.waiting, e)
}

// Crowded says whether the trail is so full that what strangers do is only counted from now on.
func (l *Log) Crowded(crowded bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.crowded = crowded
}

// Take returns the oldest of what waits to be written, or all of it if this is the last time. That has how often the rest happened if it's due:
// after its time, or once the session is closed. What there's no room for is still counted, and comes next time.
func (l *Log) Take(last bool) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, closed := time.Now(), map[string]bool{}
	for _, e := range l.waiting {
		if e.Event == "session_closed" {
			closed[e.Session] = true
		}
	}
	for e, r := range l.seen {
		due := last || !now.Before(r.until)
		if r.times > 0 && (due || closed[e.Session]) {
			if !last && len(l.waiting) >= most {
				continue
			}
			said := e
			said.Cause, said.Time, said.Times, said.First, said.Last = r.id, r.last, r.times, r.first, r.last
			l.waiting = append(l.waiting, said)
			r.times = 0
		}
		if due { // and not before, or signing out would make room for more
			delete(l.seen, e)
			if l.listed[r.limit]--; l.listed[r.limit] == 0 {
				delete(l.listed, r.limit)
			}
		}
	}
	slices.SortStableFunc(l.waiting, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	count := len(l.waiting)
	if !last {
		count = min(count, batch)
	}
	taken := slices.Clone(l.waiting[:count])
	if l.waiting = l.waiting[count:]; len(l.waiting) == 0 {
		l.waiting = nil
	}
	if l.missed > 0 {
		taken = append(taken, Entry{Event: Missed, Time: now.UTC().Truncate(time.Millisecond), Times: l.missed})
	}
	for i := range taken {
		taken[i].ID, taken[i].Server = cmp.Or(taken[i].ID, rand.Text()), l.Server
	}
	l.missed = 0
	return taken
}

// Return takes back what couldn't be written, for the next time. What there's no room for counts as missed.
func (l *Log) Return(entries []Entry, keep bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	later := l.waiting
	l.waiting = nil
	for _, e := range append(entries, later...) {
		if keep && e.Event != Missed {
			l.put(e)
		} else {
			l.missed += max(e.Times, 1)
		}
	}
}
