package trail

import (
	"cmp"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// What may be listed, so that nobody can fill the trail or the memory. What's beyond is counted.
const (
	// perPerson is how many different entries of each event one person may cause within an hour: as many as they can have sessions.
	perPerson = 100
	// perPlace is how many more there may be that differ in what whoever is signed in can't make up, such as the session, device, address or
	// target. It's far more than someone with a stolen session has of those, and so few that one person's events can't use up maxSeen.
	perPlace = 400
	// perStranger is how many there may be of each event that nobody had to prove anything for, together.
	perStranger = 30
	// maxSeen and maxWaiting bound the memory.
	maxSeen    = 10_000
	maxWaiting = 1000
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

// repeat is how often something happened again after it was listed as id. since is when it was, or when an entry last said how often.
type repeat struct {
	id, limit          string
	times              int
	since, first, last time.Time
}

// every is how long repeats are counted before an entry says how often. Apps ask about tokens all day long, for everyone.
func every(event string) time.Duration {
	if event == "token_used" || event == "token_renewed" {
		return 24 * time.Hour
	}
	return time.Hour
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

// limit is how many entries may be listed that differ in what key has.
type limit struct {
	key  Entry
	name string
	most int
}

// limits returns those for an entry, the first of which with room lists it. Each has less in its key than the one before, and the last has
// so little that it needs no limit: nobody can use up what would list the first use of an app.
func (l *Log) limits(e Entry) []limit {
	who := e.who()
	e.ID, e.Cause, e.Time = "", "", time.Time{}
	if e.stranger() {
		most := perStranger
		if l.crowded {
			most = 0
		}
		return []limit{{e, e.Event, most}, {Entry{Event: e.Event}, "", maxSeen}}
	}
	place := e
	place.Request, place.Redirect, place.Agent, place.Change, place.Was, place.Is, place.Client = "", "", "", "", "", "", network(e.Client)
	least := Entry{Event: e.Event, By: e.By, App: e.App, Purpose: e.Purpose, Reason: e.Reason}
	if who == e.Person {
		least.Person = who
	}
	return []limit{{e, e.Event + " " + who, perPerson}, {place, e.Event + " at " + who, perPlace}, {least, "", maxSeen}}
}

// Add takes an entry, and returns the ID of the one that says it, or nothing if there's no room.
func (l *Log) Add(e Entry) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen, l.listed = map[Entry]*repeat{}, map[string]int{}
	}
	for _, in := range l.limits(e) {
		if known := l.seen[in.key]; known != nil {
			if known.times++; known.times == 1 {
				known.first = e.Time
			}
			known.last = e.Time
			return known.id
		}
		if l.listed[in.name] < in.most && len(l.seen) < maxSeen {
			l.seen[in.key] = &repeat{id: e.ID, limit: in.name, since: time.Now()}
			l.listed[in.name]++
			l.put(e)
			return e.ID
		}
	}
	l.missed++
	return ""
}

// put has an entry wait to be written. If there's no room, all that it stands for counts as missed.
func (l *Log) put(e Entry) {
	if len(l.waiting) >= maxWaiting {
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

// Take returns what waits to be written, with how often the rest happened if that's due: after its time, once the session is closed, or if this
// is the last time. What there's no room for is still counted, and comes next time.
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
		if !last && !closed[e.Session] && now.Sub(r.since) < every(e.Event) {
			continue
		}
		if r.times == 0 {
			delete(l.seen, e)
			if l.listed[r.limit]--; l.listed[r.limit] == 0 {
				delete(l.listed, r.limit)
			}
		} else if last || len(l.waiting) < maxWaiting {
			e.Cause, e.Time, e.Times, e.First, e.Last = r.id, r.last, r.times, r.first, r.last
			l.waiting = append(l.waiting, e)
			r.times, r.since = 0, now
		}
	}
	taken := l.waiting
	slices.SortStableFunc(taken, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	if l.missed > 0 {
		taken = append(taken, Entry{Event: Missed, Time: now.UTC().Truncate(time.Millisecond), Times: l.missed})
	}
	for i := range taken {
		taken[i].ID, taken[i].Server = cmp.Or(taken[i].ID, rand.Text()), l.Server
	}
	l.waiting, l.missed = nil, 0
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
