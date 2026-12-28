package trail

import (
	"cmp"
	"crypto/rand"
	"slices"
	"sync"
	"time"
)

// What an hour may bring, so that nobody can fill the trail or the memory. What's beyond is counted, not listed.
const (
	// perPerson is how many different entries about one person there may be of each event: as many as they can have sessions.
	perPerson = 100
	// perStranger is how many there may be of each event that nobody had to prove anything for, together.
	perStranger = 30
	// maxSeen and maxWaiting bound the memory.
	maxSeen    = 10_000
	maxWaiting = 1000
)

// Log takes entries without ever waiting, and gives them to whoever writes them. If the same happens again within the hour, or too much does,
// one entry says how often.
type Log struct {
	// Server is what every entry calls this one.
	Server string

	mu      sync.Mutex
	waiting []Entry
	missed  int
	seen    map[Entry]*repeat
	listed  map[Entry]int
	swept   time.Time
	crowded bool
}

// repeat is how often something happened after it was listed as id, or at all if it wasn't.
type repeat struct {
	id          string
	times       int
	first, last time.Time
}

// stranger reports whether whoever caused it had proved nothing, so that anyone can do it again and again.
func (e *Entry) stranger() bool {
	named := e.Event == "machine_refused" || e.Event == "sign_in_failed" && e.Reason != "blocked"
	return e.Client != "" && e.Session == "" && (e.Person == "" || named)
}

// Add takes an entry, and returns the ID of the one that says it, or nothing if it's only counted.
func (l *Log) Add(e Entry) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen, l.listed, l.swept = map[Entry]*repeat{}, map[Entry]int{}, time.Now()
	}
	same, group, most := e, Entry{Event: e.Event, Person: e.Person}, perPerson
	same.ID, same.Cause, same.Time = "", "", time.Time{}
	if e.stranger() {
		if group.Person, most = "", perStranger; l.crowded {
			most = 0
		}
	}
	known := l.seen[same]
	if known == nil && l.listed[group] >= most {
		if known = l.seen[group]; known == nil {
			known = &repeat{}
			l.seen[group] = known
		}
	}
	if known != nil {
		if known.times++; known.times == 1 {
			known.first = e.Time
		}
		known.last = e.Time
		return known.id
	}
	if len(l.seen) >= maxSeen {
		l.missed++
		return ""
	}
	l.seen[same] = &repeat{id: e.ID}
	l.listed[group]++
	l.put(e)
	return e.ID
}

// put has an entry wait to be written, if there's room.
func (l *Log) put(e Entry) {
	if len(l.waiting) >= maxWaiting {
		l.missed++
		return
	}
	e.ID, e.Server = cmp.Or(e.ID, rand.Text()), l.Server
	l.waiting = append(l.waiting, e)
}

// Crowded says whether the trail is so full that what strangers do is only counted from now on.
func (l *Log) Crowded(crowded bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.crowded = crowded
}

// Take returns what waits to be written. Once an hour, or if this is the last time, that includes how often the rest happened.
func (l *Log) Take(last bool) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); last || now.Sub(l.swept) >= time.Hour {
		l.swept, l.listed = now, map[Entry]int{}
		for e, r := range l.seen {
			if r.times == 0 {
				delete(l.seen, e)
				continue
			}
			group := Entry{Event: e.Event, Person: e.Person}
			if e.stranger() {
				group.Person = ""
			}
			l.listed[group]++ // or a flood that goes on would have more counted each hour
			e.Cause, e.Time, e.Times, e.First, e.Last = r.id, r.last, r.times, r.first, r.last
			r.times = 0
			l.put(e)
		}
	}
	taken := l.waiting
	slices.SortStableFunc(taken, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	if l.missed > 0 {
		now := time.Now().UTC().Truncate(time.Millisecond)
		taken = append(taken, Entry{ID: rand.Text(), Server: l.Server, Event: Missed, Time: now, Times: l.missed})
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
		switch {
		case e.Event == Missed && e.Times > 0:
			l.missed += e.Times
		case keep:
			l.put(e)
		default:
			l.missed++
		}
	}
}
