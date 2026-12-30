package trail

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// How much that's new is listed for each person a day, so that nobody can fill the trail or the memory. The rest is counted. A limit belongs to
// whoever causes the event.
const (
	// made is how many networks each event may come from, with how many browsers, and with how many different details, which whoever sends it can
	// make up. Strangers together get as many of each event an hour.
	made = 30
	// few is that for whoever acts for someone else, such as an app with their token, and for all of their events together. Each has limits of
	// its own with each person.
	few = 10
	// sessions is how many things that a session is the first to do, or that are done to a session or device. One session uses that up
	// only with dozens of apps, or an admin's with as many accounts.
	sessions = 500
	// fewSessions is that for whoever acts for someone else.
	fewSessions = 50
	// batch is about how many are written at once, since a sign-in waits while the database is written.
	batch = 1000
)

// Log takes entries without ever waiting, and gives them to whoever writes them. If the same happens again, or too much does, one entry says
// later how often.
type Log struct {
	// Server is what every entry calls this one.
	Server string
	// Crowded says whether the trail is so full that what strangers do is only counted.
	Crowded atomic.Bool

	mu sync.Mutex
	// rooms has one for each account that did something lately. The one without a name is for strangers and the server itself.
	rooms  map[string]*room
	missed int
}

// room is all that's kept for one person. Nothing is shared, so nobody can take what another needs, and the number of accounts bounds the memory.
type room struct {
	waiting []Entry
	// seen is what was listed lately, by the hash of what it has in common with its repeats. listed counts it by the limit it's in.
	seen   map[[sha256.Size]byte]*repeat
	listed map[string]int
}

// repeat is what happened again after it was listed as id, if anything did, and until when that's counted.
type repeat struct {
	id, limit string
	until     time.Time
	more      *Entry
}

// say has it wait to be written what happened again, if anything did.
func (r *room) say(again *repeat) {
	if again.more != nil {
		r.waiting = append(r.waiting, *again.more)
		again.more = nil
	}
}

// signed reports whether a signed line did it, which anyone can bring. What another server says of one has that server's limits.
func (e *Entry) signed() bool {
	return e.Peer == "" && (e.Event == "line_used" || e.Change != "" && e.By == "")
}

// stranger reports whether whoever caused it had proved nothing, so that anyone can do it again and again. A machine's secret or key has a name
// here only if it was the right one.
func (e *Entry) stranger() bool {
	named := e.Event == "machine_refused" || e.Event == "sign_in_failed" && e.Reason != "blocked" && e.Purpose != "invite" // as with a link
	return e.Client != "" && e.Session+e.By+e.Peer+e.Secret+e.Key == "" && !e.signed() && (e.Person == "" || named)
}

// other returns whose limits an entry uses in a room, if it's not those of the person or of strangers: whoever causes something uses up only
// their own.
func (e *Entry) other() string {
	switch {
	case e.signed():
		return "a line"
	case slices.Contains([]string{"code_replayed", "refresh_reused", "proof_replayed"}, e.Event),
		e.Reason == "assertion_replayed", e.Reason == "token_type", strings.HasPrefix(e.Reason, "proof_"):
		return "a copy from " + e.By // of something that was used before, or that lacks its key
	case e.By != "" && e.App != "":
		return "app " + e.By
	case e.Peer != "" && e.By == "" && e.Session == "":
		return "server " + e.Peer
	case e.Session+e.By == "" && (e.Event == "change_asked" || e.Event == "sign_in_failed" && e.Purpose == "invite"):
		return "a link"
	}
	return ""
}

// who returns who did it: the person it's about, unless another account did. For a stranger and the server itself, that's nobody.
func (e *Entry) who() string {
	if e.stranger() {
		return ""
	}
	if e.By != "" && e.App == "" {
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

// room returns the one that an entry belongs in.
func (l *Log) room(e *Entry) *room {
	name := e.who()
	if l.rooms == nil {
		l.rooms = map[string]*room{}
	}
	if l.rooms[name] == nil {
		l.rooms[name] = &room{seen: map[[sha256.Size]byte]*repeat{}, listed: map[string]int{}}
	}
	return l.rooms[name]
}

// part is something about an entry that may be new, and how many of its limit are listed for that.
type part struct {
	key   Entry
	limit string
	most  int
}

// parts returns what may be new about an entry, from the most to the least that it has in common with its repeats, and for how long that's
// remembered.
func (l *Log) parts(e Entry) ([]part, time.Duration) {
	id, at := e.ID, e.Time.Truncate(time.Hour)
	e.ID, e.Cause, e.Time, e.Times = "", "", time.Time{}, 0
	if e.stranger() {
		listed := made
		if l.Crowded.Load() {
			listed = 0
		}
		return []part{{e, "strangers " + e.Event, listed}, {Entry{Event: e.Event}, "", math.MaxInt}}, time.Hour
	}
	// What exists, whoever sends it. There's only so much of that, so it has no limit.
	known := Entry{
		Event: e.Event, Person: e.Person, By: e.By, App: e.App, Passkey: e.Passkey, Secret: e.Secret, Key: e.Key, Peer: e.Peer, Version: e.Version,
		Purpose: e.Purpose, Reason: e.Reason, Unknown: e.Unknown, Portal: e.Portal, New: e.New, Synced: e.Synced, Verified: e.Verified,
	}
	if e.Event == "sign_in_failed" && e.Reason != "blocked" && e.Reason != "another_account" { // for those it was the right one
		known.Passkey = ""
	}
	if e.Unknown {
		if known.App = ""; e.Person != e.who() {
			known.Person = ""
		}
	}
	if e.signed() { // only the approver makes those, however often one is brought
		if known.Change, known.Was, known.Is = e.Change, e.Was, e.Is; e.Was+e.Is != "" { // so it did change something, also if the same did before
			known.ID = id
		}
	}
	session := known
	session.Session, session.Device, session.SID = e.Session, e.Device, e.SID
	if !e.Unknown && e.Event != "change_asked" { // which is for a passkey that isn't there yet
		if session.Target = e.Target; e.Event == "portal_used" || strings.HasPrefix(e.Event, "passkey_") { // a person or passkey, not a session or device
			known.Target = e.Target
		}
	}
	if e.Event != "token_used" && e.Event != "token_renewed" { // apps do that all day long, for everyone
		e.Time = at
	}
	other := e.other()
	details, ends, limit := made, sessions, other+" "+e.Event
	if other != "" {
		details, ends, limit = few, fewSessions, other
	}
	return []part{
		{e, limit, details},
		{session, other + " sessions", ends},
		{known, "", math.MaxInt},
		{Entry{Event: e.Event, By: other, Client: network(e.Client)}, limit + " from", details},
		{Entry{Event: e.Event, By: other, Agent: e.Agent}, limit + " with", details},
	}, 24 * time.Hour
}

// Add takes an entry, and returns the ID of the one that says it.
func (l *Log) Add(e Entry) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.room(&e)
	var again *repeat
	var same Entry
	listed := false
	parts, lasts := l.parts(e)
	for _, p := range parts {
		raw, _ := json.Marshal(p.key) //nolint:gosec // it has a secret's name alone, and nothing that can fail
		key := sha256.Sum256(raw)
		if known := r.seen[key]; known != nil {
			if again == nil {
				again, same = known, p.key
			}
			if listed && known.more == nil {
				known.until = time.Now().Add(lasts) // or what goes on would be listed again once a day for each of these
			}
		} else if r.listed[p.limit] < p.most {
			r.seen[key] = &repeat{id: e.ID, limit: p.limit, until: time.Now().Add(lasts)}
			r.listed[p.limit]++
			listed = true
		}
	}
	if !listed { // so it's known, since there's always a part without a limit
		if again.more == nil {
			same.Cause, same.First = again.id, e.Time
			again.more = &same
		}
		again.more.Times += max(e.Times, 1)
		again.more.Time, again.more.Last = e.Time, e.Time
		return again.id
	}
	if e.Event == "session_closed" { // nothing more comes of it, and whoever ended it may want to know now
		for _, known := range r.seen {
			if known.more != nil && known.more.Session == e.Session {
				r.say(known)
			}
		}
	}
	r.waiting = append(r.waiting, e)
	return e.ID
}

// Take returns the oldest of what waits to be written, as many from each room, or all of it if this is the last time. That has how often the rest
// happened if it's due. No room forgets anything while something waits in it, or it could fill up without end if nothing can be written.
func (l *Log) Take(last bool) (taken []Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, waiting := time.Now(), []*room{}
	for name, r := range l.rooms {
		held := len(r.waiting) > 0 && !last
		for key, known := range r.seen {
			if !held && (last || !now.Before(known.until)) { // and not before, or signing out would make room for more
				r.say(known)
				delete(r.seen, key)
				r.listed[known.limit]--
			}
		}
		if len(r.waiting) > 0 {
			waiting = append(waiting, r)
		} else if len(r.seen) == 0 {
			delete(l.rooms, name)
		}
	}
	for _, r := range waiting {
		if len(taken) >= batch && !last {
			break
		}
		count := len(r.waiting)
		if !last {
			count = min(count, max(batch/len(waiting), 1))
		}
		taken = append(taken, r.waiting[:count]...)
		if r.waiting = r.waiting[count:]; len(r.waiting) == 0 {
			r.waiting = nil
		}
	}
	slices.SortStableFunc(taken, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	if l.missed > 0 {
		taken = append(taken, Entry{Event: Missed, Time: now.UTC().Truncate(time.Millisecond), Times: l.missed})
	}
	for i := range taken {
		taken[i].ID, taken[i].Server = cmp.Or(taken[i].ID, rand.Text()), l.Server
	}
	l.missed = 0
	return taken
}

// Return takes back what couldn't be written, for the next time, or else counts it as missed.
func (l *Log) Return(entries []Entry, keep bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	back := map[*room][]Entry{}
	for _, e := range entries {
		if keep && e.Event != Missed {
			r := l.room(&e)
			back[r] = append(back[r], e)
		} else {
			l.missed += max(e.Times, 1)
		}
	}
	for r, first := range back {
		r.waiting = append(first, r.waiting...)
	}
}
