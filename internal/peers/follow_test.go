package peers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
)

// tapped is a server whose messages from others a test sees.
type tapped struct {
	*Peers
	mu    sync.Mutex
	heard map[string][]string // by path
	// answer changes what it answers, and before runs ahead of that.
	answer func(path, text string) string
	before func(path string)
}

// messages returns those to a path so far.
func (p *tapped) messages(path string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.heard[path])
}

// tap returns servers that all know each other's address.
func tap(t *testing.T, count int) (all []*tapped) {
	t.Helper()
	configs := testkit.Servers(t, count)
	for _, c := range configs {
		p := &tapped{Peers: prepare(t, c), heard: map[string][]string{}}
		p.events.Trail = &trail.Log{}
		server, err := p.Server()
		check(t, err)
		address := listen(t, server.TLSConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				server.Handler.ServeHTTP(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			p.mu.Lock()
			p.heard[r.URL.Path] = append(p.heard[r.URL.Path], string(body))
			answer, before := p.answer, p.before
			p.mu.Unlock()
			if before != nil {
				before(r.URL.Path)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if answer == nil {
				server.Handler.ServeHTTP(w, r)
				return
			}
			told := &capture{ResponseWriter: w}
			server.Handler.ServeHTTP(told, r)
			_, _ = w.Write([]byte(answer(r.URL.Path, told.String())))
		}))
		for _, other := range configs {
			for _, one := range other.Peers {
				if one.Issuer == c.Issuer {
					one.Address = address
				}
			}
		}
		all = append(all, p)
	}
	return all
}

// capture keeps an answer in place of sending it.
type capture struct {
	http.ResponseWriter
	bytes.Buffer
}

func (c *capture) Write(raw []byte) (int, error) { return c.Buffer.Write(raw) }

// happens puts entries in a server's trail.
func (p *tapped) happens(t *testing.T, entries ...trail.Entry) {
	t.Helper()
	for i := range entries {
		entries[i].ID, entries[i].Time = fmt.Sprint(i), time.Now()
	}
	_, err := p.store.Record(t.Context(), entries, 10000)
	check(t, err)
}

// says has it talk to another one, and then tell of its trail as Run does.
func (p *tapped) says(t *testing.T, to string) {
	t.Helper()
	check(t, p.Talk(t.Context(), to))
	for _, one := range p.links {
		if one.Name() == to {
			check(t, p.tell(t.Context(), one))
		}
	}
}

// has returns the entries that a server has of another one's.
func (p *tapped) has(t *testing.T, of string) (all []string) {
	t.Helper()
	_, _, err := p.store.Trail(t.Context(), of, func(text string) error {
		all = append(all, text)
		return nil
	})
	check(t, err)
	return all
}

// alarms returns the reasons that a server noted for a trail that changed, and how often each other event was.
func (p *tapped) alarms() (reasons []string, others map[string]int) {
	others = map[string]int{}
	for _, e := range p.events.Trail.Take(true) {
		if others[e.Event] += max(e.Times, 1); e.Event == string(telemetry.PeerTrailChanged) {
			reasons = append(reasons, e.Reason)
		}
	}
	return reasons, others
}

// within waits until something is so. The limit is for a machine that's many times slower than most.
func within(t *testing.T, limit time.Duration, what string, is func() bool) {
	t.Helper()
	for began := time.Now(); !is(); time.Sleep(time.Millisecond) {
		if time.Since(began) > limit {
			t.Fatalf("after %v: %s", limit, what)
		}
	}
}

// TestOnlyTheNamedGetEntries fills an entry with words of its own, and then looks for each in all that a server that isn't named receives, and in
// its whole database.
func TestOnlyTheNamedGetEntries(t *testing.T) {
	all := tap(t, 3)
	home, trusted, exposed := all[0], all[1], all[2]
	home.config.Trail.SendTo = []string{trusted.config.Name()}
	var e trail.Entry
	var words []string
	fields := reflect.ValueOf(&e).Elem()
	for i := range fields.NumField() {
		if name := fields.Type().Field(i).Name; fields.Field(i).Kind() == reflect.String && name != "Before" && name != "ID" {
			words = append(words, "only-in-"+strings.ToLower(name))
			fields.Field(i).SetString(words[len(words)-1])
		}
	}
	if len(words) < 20 {
		t.Fatalf("an entry has only %q", words)
	}
	home.happens(t, e, e)
	for _, p := range []*tapped{trusted, exposed} {
		home.says(t, p.config.Name())
		if heard := p.messages("/trail"); len(heard) != 1 {
			t.Fatalf("%d messages", len(heard))
		}
	}
	if has := trusted.has(t, home.config.Name()); len(has) != 2 || !strings.Contains(has[1], words[0]) {
		t.Errorf("the one that's named has %q", has)
	}
	if number, heard, err := exposed.store.Followed(t.Context(), home.config.Name()); number != 2 || heard == 0 || err != nil {
		t.Errorf("the other one follows up to %d: %v", number, err)
	}
	seen := strings.Join(slices.Concat(exposed.messages("/facts"), exposed.messages("/trail")), "\n")
	for _, end := range []string{"", "-wal"} {
		stored, err := os.ReadFile(exposed.config.Database + end)
		check(t, err)
		seen += string(stored)
	}
	for _, word := range words {
		if strings.Contains(seen, word) {
			t.Errorf("the one that isn't named has %s", word)
		}
	}
	// It has no way to ask, whatever it says that it has.
	exposed.answer = func(_, text string) string {
		return regexp.MustCompile(`"follows":\d+`).ReplaceAllString(text, `"follows":0,"send_to":true`)
	}
	home.says(t, exposed.config.Name())
	if told := exposed.messages("/trail")[1]; strings.Count(told, "\n") != 1 || strings.Contains(told, "only-in-") {
		t.Errorf("it got %q", told)
	}
}

// TestLiesAboutProgress has a server say that it has nothing, over and over, or what can't be. It gets one message each time that this one talks
// to it anyway, however much is written meanwhile.
func TestLiesAboutProgress(t *testing.T) {
	for _, lie := range []string{"0", "-5", "9223372036854775807"} {
		all := tap(t, 2)
		home, away := all[0], all[1]
		home.config.Trail.SendTo = []string{away.config.Name()}
		home.happens(t, make([]trail.Entry, 1500)...)
		away.answer = func(_, text string) string {
			return regexp.MustCompile(`"follows":\d+`).ReplaceAllString(text, `"follows":`+lie)
		}
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { home.Run(ctx); close(done) }()
		within(t, time.Minute, lie+": it was told nothing", func() bool { return len(away.messages("/trail")) > 0 })
		for range 10 { // once the next of these is taken, all that came of the one before has been sent
			home.Written()
			within(t, time.Minute, lie+": it still tells of what was written before", func() bool { return len(home.links[0].written) == 0 })
		}
		told := len(away.messages("/trail"))
		talks := len(away.messages("/facts")) // more than one if this took a minute
		if lie == "9223372036854775807" {     // it lacks nothing, so it hears what's new
			if told <= talks {
				t.Errorf("it was told only %d times in %d talks, so this tests nothing", told, talks)
			}
		} else if told > talks {
			t.Errorf("%s: it was told %d times in %d talks", lie, told, talks)
		}
		stop()
		<-done
	}
}

// TestFactsDontWaitForTheTrail has a server hold on to a message about the trail. What it's told of a block meanwhile arrives.
func TestFactsDontWaitForTheTrail(t *testing.T) {
	all := tap(t, 2)
	home, away := all[0], all[1]
	home.config.Trail.SendTo = []string{away.config.Name()}
	home.happens(t, make([]trail.Entry, 10)...)
	held, free := make(chan struct{}), make(chan struct{})
	var once sync.Once
	away.before = func(path string) {
		if path == "/trail" {
			once.Do(func() { close(held) })
			<-free
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { home.Run(ctx); close(done) }()
	<-held
	check(t, home.store.Learn(t.Context(), testkit.Seed(t), nil))
	home.Changed()
	want := len(known(t, home.Peers).Lines)
	defer close(free)
	// Less than linkTimeout, after which home gives up on the trail anyway.
	within(t, linkTimeout*3/4, "it waits", func() bool { return len(known(t, away.Peers).Lines) == want })
	stop()
	<-done
}

// begun sends the start of a message about a trail on a new connection, and nothing more.
func begun(t *testing.T, to *tapped, from *config.Config) {
	t.Helper()
	of := from.Peers[slices.IndexFunc(from.Peers, func(p *config.Peer) bool { return p.Name() == to.config.Name() })]
	link, err := dial(t.Context(), of.Address, of.Key)
	check(t, err)
	t.Cleanup(func() { _ = link.conn.Close() })
	header := callerProof(t, from.Issuer, from.Link.Key, link.bound)
	_, err = fmt.Fprintf(link.conn, "POST /trail HTTP/1.1\r\nHost: peer\r\n%s: %s\r\n%s: %s\r\nContent-Length: %d\r\n\r\n{", callerHeader, header.Get(callerHeader), proofHeader, header.Get(proofHeader), maxSize)
	check(t, err)
}

// TestHalfATrailHoldsUpNoFact has a server send a message about its trail so slowly that it's still not all there when it tells of a block. That
// arrives while the other still isn't, and nobody is blamed.
func TestHalfATrailHoldsUpNoFact(t *testing.T) {
	servers := mesh(t, 2)
	home, away := servers[0], &tapped{Peers: servers[1]}
	away.events.Trail = &trail.Log{}
	check(t, home.store.Learn(t.Context(), testkit.Seed(t), nil))
	begun(t, away, home.config)
	turn := away.links[0].serving["/trail"]
	within(t, linkTimeout, "it doesn't read it, so this tests nothing", func() bool { return len(turn) > 0 })
	check(t, home.store.Block(t.Context(), "2"))
	check(t, home.Talk(t.Context(), away.config.Name()))
	if !strings.Contains(says(t, away.Peers), "!2") {
		t.Errorf("it has %s", says(t, away.Peers))
	}
	if _, others := away.alarms(); others["peer_refused"] > 0 || len(turn) == 0 {
		t.Errorf("it noted %v, and %d are read", others, len(turn))
	}
}

// TestLearnedIsTraced has a server learn a change, a removal, a block and a baseline from another one. Its trail says each once, and from whom. What
// was done at the server itself, or that it refuses, isn't there.
func TestLearnedIsTraced(t *testing.T) {
	all, ctx := tap(t, 3), t.Context()
	home, away := all[0], all[1]
	first := testkit.Seed(t)
	check(t, home.store.Learn(ctx, first, nil))
	enter(t, home.Peers, addPasskey("1", "one"))
	talk := func(from, to *tapped) []string {
		t.Helper()
		check(t, from.Talk(ctx, to.config.Name()))
		var got []string
		for _, e := range away.events.Trail.Take(true) {
			if e.Peer != home.config.Name() || e.ID == "" || e.Was+e.Is != "" {
				t.Errorf("got %+v", e)
			}
			got = append(got, strings.Join(strings.Fields(strings.Join([]string{e.Event, e.Person, e.Purpose, e.Target, e.Change}, " ")), " "))
		}
		slices.Sort(got)
		return got
	}
	learns := func(what string, got []string, want ...string) {
		t.Helper()
		if slices.Sort(want); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, not %q", what, got, want)
		}
	}
	seed := []string{"line_used 1 add-passkey " + store.PasskeyHash([]byte("one")) + " " + change(t, addPasskey("1", "one"))}
	for _, l := range first {
		seed = append(seed, "line_used "+l.About()+" set-account "+store.PasskeyHash([]byte(l.Content())))
	}
	learns("all there was", talk(away, home), seed...)

	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	saved := facts.Line{Purpose: facts.SetAccount, Account: &ben}
	enter(t, home.Peers, saved)
	check(t, home.store.Block(ctx, "2"))
	for _, id := range []string{"two", "three"} { // the last two can't be removed
		enter(t, home.Peers, addPasskey("1", id))
	}
	check(t, home.store.RemovePasskey(ctx, "1", []byte("one")))
	learns("when it's told", talk(home, away), "line_used 2 set-account "+change(t, saved), "person_blocked 2", "passkey_removed 1 "+store.PasskeyHash([]byte("one")),
		"line_used 1 add-passkey "+store.PasskeyHash([]byte("two"))+" "+change(t, addPasskey("1", "two")),
		"line_used 1 add-passkey "+store.PasskeyHash([]byte("three"))+" "+change(t, addPasskey("1", "three")))
	learns("again", talk(home, away))
	learns("the other way round", talk(away, home))

	// What it did itself comes back to it, and so does what was replaced long ago.
	check(t, away.store.Block(ctx, "1"))
	learns("its own", talk(away, home))
	check(t, away.learn(ctx, away.links[0], message{Lines: []string{first[1].Text}}))
	learns("an old line", talk(away, home))
	key, err := hybrid.GenerateKey()
	check(t, err)
	check(t, away.learn(ctx, away.links[0], message{Lines: []string{testkit.SignWith(t, key, addPasskey("1", "x")).Text}, Refusals: []facts.Refusal{
		{Kind: facts.Block, Account: "nobody", ID: testkit.BlockID("x")}, {Kind: facts.Block, Account: "CALL THIS NUMBER", ID: testkit.BlockID("x")},
	}}))
	for _, e := range away.events.Trail.Take(true) {
		if e.Event != "peer_refused" {
			t.Errorf("what it refuses: got %+v", e)
		}
	}
	list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts()}}
	enter(t, home.Peers, list)
	learns("a baseline", talk(home, away), "line_used baseline "+change(t, list))
}

// change returns what the trail calls a line's change.
func change(t *testing.T, l facts.Line) string {
	t.Helper()
	return store.PasskeyHash([]byte(testkit.Sign(t, l).Content()))
}

// signed returns a message as a server with the key sends it.
func signed(t *testing.T, key *hybrid.PrivateKey, purpose string, s trail.Statement, texts ...string) string {
	t.Helper()
	text, err := json.Marshal(s)
	check(t, err)
	signature, err := key.Sign(purpose, text)
	check(t, err)
	return strings.Join(append([]string{string(text), base64.StdEncoding.EncodeToString(signature)}, texts...), "\n")
}

// TestHostileTrail has a proven server say what no server of ours says. Nothing of it is stored, and the log and the trail don't have its words.
func TestHostileTrail(t *testing.T) {
	all := tap(t, 3)
	home, hostile, third := all[0], all[1].config, all[2].config
	home.config.Trail.SendTo = nil
	name, key := hostile.Name(), hostile.Link.Key
	entry := func(number int64, before, event string) string {
		text, err := (&trail.Entry{Number: number, Before: before, ID: "x", Time: time.Now(), Event: event}).Text()
		check(t, err)
		return text
	}
	one := entry(1, "", "signed_in")
	fits := trail.Statement{Server: name, First: 1, Last: 1, End: trail.End(1, trail.Hash(one))}
	but := func(change func(*trail.Statement)) trail.Statement {
		s := fits
		change(&s)
		return s
	}
	send := func(body string) error {
		link, err := dial(t.Context(), all[1].config.Peers[slices.IndexFunc(hostile.Peers, func(p *config.Peer) bool { return p.Name() == home.config.Name() })].Address, home.config.Link.Key.Public())
		check(t, err)
		defer link.conn.Close() //nolint:errcheck // a test
		_, err = link.exchange(t.Context(), http.MethodPost, "/trail", callerProof(t, hostile.Issuer, key, link.bound), []byte(body))
		return err
	}
	for what, body := range map[string]string{
		"nothing":                  "",
		"no signature":             strings.SplitN(signed(t, key, trail.Purpose, fits, one), "\n", 2)[0],
		"another one's name":       signed(t, key, trail.Purpose, but(func(s *trail.Statement) { s.Server = third.Name() }), one),
		"another one's key":        signed(t, third.Link.Key, trail.Purpose, fits, one),
		"signed for something":     signed(t, key, callerPurpose, fits, one),
		"another statement":        strings.Replace(signed(t, key, trail.Purpose, fits, one), `"last":1`, `"last":2`, 1),
		"an end that's no end":     signed(t, key, trail.Purpose, but(func(s *trail.Statement) { s.End = "CALL-THIS-NUMBER" }), one),
		"what moves a cursor":      signed(t, key, trail.Purpose, fits, strings.Replace(one, "signed", "\x1b[2J", 1)),
		"what turns text around":   signed(t, key, trail.Purpose, fits, strings.Replace(one, "signed", "\u202e", 1)),
		"what's no entry":          signed(t, key, trail.Purpose, fits, "CALL-THIS-NUMBER"),
		"an entry without number":  signed(t, key, trail.Purpose, fits, entry(0, "", "signed_in")),
		"an entry that's too long": signed(t, key, trail.Purpose, fits, entry(1, "", strings.Repeat("x", 70<<10))),
		"too many entries":         signed(t, key, trail.Purpose, fits, slices.Repeat([]string{one}, trail.MaxSent+1)...),
		"too much":                 signed(t, key, trail.Purpose, fits, slices.Repeat([]string{entry(1, "", strings.Repeat("x", 60<<10))}, 40)...),
	} {
		if err := send(body); err == nil {
			t.Errorf("%s: it's taken", what)
		} else if strings.Contains(err.Error(), "NUMBER") {
			t.Errorf("%s: %v", what, err)
		}
		if _, heard, err := home.store.Followed(t.Context(), name); err != nil || heard != 0 || len(home.has(t, name)) > 0 {
			t.Fatalf("%s: something is stored: %v", what, err)
		}
	}
	if reasons, others := home.alarms(); len(reasons) > 0 || others["peer_refused"] != 14 {
		t.Errorf("it noted %q, %v", reasons, others)
	}

	// Entries that don't follow what was signed aren't kept either, and it says so.
	check(t, send(signed(t, key, trail.Purpose, fits, one)))
	own := entry(9, "", "made_up")
	check(t, send(signed(t, key, trail.Purpose, but(func(s *trail.Statement) { s.Has, s.Hash, s.Last = 1, trail.Hash(one), 9 }), own)))
	if reasons, _ := home.alarms(); !slices.Equal(reasons, []string{"broken"}) {
		t.Errorf("it noted %q", reasons)
	}
	if has := home.has(t, name); !slices.Equal(has, []string{one}) {
		t.Errorf("it has %q", has)
	}
	if len(home.has(t, "")) > 0 || len(home.has(t, third.Name())) > 0 {
		t.Error("it wrote into another trail")
	}
}

// TestLessIsNoAlarm has a server keep entries for less long. That's noted, but nobody is woken for it.
func TestLessIsNoAlarm(t *testing.T) {
	home := tap(t, 2)[0]
	from := home.links[0]
	key := testkit.Servers(t, 2)[1].Link.Key
	from.Key = key.Public()
	for _, keep := range []int64{1_000_000, 500_000} {
		_, err := home.follow(t.Context(), from, []byte(signed(t, key, trail.Purpose, trail.Statement{Server: from.Name(), End: trail.End(0, ""), Keep: keep})))
		check(t, err)
	}
	if reasons, _ := home.alarms(); !slices.Equal(reasons, []string{store.KeepsLess}) {
		t.Errorf("it noted %q", reasons)
	}
	var counts bytes.Buffer
	if check(t, home.events.Write(&counts, nil)); !strings.Contains(counts.String(), `{event="peer_trail_changed"} 0`) {
		t.Error("it's an alarm")
	}
}

// TestFalseAlarmsHideNothing has a server's trail change all the time. That fills no trail, and what others do is there all the same.
func TestFalseAlarmsHideNothing(t *testing.T) {
	home := tap(t, 3)[0]
	from := home.links[0]
	key := testkit.Servers(t, 3)[1].Link.Key
	from.Key = key.Public()
	for i := range 60 {
		number, _, err := home.store.Followed(t.Context(), from.Name())
		check(t, err)
		s := trail.Statement{Server: from.Name(), Has: number, Hash: trail.Hash(fmt.Sprint(i)), First: 1, Last: 5, End: trail.End(5, trail.Hash(fmt.Sprint(i)))}
		_, err = home.follow(t.Context(), from, []byte(signed(t, key, trail.Purpose, s)))
		check(t, err)
	}
	home.events.Trace(t.Context(), telemetry.PeerTrailChanged, "peer", home.links[1].Name(), "reason", "rewritten")
	home.events.Trace(t.Context(), telemetry.SignedIn, "person", "1")
	listed, theirs, signedIn := 0, 0, 0
	for _, e := range home.events.Trail.Take(false) {
		switch {
		case e.Event == "signed_in":
			signedIn++
		case e.Peer == from.Name():
			listed++
		default:
			theirs++
		}
	}
	if listed == 0 || listed > 20 || theirs != 1 || signedIn != 1 {
		t.Errorf("%d of its alarms, %d of another's, %d sign-ins", listed, theirs, signedIn)
	}
}

// TestSilenceIsNoted has a server say something of its trail once, and nothing more. One that never did, or that this one just started to listen
// to, isn't silent, and neither is any while only the clock jumps.
func TestSilenceIsNoted(t *testing.T) {
	all := tap(t, 2)
	home, away := all[0], all[1]
	of := away.links[0]
	hears := func(when string, want int) {
		t.Helper()
		away.listen(t.Context(), of)
		if _, others := away.alarms(); others["peer_silent"] != want {
			t.Errorf("%s: %d times", when, others["peer_silent"])
		}
	}
	waits := func() { of.since = of.since.Add(-silence - time.Second) }
	hears("it just started", 0)
	waits()
	hears("it never said anything", 0)
	home.happens(t, trail.Entry{Event: "signed_in"})
	home.says(t, away.config.Name())
	hears("just now", 0)
	hears("and a minute later", 0)

	// By the clock, everything was heard an hour ago, or is heard in an hour.
	db, err := sql.Open("sqlite", away.config.Database+"?_pragma=busy_timeout(5000)")
	check(t, err)
	defer db.Close() //nolint:errcheck // a test
	for _, jump := range []time.Duration{time.Hour, -time.Hour} {
		at := time.Now().Add(-jump).UnixMilli()
		_, err = db.ExecContext(t.Context(), fmt.Sprintf("UPDATE followed SET heard = %d", at))
		check(t, err)
		of.heard, of.since = at, time.Now()
		hears(fmt.Sprintf("the clock jumped by %v", jump), 0)
		waits()
		hears(fmt.Sprintf("for too long, after a jump by %v", jump), 1)
	}
	home.says(t, away.config.Name()) // without anything new
	hears("it's back", 0)
	_, err = db.ExecContext(t.Context(), fmt.Sprintf("UPDATE followed SET heard = %d", time.Now().Add(-time.Hour).UnixMilli()))
	check(t, err)
	again := New(away.config, away.store, away.events) // which was down for as long
	of = again.links[0]
	hears("this one starts again", 0)
	hears("and a minute after that", 0)
}

// TestOlderPeerIsToldNothing has a server that keeps no trail of others, as 0.7.0-rc.2. That's no failure.
func TestOlderPeerIsToldNothing(t *testing.T) {
	all := tap(t, 2)
	home, away := all[0], all[1]
	home.config.Trail.SendTo = []string{away.config.Name()}
	home.happens(t, trail.Entry{Event: "signed_in"})
	home.says(t, away.config.Name())
	away.answer = func(_, text string) string {
		return regexp.MustCompile(`"follows":\d+,?`).ReplaceAllString(text, "")
	}
	home.says(t, away.config.Name())
	if told := len(away.messages("/trail")); told != 1 {
		t.Errorf("it's told %d times", told)
	}
	check(t, home.store.Learn(t.Context(), []facts.Line{testkit.Seed(t)[0]}, nil))
	home.says(t, away.config.Name())
}
