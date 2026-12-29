package peers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// prepare returns a server's side of the links, with its database.
func prepare(t *testing.T, c *config.Config) *Peers {
	t.Helper()
	s, err := store.Open(t.Context(), c.Database)
	check(t, err)
	t.Cleanup(func() { _ = s.Close() })
	check(t, s.Trust(t.Context(), c.LineKey, c.RPID))
	return New(c, s, &telemetry.Recorder{})
}

// serve is prepare for a server that also listens, at the Listen it then has.
func serve(t *testing.T, c *config.Config) *Peers {
	t.Helper()
	p := prepare(t, c)
	server, err := p.Server()
	check(t, err)
	c.Link.Listen = listen(t, server.TLSConfig, server.Handler)
	return p
}

// mesh returns servers that all know each other's address.
func mesh(t *testing.T, count int) []*Peers {
	t.Helper()
	all := testkit.Servers(t, count)
	servers, addresses := make([]*Peers, count), map[string]string{}
	for i, c := range all {
		servers[i] = serve(t, c)
		addresses[c.Issuer] = c.Link.Listen
	}
	for _, c := range all {
		for _, p := range c.Peers {
			p.Address = addresses[p.Issuer]
		}
	}
	return servers
}

// known returns what a server knows.
func known(t *testing.T, p *Peers) facts.Set {
	t.Helper()
	known, _, _, err := p.store.Facts(t.Context())
	check(t, err)
	return known
}

// status returns how a server's first peer is.
func status(t *testing.T, p *Peers) Status {
	t.Helper()
	all, err := p.Status(t.Context())
	check(t, err)
	return all[0]
}

// callerProof returns the headers that prove who calls.
func callerProof(t *testing.T, issuer string, key *hybrid.PrivateKey, bound []byte) http.Header {
	t.Helper()
	proof, err := key.Sign(callerPurpose, bound)
	check(t, err)
	return http.Header{callerHeader: {issuer}, proofHeader: {base64.StdEncoding.EncodeToString(proof)}}
}

// enter gives a server a signed line.
func enter(t *testing.T, p *Peers, l facts.Line) {
	t.Helper()
	_, err := p.store.Enter(t.Context(), testkit.Sign(t, l))
	check(t, err)
}

func addPasskey(person, id string) facts.Line {
	p := testkit.FakePasskey(person, id)
	return facts.Line{Purpose: facts.AddPasskey, Who: person, Passkey: &p}
}

func TestTalk(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	a, b := servers[0], servers[1]
	check(t, a.store.Learn(ctx, testkit.Seed(t), nil))
	enter(t, a, addPasskey("1", "one"))
	if status(t, a).InStep {
		t.Error("in step before they ever talked")
	}
	check(t, a.Talk(ctx, "auth2.example.com"))
	if got := status(t, a); !got.InStep || got.Result != Reached || got.Portal != testkit.Portal2 || got.Waits {
		t.Errorf("got %+v", got)
	}
	// The one that was called has things to say too.
	check(t, b.store.Block(ctx, "2"))
	enter(t, b, addPasskey("1", "two"))
	session, err := b.store.CreateSession(ctx, store.SignIn{Browser: "browser", Person: "1", Passkey: []byte("one"), Agent: "Firefox", Address: "192.0.2.7", Length: time.Hour})
	check(t, err)
	check(t, b.store.RenameDevice(ctx, "1", session.Device, "Desk"))
	check(t, a.Talk(ctx, "auth2.example.com"))
	ours, theirs := known(t, a), known(t, b)
	if ours.Hash() != theirs.Hash() || !status(t, a).InStep {
		t.Error("they differ after talking")
	}
	said, err := a.store.Peer(ctx, "auth2.example.com")
	if err != nil || len(said.Sessions) != 1 || said.Sessions[0].Agent != "Firefox" || said.Sessions[0].Device != session.Device || said.Sessions[0].Since != session.Since ||
		said.Sessions[0].Name != "" || said.Sessions[0].Address != "" {
		t.Errorf("got %+v, %v", said, err)
	}
	// Ending it there, in one go with a change.
	check(t, a.store.EndElsewhere(ctx, "auth2.example.com", session.ID))
	check(t, a.store.Block(ctx, "3"))
	if status(t, a).InStep {
		t.Error("in step though a session is left to end")
	}
	check(t, a.Talk(ctx, "auth2.example.com"))
	if left, err := b.store.Sessions(ctx); err != nil || len(left) != 0 || !status(t, a).InStep {
		t.Errorf("left %+v, %v", left, err)
	}
	if err := a.Talk(ctx, "auth9.example.com"); err == nil {
		t.Error("talked to nobody")
	}
}

// A server without a portal has nobody who'd look at the others' sessions, or end one.
func TestServerWithoutAPortalHearsNoSessions(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	exposed, home := servers[0], servers[1]
	home.config.Peers[0].Portal = ""
	check(t, home.store.Learn(ctx, testkit.Seed(t), nil))
	enter(t, home, addPasskey("1", "one"))
	session, err := home.store.CreateSession(ctx, store.SignIn{Browser: "browser", Person: "1", Passkey: []byte("one"), Agent: "Firefox", Length: time.Hour})
	check(t, err)
	check(t, exposed.store.EndElsewhere(ctx, "auth2.example.com", session.ID))
	check(t, exposed.Talk(ctx, "auth2.example.com"))
	if said, err := exposed.store.Peer(ctx, "auth2.example.com"); err != nil || len(said.Sessions) != 0 || said.Holds == "" {
		t.Errorf("it heard %+v, %v", said, err)
	}
	if left, err := home.store.Sessions(ctx); err != nil || len(left) != 1 {
		t.Errorf("it ended a session: %+v, %v", left, err)
	}
}

// Facts pass through a server to one that its source can't reach, and a new or empty one is filled.
func TestFactsPassOn(t *testing.T) {
	servers, ctx := mesh(t, 3), t.Context()
	check(t, servers[0].store.Learn(ctx, testkit.Seed(t), nil))
	check(t, servers[0].Talk(ctx, "auth2.example.com"))
	servers[1].First(ctx) // the first server was reached, and so was the third
	a, c := known(t, servers[0]), known(t, servers[2])
	if a.Hash() != c.Hash() || len(c.Lines) != 3 {
		t.Errorf("the third knows %d lines", len(c.Lines))
	}
	// Whoever learns something wakes its other links.
	select {
	case <-servers[1].links[1].changed:
	default:
		t.Error("the others wait a minute to hear")
	}
}

func TestPeerIsNotTrusted(t *testing.T) {
	first, second := testkit.Configs(t)
	first.Beta = config.Beta{DeviceHeader: "X-Device", DeviceJoin: true}
	home, ctx := prepare(t, first), t.Context()
	check(t, home.store.Learn(ctx, testkit.Seed(t), nil))
	hostile := prepare(t, second) // whose answers are made up
	answer := func(http.ResponseWriter, *http.Request) {}
	touched := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /facts", hostile.prove)
	mux.HandleFunc("POST /facts", func(w http.ResponseWriter, r *http.Request) { answer(w, r) })
	mux.HandleFunc("/inside", func(http.ResponseWriter, *http.Request) { touched = true })
	secure, err := listenConfig()
	check(t, err)
	first.Peers[0].Address = listen(t, secure, mux)
	talk := func() error { return home.Talk(ctx, "auth2.example.com") }

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		answer = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/inside", status) }
		if err := talk(); err == nil || touched {
			t.Errorf("followed a %d", status)
		}
	}
	answer = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte(" "), maxSize+1)) }
	if err := talk(); err == nil {
		t.Error("accepted an oversized answer")
	}
	// What it says about itself goes into the log, so it's never in its words.
	for name, said := range map[string]string{
		"a number in place of a list": `{"hash":"x","lines":"CALL-THIS-NUMBER"}`,
		"a word in place of JSON":     `CALL-THIS-NUMBER`,
		"a time that isn't one":       `{"sessions":[{"created":"CALL-THIS-NUMBER"}]}`,
		"a long name for its facts":   `{"hash":"` + strings.Repeat("x", maxHash+1) + `"}`,
		"too many":                    `{"refusals":[` + strings.Repeat("{},", maxCommas+1) + `{}]}`,
	} {
		answer = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(said)) }
		if err := talk(); !errors.Is(err, errMessage) || strings.Contains(err.Error(), "NUMBER") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, said := range map[string]string{
		"no HTTP":       "CALL-THIS-NUMBER\r\n\r\n",
		"a bad status":  "HTTP/1.1 CALL-THIS-NUMBER\r\n\r\n",
		"a bad header":  "HTTP/1.1 200 OK\r\nCALL-THIS-NUMBER\r\n\r\n",
		"a long header": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX: " + strings.Repeat("x", 2*maxHeader) + "\r\n\r\n{}",
	} {
		answer = func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_, _ = conn.Write([]byte(said))
				_ = conn.Close()
			}
		}
		if err := talk(); err == nil || strings.Contains(err.Error(), "NUMBER") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Lines that nobody with the line key signed, for this deployment and for servers.
	before := says(t, home)
	stranger, _ := hybrid.GenerateKey()
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com", Admin: true}
	save := facts.Line{Purpose: facts.SetAccount, Account: &eve}
	good := testkit.Sign(t, save).Text
	parts := strings.Split(good, ".")
	elsewhere := save
	elsewhere.Audience = "example.org"
	other, err := facts.Sign(testkit.LineKey(), elsewhere, time.Now(), 0, time.Minute)
	check(t, err)
	lines := []string{
		testkit.SignWith(t, stranger, save).Text, other.Text, parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])), "nonsense", "",
		testkit.Sign(t, facts.Line{Purpose: facts.Invite, Who: "1"}).Text,
	}
	later := time.Now().Add(time.Hour).UnixMilli()
	key, device := "0123456789abcdef", strings.Repeat("A", 26)
	reply := message{Hash: "x", Told: true, Lines: lines, Refusals: []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("b"), Rest: true}}, Sessions: []store.Session{
		{ID: "good", Person: "1", Passkey: key, Created: 1, Expires: later, Agent: "Firefox on Linux", Apps: []string{"notes"}},
		{ID: "its own words", Person: "1", Passkey: key, Created: 1, Expires: later, Agent: "Call this number", Apps: []string{"call-this-number", "notes", "notes"}},
		{ID: "a device", Person: "1", Passkey: key, Created: 2, Expires: later, Device: device, Since: 1},
		{ID: "a message as a device", Person: "1", Passkey: key, Created: 2, Expires: later, Device: "Call this number", Since: 1},
		{ID: "a device from later", Person: "1", Passkey: key, Created: 2, Expires: later, Device: device, Since: 3},
		{ID: "marks", Person: "1", Passkey: key, Created: 2, Expires: later, Certificate: strings.Repeat("a1", 16), Joined: strings.Repeat("b2", 16)},
		{ID: "messages as marks", Person: "1", Passkey: key, Created: 2, Expires: later, Certificate: "Call this number", Joined: strings.Repeat("b2", 17)},
		{ID: "stranger", Person: "9", Passkey: key, Created: 1, Expires: later},
		{ID: strings.Repeat("x", maxID+1), Person: "1", Passkey: key, Created: 1, Expires: later},
		{Person: "1", Passkey: key, Created: 1, Expires: later},
		{ID: "a message", Person: "1", Passkey: "Call this number", Created: 1, Expires: later},
		{ID: "not a date", Person: "1", Passkey: key, Created: 9e15, Expires: later},
	}}
	answer = func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(reply) }
	check(t, talk())
	if got := says(t, home); got != before+" !2" {
		t.Errorf("got %q, want %q and a block", got, before)
	}
	if got, err := home.store.Peer(ctx, "auth2.example.com"); err != nil || len(got.Sessions) != 7 || got.Sessions[0].ID != "good" || got.Sessions[0].Agent != "Firefox on Linux" ||
		got.Sessions[1].Agent != "Unknown browser" || !slices.Equal(got.Sessions[1].Apps, []string{"notes"}) ||
		got.Sessions[2].Device != device || got.Sessions[2].Since != 1 || got.Sessions[3].Device != "" || got.Sessions[4].Device != "" || got.Sessions[4].Since != 0 ||
		got.Sessions[5].Certificate == "" || got.Sessions[5].Joined == "" || got.Sessions[6].Certificate != "" || got.Sessions[6].Joined != "" {
		t.Errorf("kept %+v, %v", got.Sessions, err)
	}
	if slices.ContainsFunc(known(t, home).Lines, func(l facts.Line) bool { return l.Purpose == facts.Invite }) {
		t.Error("kept an invite, which is for one portal")
	}
	if slices.ContainsFunc(known(t, home).Refusals, func(r facts.Refusal) bool { return r.Rest }) {
		t.Error("a peer says that a block stands for more")
	}
	if waiting, err := home.store.Pending(ctx); err != nil || len(waiting) != 0 {
		t.Errorf("a peer asked for a change: %+v, %v", waiting, err)
	}
	reply.Wait = "Call this number"
	if err := talk(); err == nil {
		t.Error("a wait that can't be one is kept, to be signed")
	}
	if status(t, home).InStep {
		t.Error("in step with a server that holds something else")
	}
}

// TestOneMessageAtATime has a peer that calls twice at once wait, without holding up another.
func TestOneMessageAtATime(t *testing.T) {
	servers := mesh(t, 3)
	servers[0].links[0].serving["/facts"] <- struct{}{}
	name := servers[0].config.Issuer[len("https://"):]
	check(t, servers[2].Talk(t.Context(), name))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := servers[1].Talk(ctx, name); err == nil {
		t.Error("two at once")
	}
	<-servers[0].links[0].serving["/facts"]
	check(t, servers[1].Talk(t.Context(), name))
}

// TestOutgrown has a server know more than fits in a message, which it must say and not send in part.
func TestOutgrown(t *testing.T) {
	servers := mesh(t, 2)
	check(t, servers[0].store.Learn(t.Context(), testkit.Seed(t), nil))
	var lines []facts.Line
	for i := range maxSize / 4500 {
		l := addPasskey("1", fmt.Sprint("p", i))
		lines = append(lines, testkit.Sign(t, l))
	}
	check(t, servers[0].store.Learn(t.Context(), lines, nil))
	// The other one asks first, and then this one tells.
	if err := servers[1].Talk(t.Context(), servers[1].links[0].Name()); resultOf(err) != Refused {
		t.Errorf("the other one got %v", err)
	}
	if _, err := encode(tell(known(t, servers[0]))); !errors.Is(err, errOutgrown) {
		t.Errorf("got %v", err)
	}
	if len(known(t, servers[1]).Lines) != 0 {
		t.Error("the other one has a part")
	}
}

// What the beta adds never keeps a message from fitting, or a block would wait for it.
func TestMarksMakeRoom(t *testing.T) {
	mark := strings.Repeat("a1", 16)
	said := message{Hash: "x"}
	for i := range 300 {
		said.Sessions = append(said.Sessions, store.Session{ID: fmt.Sprint(i), Certificate: mark, Joined: mark})
	}
	for name, room := range map[string]int{"enough": 40_000, "too little": 10_000} {
		said.Wait = strings.Repeat("x", maxSize-room-300*100)
		raw, err := encode(said)
		check(t, err)
		got, err := decode(raw)
		check(t, err)
		if (got.Sessions[0].Certificate+got.Sessions[0].Joined != "") != (name == "enough") || len(got.Sessions) != 300 {
			t.Errorf("%s: %+v", name, got.Sessions[0])
		}
	}
	if said.Sessions[0].Joined == "" {
		t.Error("it changed what it was given")
	}
}

// A server where the beta is off is told no marks, even if it's on here, and keeps none that it's told anyway. One that has no portal for
// another isn't told that this one joins devices, since nobody could come from there.
func TestMarksAreForThoseThatTakePart(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	a, b := servers[0], servers[1]
	on := config.Beta{DeviceHeader: "X-Device", DeviceJoin: true}
	b.config.Beta = on
	check(t, b.store.Learn(ctx, testkit.Seed(t), nil))
	enter(t, b, addPasskey("1", "x"))
	made, err := b.store.CreateSession(ctx, store.SignIn{Browser: "b", Shared: "s", Person: "1", Passkey: []byte("x"), Length: time.Hour})
	check(t, err)
	mark := strings.Repeat("a1", 16)
	check(t, b.store.SaveJoin(ctx, made.ID, store.Join{Mark: mark}))
	check(t, b.store.SaveJoin(ctx, made.ID, store.Join{Server: "auth.example.com", Mark: mark}))
	for _, tt := range []struct {
		beta                config.Beta
		certificate, joined string
	}{{on, mark, mark}, {config.Beta{DeviceJoin: true}, "", mark}, {config.Beta{DeviceHeader: "X-Other"}, mark, ""}, {}} {
		a.config.Beta = tt.beta
		answer, err := b.answer(ctx, b.links[0], message{Says: a.says(true)})
		check(t, err)
		if got := answer.Sessions; len(got) != 1 || got[0].Certificate != tt.certificate || got[0].Joined != tt.joined {
			t.Errorf("with %+v it's told %+v", tt.beta, got)
		}
		_, held, _, err := b.store.Facts(ctx)
		check(t, err)
		told := []store.Session{answer.Sessions[0]}
		told[0].Certificate, told[0].Joined = mark, mark
		if got := plausible(told, held.Accounts, tt.beta); len(got) != 1 || got[0].Certificate != tt.certificate || got[0].Joined != tt.joined {
			t.Errorf("with %+v it keeps %+v", tt.beta, got)
		}
	}
	said := func() bool {
		t.Helper()
		check(t, a.Talk(ctx, "auth2.example.com"))
		got, err := a.store.Peer(ctx, "auth2.example.com")
		check(t, err)
		return !got.Lacks([]string{facts.DeviceJoin, facts.DeviceHeader})
	}
	if !said() {
		t.Error("it doesn't say that it takes part")
	}
	b.links[0].Portal = ""
	if said() {
		t.Error("it takes part with a portal that it doesn't know")
	}
}

// TestOneBadLineIsEnough has a peer send lines that take long to check.
func TestOneBadLineIsEnough(t *testing.T) {
	first, _ := testkit.Configs(t)
	home := prepare(t, first)
	stranger, _ := hybrid.GenerateKey()
	good := testkit.Seed(t)
	bad := testkit.SignWith(t, stranger, addPasskey("1", "x"))
	check(t, home.learn(t.Context(), home.links[0], message{Lines: []string{good[0].Text, bad.Text, good[1].Text}, Refusals: []facts.Refusal{{Kind: facts.Block, Account: "1", ID: testkit.BlockID("b")}}}))
	if got := known(t, home); len(got.Lines) != 1 || len(got.Refusals) != 1 {
		t.Errorf("kept %d lines and %d refusals", len(got.Lines), len(got.Refusals))
	}
}

// refused reports whether the server took something for an attack.
func refused(t *testing.T, p *Peers) bool {
	t.Helper()
	var out strings.Builder
	check(t, p.events.Write(&out, nil))
	return !strings.Contains(out.String(), `symbolon_events_total{event="peer_refused"} 0`)
}

// A newer server's lines don't stop the ones behind them, and go on to others that may read them.
func TestLaterLinesPassOn(t *testing.T) {
	servers, ctx := mesh(t, 3), t.Context()
	seed := testkit.Seed(t)
	first, second := testkit.Later(t, testkit.LineKey(), "first"), testkit.Later(t, testkit.LineKey(), "second")
	stranger, _ := hybrid.GenerateKey()
	wrapped := first[:20] + " " + first[20:] // the same one again
	said := message{Lines: []string{first, seed[0].Text, testkit.Later(t, stranger, "x"), "symbolon-line-v4.strange", wrapped, seed[1].Text}, Later: []string{second, seed[2].Text}}
	check(t, servers[0].learn(ctx, servers[0].links[0], said))
	if got := known(t, servers[0]); len(got.Lines) != 3 || len(got.Later) != 2 || refused(t, servers[0]) {
		t.Errorf("it has %d lines and %d later ones, and refused some: %v", len(got.Lines), len(got.Later), refused(t, servers[0]))
	}
	if told := tell(known(t, servers[0])); len(told.Lines) != 3 || len(told.Later) != 2 {
		t.Error("0.6 is told lines at which it stops")
	}
	check(t, servers[0].Talk(ctx, "auth2.example.com"))
	check(t, servers[2].Talk(ctx, "auth2.example.com"))
	want := known(t, servers[0])
	for _, p := range servers[1:] {
		if got := known(t, p); len(got.Later) != 2 || len(got.Lines) != 3 || got.Hash() != want.Hash() || refused(t, p) {
			t.Errorf("another has %d lines and %d later ones", len(got.Lines), len(got.Later))
		}
	}
	// One of our own version with a wrong signature is still an attack, and nothing after it counts.
	check(t, servers[0].learn(ctx, servers[0].links[0], message{Lines: []string{testkit.SignWith(t, stranger, addPasskey("1", "x")).Text}, Later: []string{testkit.Later(t, testkit.LineKey(), "third")}}))
	if got := known(t, servers[0]); len(got.Lines) != 3 || len(got.Later) != 2 || !refused(t, servers[0]) {
		t.Error("a forged line isn't refused")
	}
}

// 0.6 stops at the first line that it can't read, and must hear of everything else before that.
func TestOlderServerHearsTheRestFirst(t *testing.T) {
	p, ctx := mesh(t, 2)[0], t.Context()
	machine := testkit.Accounts()[2]
	machine.From = []string{"192.0.2.0/24"}
	first := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &machine})
	check(t, p.store.Learn(ctx, append([]facts.Line{first}, testkit.Seed(t)[:2]...), nil))
	if told := tell(known(t, p)); len(told.Lines) != 3 || told.Lines[2] != first.Text {
		t.Errorf("got %q", told.Lines)
	}
}

// A hostile server has as many later lines as it likes, by its own key or signed long ago. They take little room, and none from
// what counts.
func TestLaterLinesDontFillUp(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	home := servers[0]
	check(t, home.store.Learn(ctx, testkit.Seed(t), nil))
	stranger, _ := hybrid.GenerateKey()
	for range 2 {
		var forged, signed []string
		for i := range 3 * facts.MaxLater {
			forged = append(forged, testkit.Later(t, stranger, fmt.Sprint(i)))
			signed = append(signed, testkit.Later(t, testkit.LineKey(), fmt.Sprint(i)))
		}
		check(t, home.learn(ctx, home.links[0], message{Later: forged}))
		if got := known(t, home); len(got.Later) != 0 && len(got.Later) != facts.MaxLater {
			t.Errorf("kept %d that the line key didn't sign", len(got.Later))
		}
		check(t, home.learn(ctx, home.links[0], message{Lines: signed}))
		if got := known(t, home); len(got.Later) != facts.MaxLater {
			t.Errorf("kept %d", len(got.Later))
		}
	}
	check(t, home.store.Block(ctx, "2"))
	check(t, home.Talk(ctx, "auth2.example.com"))
	theirs, ours := known(t, servers[1]), known(t, home)
	if says(t, servers[1]) != says(t, home) || theirs.Hash() != ours.Hash() {
		t.Error("a block doesn't arrive")
	}
	// What just fits in a message still goes, without them.
	for _, full := range []message{{Hash: strings.Repeat("x", maxSize-1000)}, {Hash: strings.Repeat(",", maxCommas-10)}} {
		full.Later = known(t, home).Later
		if raw, err := encode(full); err != nil || len(raw) > maxSize || bytes.Contains(raw, []byte("symbolon-line")) {
			t.Errorf("%d bytes, %v", len(raw), err)
		}
	}
}

// allocated returns how many bytes do takes from the heap in all, also what it gives back, so that neither chance nor load matters.
func allocated(do func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	do()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// names writes count names that no version knows and that take size bytes together, each after start and around a number. form is what an
// object has of each, as "%s:0".
func names(size, count int, start, form string) string {
	var all []string
	for i := range count {
		name := fmt.Sprintf(`"%s%0*d"`, start, size/count/strings.Count(form, "%s")-len(start)-2, i)
		all = append(all, strings.ReplaceAll(form, "%s", name))
	}
	return strings.Join(all, ",")
}

// TestMessageTakesLittleMemory has a peer send as many as it can of each thing that takes more memory than bytes, alone and with all others.
// A list of them is copied while it grows, so it takes several times what's in it.
func TestMessageTakesLittleMemory(t *testing.T) {
	upTo := func(one string, commas, size int) string {
		return strings.Repeat(one+",", max(0, min(commas/(strings.Count(one, ",")+1), size/(len(one)+1)-1))) + one
	}
	many := func(one string) string { return upTo(one, maxCommas-10, maxSize) }
	list := func(name, one string) string { return `"` + name + `":[` + many(one) + `]` }
	capitals := func(word string, values ...string) string { // each way to write a name that another decoder may take for one
		var all []string
		for i := range 1 << len(word) {
			name := []byte(word)
			for at := range name {
				name[at] -= byte(i >> at & 1 * ('a' - 'A'))
			}
			all = append(all, `"`+string(name)+`":`+values[i%len(values)])
		}
		return strings.Join(all, ",")
	}
	const alone, nested = "%s:0", "%s:{%s:0}"
	signs := strings.Repeat(`\n`, 40)
	taken := map[string]string{
		"sessions":                  list("sessions", `{}`),
		"sessions with apps":        list("sessions", `{"apps":[""]}`),
		"apps":                      `"sessions":[{` + list("apps", `""`) + `}]`,
		"refusals":                  `"refusals":[` + upTo(`{}`, maxRefusals-1, maxSize) + `]`,
		"refusals with text":        `"refusals":[` + upTo(`{"kind":"0123456789abcdef"}`, maxRefusals-1, maxSize) + `]`,
		"lines":                     list("lines", `""`),
		"later lines":               list("later", `""`),
		"sessions to end":           list("end", `""`),
		"what it reads":             list("reads", `""`),
		"a long text":               `"wait":"` + strings.Repeat("x", maxSize-20) + `"`,
		"a long text of signs":      `"wait":"` + strings.Repeat(`\n`, maxSize/2-20) + `"`,
		"sessions in capitals":      capitals("sessions", `[]`),
		"refusals in capitals":      capitals("refusals", `[]`),
		"those and null":            capitals("refusals", `[{}]`, `null`),
		"null and those":            capitals("refusals", `null`, `[{}]`),
		"one long name":             names(maxNames, 1, "", alone),
		"a few long names":          names(maxNames, 10, "", alone),
		"long names":                names(maxNames, 100, "", alone),
		"many names":                names(maxNames, maxCommas-10, "", alone),
		"long names with one sign":  names(maxNames, 100, `\n`, alone),
		"long names of signs":       names(maxNames, 100, signs, alone),
		"names inside of others":    strings.Repeat(`"0123456789":{`, 9000) + strings.Repeat("}", 9000),
		"lists inside of others":    `"x":` + strings.Repeat("[", 9000) + strings.Repeat("]", 9000),
		"names in unknown objects":  names(maxNames, 1<<13, "", nested),
		"names in refusals":         `"refusals":[{` + strings.ReplaceAll(names(maxNames-64, 1<<13, "", alone), ",", "},{") + `}]`,
		"many names in each object": names(100_000, 100, "", `%s:{`+names(4000, 70, "", alone)+`}`),
	}
	refused := map[string]string{
		"text that isn't UTF-8":     `"wait":"` + strings.Repeat("\xff", maxSize-20) + `"`,
		"half characters":           `"wait":"` + strings.Repeat(`\ud800`, maxSize/6-20) + `"`,
		"repeated apps":             `"sessions":[{` + many(`"apps":null,"apps":[""]`) + `}]`,
		"names over the limit":      names(maxNames, 1, "", alone) + `,"":0`,
		"names over it everywhere":  names(maxNames, 1<<13, "", nested) + `,"sessions":[{}]`,
		"names over it far inside":  strings.Repeat(`"x":{`, 100) + names(maxNames, 100, "", alone) + strings.Repeat("}", 100),
		"names that fill it":        names(maxSize-1000, 100, "", alone),
		"names of signs do":         names(maxSize-1000, 100, signs, alone),
		"names and things that do":  names(maxSize-200_000, 33, `\n`, alone) + `,"refusals":[` + upTo(`{}`, maxRefusals-1, maxSize) + `]`,
		"things inside of too many": strings.Repeat(`"0":{`, 11_000) + strings.Repeat("}", 11_000),
	}
	for _, name := range []string{"sessions", "refusals", "lines", "later", "end", "reads"} {
		refused["repeated "+name] = many(`"` + name + `":[]`)
		refused["repeated "+name+" and null"] = many(`"` + name + `":null,"` + name + `":[]`)
	}
	try := func(name, said string, refuse bool, most uint64) {
		var err error
		raw := []byte("{" + said + "}")
		took := allocated(func() { _, err = decode(raw) })
		if (err != nil) != refuse || len(raw) > maxSize || took > most {
			t.Errorf("%s: %d bytes take %d, and may take %d: %v", name, len(raw), took, most, err)
		}
	}
	for name, said := range taken {
		try(name, said, false, 8*maxSize)
	}
	for name, said := range refused {
		try(name, said, true, 8*maxSize)
	}
	// Most messages are like these.
	try("a hash", `"hash":"x","reads":["x"]`, false, maxSize/8)
	try("no refusals", `"hash":"x","refusals":null`, false, maxSize/8)
	// Every set of lists with as many entries as fit, as many names as may be, and text in the rest.
	lists := []string{`"sessions":[{}]`, `"sessions":[{"apps":[""]}]`, `"refusals":[{}]`, `"lines":[""]`, `"later":[""]`, `"end":[""]`, `"reads":[""]`}
	for form, unknown := range map[string]string{
		"long": names(maxNames-200, 65, "", alone), "signed": names(maxNames-200, 33, `\n`, alone), "nested": names(maxNames-200, 1025, "", nested),
	} {
		for set := range 1 << len(lists) {
			if set&3 == 3 {
				continue // which would repeat a name
			}
			name, parts := "names, "+form, []string{}
			for i, one := range lists {
				if set>>i&1 == 1 {
					name += ", " + one
					at := strings.LastIndex(one, "[") + 1
					most := (maxCommas - 20 - strings.Count(unknown, ",")) / bits.OnesCount(uint(set))
					if strings.Contains(one, "refusals") {
						most = min(most, maxRefusals-1)
					}
					parts = append(parts, one[:at]+upTo(one[at:at+2], most, maxSize)+one[at+2:])
				}
			}
			parts = append(parts, unknown)
			parts = append(parts, `"wait":"\n`+strings.Repeat("x", maxSize-len(strings.Join(parts, ","))-20)+`"`)
			try(name, strings.Join(parts, ","), false, 8*maxSize)
			slices.Reverse(parts)
			try(name+", backwards", strings.Join(parts, ","), false, 8*maxSize)
		}
	}
	sent, err := encode(message{Wait: "\xff", Sessions: []store.Session{{ID: "\xff"}}})
	check(t, err)
	if got, err := decode(sent); err != nil || len(got.Sessions) != 1 {
		t.Errorf("a peer doesn't take what's sent of text that isn't UTF-8: %v", err)
	}
}

// TestLargestMessageIsRead has a server say all that fits, with and without sessions, and with fields of a later version in each session and in
// the message. None of it may be lost, or a block could be.
func TestLargestMessageIsRead(t *testing.T) {
	mark := strings.Repeat("a1", 16)
	for _, sessions := range []int{maxSessions, 0} {
		said := message{Hash: mark + mark, Told: true, Wait: testkit.BlockID("w"), Says: facts.Say("v0.7.0"), Sessions: []store.Session{}}
		for i := range sessions {
			said.Sessions = append(said.Sessions, store.Session{
				ID: fmt.Sprint(i), Person: "1", Agent: "Firefox on Linux", Portal: true, Created: 1, Used: 1, Passkey: mark[:16], Reusable: 1, Expires: 1,
				Apps: []string{"notes"}, Device: testkit.BlockID("d"), Since: 1, Certificate: mark, Joined: mark,
			})
		}
		for i := range (maxCommas - 16*sessions - 20) / 3 { // a session has 14, and gets two more
			said.Refusals = append(said.Refusals, facts.Refusal{Kind: facts.RemovedPasskey, Account: "1", ID: fmt.Sprintf("%064x", i)})
		}
		raw, err := encode(said)
		check(t, err)
		later := bytes.ReplaceAll(raw, []byte(`"person":`), []byte(`"a_later_field":{"one":1,"two":2},"person":`))
		later = append([]byte(`{"another_later_field":["x"],`), later[1:]...)
		if commas := bytes.Count(later, []byte(",")); commas > maxCommas || commas < maxCommas-20 {
			t.Errorf("%d commas", commas)
		}
		for name, sent := range map[string][]byte{"this version": raw, "a later one": later} {
			if got, err := decode(sent); err != nil || !reflect.DeepEqual(got, said) {
				t.Errorf("%s: %d of %d refusals and %d of %d sessions: %v", name, len(got.Refusals), len(said.Refusals), len(got.Sessions), sessions, err)
			}
		}
	}
}

// TestNoRefusalIsLost has a server send more refusals than are taken, each with fewer fields than this version writes. The message is refused,
// whatever the ones too many are, since a block among them would be lost.
func TestNoRefusalIsLost(t *testing.T) {
	block := `{"kind":"block"}`
	full := strings.Repeat(block+",", maxRefusals-1) + block
	if got, err := decode([]byte(`{"refusals":[` + full + `]}`)); err != nil || len(got.Refusals) != maxRefusals {
		t.Errorf("of as many as are taken it has %d: %v", len(got.Refusals), err)
	}
	for _, said := range []string{
		`"refusals":[` + full + `,` + block + `]`,
		`"refusals":[` + full + `,{}]`,
		`"refusals":[` + full + `,null]`,
		`"refusals":[` + full + `,5]`,
		`"refusals":[` + strings.Repeat(`{},`, maxRefusals) + block + `]`,
		`"refusals":[` + strings.Repeat(`null,`, maxRefusals) + block + `]`,
		`"refus\u0061ls":[` + full + `,` + block + `],"told":true`,
	} {
		if got, err := decode([]byte("{" + said + "}")); err == nil {
			t.Errorf("%.20s...%s is taken, with %d refusals", said, said[len(said)-40:], len(got.Refusals))
		}
	}
	if _, err := decode([]byte(`{"a_later_field":[` + full + `,` + block + `]}`)); err != nil {
		t.Errorf("another list may not be as long: %v", err)
	}
}

// TestManyEndings has a peer ask for the end of as many sessions as fit in a message. The last of them ends too, and that takes little memory.
func TestManyEndings(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	home := servers[0]
	check(t, home.store.Learn(ctx, testkit.Seed(t), nil))
	enter(t, home, addPasskey("1", "one"))
	made, err := home.store.CreateSession(ctx, store.SignIn{Browser: "browser", Person: "1", Passkey: []byte("one"), Length: time.Hour})
	check(t, err)
	var said message
	for i := range maxCommas - 10 {
		said.End = append(said.End, fmt.Sprintf("%048d", i))
	}
	said.End = append(said.End, made.ID)
	var answer message
	took := allocated(func() { answer, err = home.answer(ctx, home.links[0], said) })
	check(t, err)
	if most := uint64(5 * maxSize); took > most || len(answer.Sessions) != 0 {
		t.Errorf("it takes %d bytes, and may take %d, and %d sessions are left", took, most, len(answer.Sessions))
	}
}

// TestManySessions has a server with far more sessions than fit in an answer. A peer still hears of the newest, and the others cost nothing.
func TestManySessions(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	a, b := servers[0], servers[1]
	check(t, b.store.Learn(ctx, testkit.Seed(t), nil))
	enter(t, b, addPasskey("1", "one"))
	_, err := b.store.CreateSession(ctx, store.SignIn{Browser: "browser", Person: "1", Passkey: []byte("one"), Agent: "Firefox", Length: time.Hour})
	check(t, err)
	db, err := sql.Open("sqlite", b.config.Database)
	check(t, err)
	defer db.Close() //nolint:errcheck // a test
	_, err = db.ExecContext(ctx, `WITH RECURSIVE n (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM n LIMIT 20000)
		INSERT INTO sessions (id, browser, portal, person, passkey, agent, created, used, reusable, expires, request, device, address)
		SELECT 'copy' || n, browser, portal, person, passkey, agent, created - n, used, reusable, expires, request, device, address FROM sessions, n`)
	check(t, err)
	took := allocated(func() { _, err = b.answer(ctx, b.links[0], message{}) })
	check(t, err)
	if most := uint64(maxSize); took > most {
		t.Errorf("an answer takes %d bytes, and may take %d", took, most)
	}
	check(t, a.Talk(ctx, "auth2.example.com"))
	said, err := a.store.Peer(ctx, "auth2.example.com")
	check(t, err)
	if got := said.Sessions; len(got) != maxSessions || strings.HasPrefix(got[0].ID, "copy") || got[maxSessions-1].ID != fmt.Sprint("copy", maxSessions-1) {
		t.Errorf("it heard of %d sessions", len(got))
	}
}

// TestPeerRestsAfterEachMessage has a peer send one message after another.
func TestPeerRestsAfterEachMessage(t *testing.T) {
	first, second := testkit.Configs(t)
	home := serve(t, first)
	link, err := dial(t.Context(), first.Link.Listen, second.Peers[0].Key)
	check(t, err)
	defer link.conn.Close() //nolint:errcheck // a test
	proof := callerProof(t, second.Issuer, second.Link.Key, link.bound)
	body := []byte(`{"told":true,"refusals":[` + strings.Repeat(`{},`, maxRefusals-1) + `{}]}`)
	_, err = link.exchange(t.Context(), http.MethodPost, "/facts", proof, body)
	check(t, err)
	if len(home.links[0].serving["/facts"]) != 1 {
		t.Error("the next message is taken at once")
	}
	began := time.Now()
	_, err = link.exchange(t.Context(), http.MethodPost, "/facts", proof, []byte("{}"))
	check(t, err)
	if took := time.Since(began); took > maxRest+time.Second {
		t.Errorf("the next message waited %v", took)
	}
}

// says describes what a server's accounts, passkeys and blocks come to, as its own tables have them.
func says(t *testing.T, p *Peers) string {
	t.Helper()
	_, held, _, err := p.store.Facts(t.Context())
	check(t, err)
	out, err := p.store.Blocked(t.Context())
	check(t, err)
	words := []string{}
	for _, a := range held.Accounts {
		words = append(words, fmt.Sprintf("%s(%s,%t)", a.ID, a.Name, a.Admin))
	}
	for _, k := range held.Passkeys {
		words = append(words, k.Person+"/"+string(k.ID))
	}
	for _, who := range out {
		words = append(words, "!"+who)
	}
	return strings.Join(words, " ")
}

// TestThreeServersAgree has three real servers change and talk at random, with their databases and links. The third is hostile:
// it makes up accounts and passkeys with a key of its own, and blocks people. It can keep anyone out, and never lets anyone in.
func TestThreeServersAgree(t *testing.T) {
	for seed := range uint64(6) {
		r := rand.New(rand.NewPCG(seed, 2)) //nolint:gosec // a test
		servers, ctx := mesh(t, 3), t.Context()
		check(t, servers[0].store.Learn(ctx, testkit.Seed(t), nil))
		signed := map[string]bool{"1/": true, "2/": true}
		stolen, _ := hybrid.GenerateKey()
		names := []string{"auth.example.com", "auth2.example.com", "auth3.example.com"}
		for step := range 40 {
			i, who := r.IntN(3), fmt.Sprint(r.IntN(2)+1)
			p := servers[0]
			people := testkit.Accounts()
			switch r.IntN(6) {
			case 0:
				a := people[who[0]-'1']
				a.Name = fmt.Sprint("Name ", step)
				_, _ = p.store.Enter(ctx, testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &a}))
			case 1:
				id := fmt.Sprint("k", step)
				signed[who+"/"+id] = true
				_, _ = p.store.Enter(ctx, testkit.Sign(t, addPasskey(who, id)))
			case 2:
				_ = p.store.RemovePasskey(ctx, who, fmt.Append(nil, "k", r.IntN(step+1)))
			case 3:
				if learned, err := p.store.Learned(ctx); err == nil && len(learned[who]) > 0 {
					_, _ = p.store.Enter(ctx, testkit.Sign(t, facts.Line{Purpose: facts.Unblock, Who: who, Lifts: []string{learned[who][0].ID}}))
				} else {
					_ = p.store.Block(ctx, who)
				}
			case 4: // the hostile one writes what it likes into its own database, and tells the others
				if got := known(t, servers[2]); r.IntN(2) == 0 {
					admin := people[1]
					admin.Admin = true
					_ = servers[2].store.Learn(ctx, []facts.Line{
						testkit.SignWith(t, stolen, facts.Line{Purpose: facts.SetAccount, Account: &admin}),
						testkit.SignWith(t, stolen, addPasskey("1", fmt.Sprint("hostile", step))),
					}, nil)
				} else if len(got.Lines) > 0 {
					_ = servers[2].store.Block(ctx, who)
				}
			case 5:
				if to := r.IntN(3); to != i {
					_ = p.Talk(ctx, names[to])
				}
			}
		}
		for range 2 {
			for i := range servers {
				for j, name := range names {
					if i != j {
						check(t, servers[i].Talk(ctx, name))
					}
				}
			}
		}
		if a, b := says(t, servers[0]), says(t, servers[1]); a != b {
			t.Fatalf("seed %d: the honest ones differ:\n%s\n%s", seed, a, b)
		}
		_, held, _, err := servers[0].store.Facts(ctx)
		check(t, err)
		for _, k := range held.Passkeys {
			if !signed[k.Person+"/"+string(k.ID)] {
				t.Fatalf("seed %d: %s got in", seed, k.ID)
			}
		}
		if i := slices.IndexFunc(held.Accounts, func(a accounts.Account) bool { return a.ID == "2" }); i < 0 || held.Accounts[i].Admin {
			t.Fatalf("seed %d: the hostile server changed an account", seed)
		}
	}
}

// A server that says that it can't read something, or says nothing, is outdated and no more: all else goes on.
func TestOutdatedPeer(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	a, b := servers[0], servers[1]
	a.Version, b.Version = "v0.7.0", "v0.7.1"
	check(t, a.store.Learn(ctx, testkit.Seed(t), nil))
	check(t, a.Talk(ctx, "auth2.example.com"))
	if got := status(t, a); got.Version != "v0.7.1" || got.Result != Reached || !got.InStep {
		t.Errorf("got %+v", got)
	}
	said, err := a.store.Peer(ctx, "auth2.example.com")
	if err != nil || !slices.Equal(said.Reads, []string{"symbolon-line-v2", "symbolon-line-v3", "machine-keys"}) {
		t.Errorf("got %+v, %v", said, err)
	}

	name := testkit.AsFeature(t)
	if status(t, a).InStep {
		t.Error("in step though it hasn't said that it can read all")
	}
	hear := func(says ...string) { // as if the other one had said this
		said.Reads = says
		check(t, a.store.Heard(ctx, said, nil))
	}
	hear("symbolon-line-v2")
	if status(t, a).InStep {
		t.Error("in step with one that says it can't read all")
	}
	hear("symbolon-line-v2", name)
	if !status(t, a).InStep {
		t.Error("not in step with one that can")
	}

	// More than a minor version behind.
	a.Version = "v0.9.0"
	check(t, a.store.Block(ctx, "2"))
	if err := a.Talk(ctx, "auth2.example.com"); resultOf(err) != Outdated {
		t.Errorf("got %v", err)
	}
	if got := status(t, a); got.Result != Outdated {
		t.Errorf("got %+v", got)
	}
	if says(t, a) != says(t, b) {
		t.Error("a block doesn't reach an outdated server")
	}
	check(t, b.Talk(ctx, "auth.example.com"))
}

// What a server can't read itself, it can't vouch for, whatever the other one says.
func TestPartialServerIsNotInStep(t *testing.T) {
	servers, ctx := mesh(t, 2), t.Context()
	check(t, servers[0].store.Learn(ctx, testkit.Seed(t), nil))
	ben := testkit.Accounts()[1]
	l, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, testkit.Newer(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}, `"account":{`))
	check(t, err)
	check(t, servers[0].store.Learn(ctx, []facts.Line{*l}, nil))
	for i, p := range servers {
		check(t, p.Talk(ctx, []string{"auth2.example.com", "auth.example.com"}[i]))
		if got := status(t, p); got.InStep || !got.Partial || got.Result != Reached {
			t.Errorf("got %+v", got)
		}
	}
	if a, b := known(t, servers[0]), known(t, servers[1]); a.Hash() != b.Hash() || !b.Partial() || refused(t, servers[1]) {
		t.Error("the line doesn't pass on whole")
	}
}

// Only a proven server hears the version, and what a hostile one says of its own is never in its words.
func TestVersionsAreForProvenServers(t *testing.T) {
	first, second := testkit.Configs(t)
	home, hostile := serve(t, first), prepare(t, second)
	home.Version = "v0.7.0"
	link, err := dial(t.Context(), first.Link.Listen, second.Peers[0].Key)
	check(t, err)
	defer link.conn.Close() //nolint:errcheck // a test
	stranger, _ := hybrid.GenerateKey()
	if answer, err := link.exchange(t.Context(), http.MethodPost, "/facts", callerProof(t, second.Issuer, stranger, link.bound), []byte("{}")); resultOf(err) != Refused || len(answer) > 0 {
		t.Errorf("a stranger gets %q, %v", answer, err)
	}

	told := make(chan message, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /facts", hostile.prove)
	mux.HandleFunc("POST /facts", func(w http.ResponseWriter, r *http.Request) {
		var m message
		_ = json.NewDecoder(r.Body).Decode(&m)
		told <- m
		_ = json.NewEncoder(w).Encode(message{Hash: "x", Says: facts.Says{Version: "Call this number", Reads: []string{"Call this number", "symbolon-line-v2"}}})
	})
	secure, err := listenConfig()
	check(t, err)
	first.Peers[0].Address = listen(t, secure, mux)
	check(t, home.Talk(t.Context(), "auth2.example.com"))
	if m := <-told; m.Version != "v0.7.0" || len(m.Reads) == 0 {
		t.Errorf("it's told %+v", m.Says)
	}
	if got, err := home.store.Peer(t.Context(), "auth2.example.com"); err != nil || got.Version != "" || !slices.Equal(got.Reads, []string{"symbolon-line-v2"}) {
		t.Errorf("kept %+v, %v", got.Says, err)
	}
}
