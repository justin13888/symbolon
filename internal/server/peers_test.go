package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/web"
)

// pair starts two servers that reach each other. Only the first has accounts so far.
func pair(t *testing.T) (first, second *site) {
	t.Helper()
	a, b := testkit.Configs(t)
	first, second = upgraded(t, a, b)
	first.seed(t)
	return first, second
}

// talk has the first server tell the second everything, and learn what that knows.
func (s *site) talk(t *testing.T) {
	t.Helper()
	if err := s.peers.Talk(t.Context(), s.config.Peers[0].Name()); err != nil {
		t.Fatal(err)
	}
}

// TestTwoServers follows two people across both servers, each with a portal.
func TestTwoServers(t *testing.T) {
	first, second := pair(t)
	ada, adaKey := first.admin(t)
	_, benKey := first.member(t, "ben@example.com")
	first.talk(t)
	first.talk(t) // to hear that the last one arrived

	var now web.Status
	_, _, body := ada.get(testkit.Portal + "/api/status")
	if err := json.Unmarshal([]byte(body), &now); err != nil || len(now.Servers) != 2 || !now.Servers[0].Self || now.Servers[1].State != "in-step" || now.Servers[1].Portal != testkit.Portal2 {
		t.Errorf("the servers: %s", body)
	}
	if status, _, body := newBrowser(t, first.Server).get(testkit.Portal + "/api/status"); status != http.StatusUnauthorized || strings.Contains(body, "auth2") {
		t.Errorf("a stranger sees the servers: %d %s", status, body)
	}

	ben := newBrowser(t, second.Server)
	status, session := ben.signIn(testkit.Other, benKey)
	if status != http.StatusOK {
		t.Fatalf("signing in at the second: %d", status)
	}
	first.talk(t)
	var seen web.Session
	for _, person := range ada.portal().People {
		if person.ID == "2" && len(person.Sessions) == 1 {
			seen = person.Sessions[0]
		}
	}
	if seen.ID != session || seen.Where != "auth2.example.com" || seen.Passkey != "Laptop" {
		t.Errorf("the first shows %+v", seen)
	}
	in := ada.prove(testkit.Portal, "end-session", "auth2.example.com "+session, adaKey)
	in["session"], in["where"] = session, "auth2.example.com"
	if status := ada.post(testkit.Portal+"/api/sessions/end", in, nil); status != http.StatusOK {
		t.Fatalf("ending it: %d", status)
	}
	first.talk(t)
	if _, _, body := ben.get(testkit.Other + "/api/accounts"); strings.Contains(body, "ben@example.com") {
		t.Error("the session goes on")
	}
	// Its trail says whose it was, and only an admin sees the other server's address.
	ended := find(t, second.trail(t, 0), "session_ended", always)
	if ended.Person != "2" || ended.Target != session || ended.Peer != "auth.example.com" || ended.Client == "" {
		t.Errorf("got %+v", ended)
	}
	ben.signIn(testkit.Portal2, benKey)
	var history web.History
	if _, _, body := ben.get(testkit.Portal2 + "/api/history"); json.Unmarshal([]byte(body), &history) != nil || find(t, history.Entries, "session_ended", always).Client != "" {
		t.Errorf("got %s", body)
	}

	// The second portal takes changes too, and they reach the first.
	there := newBrowser(t, second.Server)
	if status, _ := there.signIn(testkit.Portal2, adaKey); status != http.StatusOK {
		t.Fatalf("signing in to the second portal: %d", status)
	}
	in = there.prove(testkit.Portal2, "block", "2", adaKey)
	in["person"] = "2"
	if status := there.post(testkit.Portal2+"/api/people/block", in, nil); status != http.StatusOK {
		t.Fatalf("blocking at the second: %d", status)
	}
	first.talk(t)
	if status, _ := newBrowser(t, first.Server).signIn(testkit.Issuer, benKey); status != http.StatusForbidden {
		t.Errorf("the blocked person signs in at the first: %d", status)
	}
	if status := there.post(testkit.Portal2+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusOK || second.approve(t) != 1 {
		t.Fatalf("unblocking at the second: %d", status)
	}
	first.talk(t)
	if status, _ := newBrowser(t, first.Server).signIn(testkit.Issuer, benKey); status != http.StatusOK {
		t.Errorf("the unblocked person can't sign in at the first: %d", status)
	}
}

// While the other server is gone, people still sign in to apps, and accounts, passkeys and blocks still change.
func TestWorksAlone(t *testing.T) {
	first, _ := pair(t)
	ada, adaKey := first.admin(t)
	first.talk(t)
	first.config.Peers[0].Address = free(t)
	_ = first.peers.Talk(t.Context(), "auth2.example.com")
	if all, err := first.peers.Status(t.Context()); err != nil || all[0].Result != peers.Unreachable {
		t.Fatalf("got %+v, %v", all, err)
	}

	account := testkit.Accounts()[1]
	account.Apps = map[string][]string{"notes": {"editor"}}
	if status := ada.suggest(fields{"account": account}); status != http.StatusOK || first.approve(t) != 1 {
		t.Errorf("changing an account: %d", status)
	}
	ben, benKey := first.member(t, "ben@example.com") // with a new passkey
	status, session := ben.signIn(testkit.Issuer, benKey)
	if status != http.StatusOK {
		t.Fatalf("signing in: %d", status)
	}
	got := first.token(t, testkit.Secret, "code", ben.open(ben.begin(), session)) // an app that the change lets them use
	if status, _ := first.userinfo(t, got.Access); status != http.StatusOK {
		t.Errorf("an app's token: %d", status)
	}
	in := ada.prove(testkit.Portal, "block", "2", adaKey)
	in["person"] = "2"
	if status := ada.post(testkit.Portal+"/api/people/block", in, nil); status != http.StatusOK {
		t.Errorf("blocking: %d", status)
	}
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusForbidden {
		t.Errorf("the blocked person signs in: %d", status)
	}
}

// Both servers call each other while pages and monitors ask how that went. The race detector sees a lock that's missing.
func TestEveryoneAsksAtOnce(t *testing.T) {
	first, second := pair(t)
	second.config.Peers[0].Address = first.config.Peers[0].Address // which is itself, so that fails
	var calls, asking sync.WaitGroup
	ctx, stop := context.WithCancel(t.Context())
	for _, s := range []*site{first, second} {
		for range 5 {
			calls.Go(func() { _ = s.peers.Talk(t.Context(), s.config.Peers[0].Name()) })
		}
		for range 2 {
			asking.Go(func() {
				for ctx.Err() == nil { // asking once would rarely meet the end of a call
					if _, err := s.peers.Status(t.Context()); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
	}
	calls.Wait()
	stop()
	asking.Wait()
	first.talk(t)
	if now, err := first.peers.Status(t.Context()); err != nil || now[0].Result != peers.Reached {
		t.Errorf("got %+v, %v", now, err)
	}
}

// A server without a portal has no way in for a line, a link or the approver, by its own name either.
func TestServerWithoutAPortal(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	c.Portal = nil
	s := &site{run(t, c), c}
	s.seed(t)
	b := newBrowser(t, s.Server)
	if status, _, _ := b.get(testkit.Portal + "/"); status != http.StatusMisdirectedRequest {
		t.Errorf("got %d", status)
	}
	for _, path := range []string{"/approver", "/join", "/line", "/api/portal", "/api/status"} {
		if status, _, _ := b.get(testkit.Issuer + path); status != http.StatusNotFound {
			t.Errorf("%s: %d", path, status)
		}
	}
	line := testkit.Sign(t, facts.Line{Purpose: facts.RemoveAccount, Who: "2"}).Text
	for path, body := range map[string]any{
		"/approver": fields{"lines": []string{line}}, "/api/lines/use": fields{"line": line}, "/api/invites/look": fields{"invite": "x"}, "/api/invites/begin": fields{"invite": "x"},
		"/api/invites/new": fields{"person": "2"}, "/api/changes/suggest": fields{"remove": "2"}, "/api/people/block": fields{"person": "2"},
	} {
		if status := b.post(testkit.Issuer+path, body, nil); status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", path, status)
		}
	}
}

// All servers share an rp_id, so a hostile one can have someone's passkey answer a prompt it fetched from another. The browser
// says where that was, and it counts nowhere else.
func TestAnswerFromAnotherServersPageIsRefused(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	for _, origin := range []string{testkit.Issuer, testkit.Portal} {
		var p prompt
		b.post(origin+"/api/sign-in/ask", nil, &p)
		if status := b.post(origin+"/api/sign-in", fields{"id": p.ID, "answer": json.RawMessage(key.Answer(t, testkit.Other, p.Options))}, nil); status != http.StatusForbidden {
			t.Errorf("%s: %d", origin, status)
		}
	}
}

// Moving the portal to another name under the RP ID changes nothing but where it answers.
func TestPortalMoves(t *testing.T) {
	const moved = "https://people.example.com"
	s := start(t)
	b, passkey := s.admin(t)
	_, session := b.signIn(testkit.Issuer, passkey)
	notes := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	mine := key()
	_, strict := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, s.ledger(t, b, session))
	access, refresh := strict["access_token"].(string), strict["refresh_token"].(string)
	had := b.keysOn()
	before, _, _, err := s.store.Facts(t.Context())
	if err != nil || len(had) != 1 {
		t.Fatal(had, err)
	}

	config, portal := *s.config, *s.config.Portal
	portal.URL, config.Portal = moved, &portal
	after := run(t, &config)
	b.client.Transport = after
	if now, _, wait, err := after.store.Facts(t.Context()); err != nil || wait != "" || !reflect.DeepEqual(now, before) {
		t.Errorf("the facts changed: %+v, %v", now, err)
	}

	// Apps notice nothing, and the browser is still signed in for them.
	if status, _ := after.userinfo(t, notes.Access); status != http.StatusOK {
		t.Errorf("an app's access token: %d", status)
	}
	if again := after.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", notes.Refresh); again.Access == "" {
		t.Errorf("an app's refresh token: %+v", again)
	}
	if status, _, _ := after.person(t, "DPoP", access, prove(t, mine, "GET", "/userinfo", "ath", ath(access))); status != http.StatusOK {
		t.Errorf("a strict app's access token: %d", status)
	}
	if _, got := after.call(t, "/oauth/token", []string{prove(t, mine, "POST", "/oauth/token")}, append(asLedger(t), "grant_type", "refresh_token", "refresh_token", refresh)...); got["access_token"] == nil {
		t.Errorf("a strict app's refresh token: %v", got)
	}
	b.open(b.begin(), session)

	// The old name is gone, with whatever was signed in there. A line is for the RP ID, so it still works.
	if status, _, _ := b.get(testkit.Portal + "/"); status != http.StatusMisdirectedRequest {
		t.Errorf("the old address: %d", status)
	}
	b.visit(moved + "/")
	if _, _, body := b.get(moved + "/api/portal"); strings.Contains(body, "ada@example.com") {
		t.Errorf("still signed in to the portal: %s", body)
	}
	line := testkit.Sign(t, facts.Line{Purpose: facts.Invite, Who: "ada"}).Text
	if status := b.post(moved+"/api/lines/use", fields{"line": line}, nil); status != http.StatusOK {
		t.Errorf("a line: %d", status)
	}

	// The passkey is the RP ID's, so it works there, but no longer from a page at the old name.
	var p prompt
	b.post(moved+"/api/sign-in/ask", nil, &p)
	if status := b.post(moved+"/api/sign-in", fields{"id": p.ID, "answer": json.RawMessage(passkey.Answer(t, testkit.Portal, p.Options))}, nil); status != http.StatusForbidden {
		t.Errorf("an answer from the old address: %d", status)
	}
	if status, _ := b.signIn(moved, passkey); status != http.StatusOK {
		t.Errorf("the passkey at the new address: %d", status)
	}
	if _, _, body := b.get(moved + "/api/portal"); !strings.Contains(body, had[0]) {
		t.Errorf("the portal lost the passkey: %s", body)
	}
}

// Someone blocked while this server was away must not find it open before it has asked the others.
func TestAsksTheOthersBeforeItServes(t *testing.T) {
	first, second := pair(t)
	first.talk(t)
	if err := second.store.Block(t.Context(), "2"); err != nil {
		t.Fatal(err)
	}
	listener := func() net.Listener {
		l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// The way to the other is slow.
	slow, real := listener(), first.config.Peers[0].Address
	first.config.Peers[0].Address = slow.Addr().String()
	t.Cleanup(func() { _ = slow.Close() })
	go func() {
		for {
			in, err := slow.Accept()
			if err != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
			out, err := new(net.Dialer).DialContext(context.Background(), "tcp", real)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	free := listener()
	first.config.Listen, first.config.InternalListen, first.Link = free.Addr().String(), "127.0.0.1:0", nil
	_ = free.Close()

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- first.Run(ctx) }()
	wait(t, func() bool {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", first.config.Listen)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	if out, err := first.store.Blocked(t.Context()); err != nil || len(out) != 1 {
		t.Errorf("it serves, and doesn't know who is blocked: %v, %v", out, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// An outdated server is told apart from one that's down: in the portal, the log and the metrics.
func TestOutdatedServerIsNotAFailure(t *testing.T) {
	first, second := pair(t)
	first.peers.Version, second.peers.Version = "v0.9.0", "v0.7.0"
	ada, _ := first.admin(t)
	out := logged(t)
	// round talks to the second as a running server does, until this event was counted, and returns how the portal then shows both.
	round := func(event string) (states []string) {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		var running sync.WaitGroup
		running.Go(func() { first.peers.Run(ctx) })
		wait(t, func() bool { return first.metric(t, "symbolon_events_total", "event", event) != "0" })
		_, _, body := ada.get(testkit.Portal + "/api/status")
		stop()
		running.Wait()
		var now web.Status
		if err := json.Unmarshal([]byte(body), &now); err != nil {
			t.Fatal(err)
		}
		for _, s := range now.Servers {
			states = append(states, s.State)
		}
		return states
	}
	if got := round("peer_outdated"); !slices.Equal(got, []string{"in-step", "outdated"}) {
		t.Errorf("the portal shows %q", got)
	}
	if first.metric(t, "symbolon_events_total", "event", "peer_failed") != "0" || strings.Contains(out.String(), "peer_failed") ||
		!strings.Contains(out.String(), `"event":"peer_outdated","peer":"auth2.example.com"`) {
		t.Errorf("logged as a failure: %s", out)
	}
	first.config.Peers[0].Address = free(t)
	if got := round("peer_failed"); !slices.Equal(got, []string{"in-step", "unreachable"}) {
		t.Errorf("once it's down, the portal shows %q", got)
	}
}

// suggested asks for a change at the first portal, and returns why it can't be made, or nothing.
func (b *browser) suggested(change fields) string {
	b.t.Helper()
	var out struct{ Detail string }
	if status := b.post(testkit.Portal+"/api/changes/suggest", change, &out); (status == http.StatusOK) != (out.Detail == "") {
		b.t.Fatalf("%d with %q", status, out.Detail)
	}
	return out.Detail
}

// A feature waits for every server in the list, and nothing else does. So one that lies about what it can read holds back no more, and
// that only until it's taken out.
func TestFeatureWaitsForEveryServer(t *testing.T) {
	first, _ := pair(t)
	ada, _ := first.admin(t)
	first.talk(t)
	testkit.AsFeature(t)
	ben := testkit.Accounts()[1]
	ben.Attributes = map[string]string{"team": "engines"}
	line := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	refused := func(when string) {
		t.Helper()
		if why := ada.suggested(fields{"account": ben}); !strings.Contains(why, "Upgrade first: auth2.example.com.") {
			t.Errorf("%s: %q", when, why)
		}
		// Nor by a line that was signed anyway.
		if status := newBrowser(t, first.Server).paste(line.Text); status != http.StatusConflict {
			t.Errorf("%s, a line gets %d", when, status)
		}
		public := httptest.NewServer(first.Public)
		defer public.Close()
		taken, err := approve.Server{Portal: testkit.Portal, Via: public.URL}.Send(t.Context(), testkit.LineKey(), []string{line.Text})
		if err != nil || !strings.Contains(taken.Refused[0], "auth2.example.com") {
			t.Errorf("%s, the approver gets %+v, %v", when, taken, err)
		}
		if a, err := first.store.Account(t.Context(), "2"); err != nil || len(a.Attributes) > 0 {
			t.Errorf("%s, it has it: %+v, %v", when, a, err)
		}
	}
	refused("before it says that it can")
	if err := first.store.Heard(t.Context(), store.Peer{Name: "auth2.example.com", Holds: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	refused("saying nothing")
	plain := testkit.Accounts()[1]
	plain.Name = "Benjamin"
	if why := ada.suggested(fields{"account": plain}); why != "" || first.approve(t) != 1 {
		t.Errorf("a change without it: %q", why)
	}

	first.talk(t)
	if why := ada.suggested(fields{"account": ben}); why != "" {
		t.Errorf("once it can: %q", why)
	}
	var written web.Written
	ada.post(testkit.Portal+"/api/changes/request", fields{"change": ada.portal().Changes[0].ID}, &written)
	held, err := approve.ReadRequest(written.Text)
	if err != nil {
		t.Fatal(err)
	}
	world, err := approve.Merge(testkit.LineKey().Public(), []*approve.Held{held}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if changes, problems := world.Changes(); len(changes) != 1 || len(problems) > 0 || held.Version != "" {
		t.Errorf("carried by hand: %+v, %q", changes, problems)
	}
	if first.approve(t) != 1 {
		t.Error("it can't be approved")
	}

	if err := first.store.Heard(t.Context(), store.Peer{Name: "auth2.example.com", Holds: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	ben.Name = "Ben again"
	if why := ada.suggested(fields{"account": ben}); why == "" {
		t.Error("it went back, and gets more of it")
	}
	first.config.Peers = nil
	if why := ada.suggested(fields{"account": ben}); why != "" {
		t.Errorf("without it: %q", why)
	}
}

// An approver gets no change that it would sign without a part, and neither does one that says nothing. It hears why.
func TestChangeIsWithheldFromAnOlderApprover(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	s := &site{run(t, c), c}
	s.seed(t)
	ada, _ := s.admin(t)
	name := testkit.AsFeature(t)
	features := facts.Features
	public := httptest.NewServer(s.Public)
	t.Cleanup(public.Close)
	// fetch asks as a build that knows the feature, or doesn't.
	fetch := func(knows bool) *approve.Held {
		t.Helper()
		facts.Features = nil
		if knows {
			facts.Features = features
		}
		header, err := approve.Prove(testkit.LineKey(), testkit.Portal, "v0.7.0", nil, time.Now())
		facts.Features = features
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Portal+approve.Path, nil)
		r.Header.Set(approve.Header, header)
		w := httptest.NewRecorder()
		s.Public.ServeHTTP(w, r)
		held := approve.Held{Portal: testkit.Portal}
		if err := json.Unmarshal(w.Body.Bytes(), &held); err != nil {
			t.Fatalf("%v in %s", err, w.Body)
		}
		return &held
	}
	ada2 := testkit.Accounts()[0]
	ada2.Attributes = nil // taking it away is a change that an older one wouldn't show either
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	for _, a := range []any{ada2, ben} {
		if why := ada.suggested(fields{"account": a}); why != "" {
			t.Fatal(why)
		}
	}
	seen := func(h *approve.Held) (whole, withheld int) {
		for _, p := range h.Pending {
			if p.Line.Account != nil {
				whole++
			} else if strings.Contains(string(p.Line.Purpose), "takes a newer symbolon approve") {
				withheld++
			}
		}
		return whole, withheld
	}
	old, now := fetch(false), fetch(true)
	if whole, withheld := seen(old); whole != 1 || withheld != 1 || len(old.Accounts) != 2 || len(old.Passkeys) != 0 || !slices.Equal(old.Needs, []string{name}) {
		t.Errorf("an older one gets %+v", old)
	}
	if whole, withheld := seen(now); whole != 2 || withheld != 0 || len(now.Accounts) != 3 || len(now.Passkeys) == 0 || len(now.Reads) != 4 {
		t.Errorf("a newer one gets %+v", now)
	}

	// Carried by hand, 0.6 takes the one for no request, and the other for one.
	requests := map[string]bool{}
	for _, one := range ada.portal().Changes {
		var written web.Written
		ada.post(testkit.Portal+"/api/changes/request", fields{"change": one.ID}, &written)
		requests[one.Account] = strings.HasPrefix(written.Text, "symbolon-request-v1.")
	}
	if requests["1"] || !requests["2"] {
		t.Errorf("0.6 reads %v", requests)
	}
}

// Going back leaves an account with something that this version can't read. Everyone stays in or out, and nothing of it is erased.
func TestAccountOfANewerVersionIsLeftAlone(t *testing.T) {
	first, second := pair(t)
	keys := people(t, first)
	ben := testkit.Accounts()[1]
	newer := testkit.Newer(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}, `"account":{`)
	if status := newBrowser(t, first.Server).paste(newer); status != http.StatusConflict {
		t.Errorf("a line that this server can't read all of gets %d", status)
	}
	l, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, newer)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.store.Learn(t.Context(), []facts.Line{*l}, nil); err != nil {
		t.Fatal(err)
	}
	first.talk(t)
	everyone(t, "with something newer", keys, "ada ben dee", first, second)

	ada := newBrowser(t, first.Server)
	ada.signIn(testkit.Portal, keys["ada"])
	ben.Name = "Benjamin"
	for name, change := range map[string]fields{"a new name": {"account": ben}, "a removal": {"remove": "2"}} {
		if why := ada.suggested(change); !strings.Contains(why, "Upgrade this server first") {
			t.Errorf("%s: %q", name, why)
		}
	}
	if err := first.store.Suggest(t.Context(), *l, "1"); err == nil {
		t.Error("a change that this version can't read all of")
	}
	var now web.Status
	_, _, body := ada.get(testkit.Portal + "/api/status")
	if err := json.Unmarshal([]byte(body), &now); err != nil || now.Servers[0].State != "outdated" || now.Servers[1].State != "unclear" {
		t.Errorf("the servers: %s", body)
	}
	w := httptest.NewRecorder()
	first.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	for _, want := range []string{"symbolon_outdated 1\n", "symbolon_peer_in_step{peer=\"auth2.example.com\"} 0\n", "symbolon_events_total{event=\"peer_refused\"} 0\n"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the metrics lack %q", want)
		}
	}

	// Keeping someone out needs nothing newer.
	first.keepOut(t, "2")
	first.talk(t)
	everyone(t, "blocked", keys, "ada dee", first, second)
	known, _, _, err := second.store.Facts(t.Context())
	if err != nil || !slices.ContainsFunc(known.Lines, func(l facts.Line) bool { return l.Text == newer }) {
		t.Errorf("the line is gone: %v", err)
	}
}
