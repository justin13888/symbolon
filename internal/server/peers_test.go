package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/peers"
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
	in := ada.prove(testkit.Portal, "end-session", session, adaKey)
	in["session"] = session
	if status := ada.post(testkit.Portal+"/api/sessions/end", in, nil); status != http.StatusOK {
		t.Fatalf("ending it: %d", status)
	}
	first.talk(t)
	if _, _, body := ben.get(testkit.Other + "/api/accounts"); strings.Contains(body, "ben@example.com") {
		t.Error("the session goes on")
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
