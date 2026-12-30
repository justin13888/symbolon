package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
	"github.com/justin13888/symbolon/internal/web"
)

// trail writes what waits, checks the chain, and returns every entry from the number on.
func (s *site) trail(t *testing.T, from int64) (all []trail.Entry) {
	t.Helper()
	s.Server.write(t.Context(), true)
	var c trail.Check
	end, _, err := s.store.Trail(t.Context(), "", func(text string) error {
		e, bad := c.Next(text)
		if bad != "" {
			t.Error(bad)
		}
		if strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("entry %d isn't plain: %q", e.Number, text)
		}
		if e.SID != "" && e.By != e.App && e.Event != "app_opened" && e.Event != "token_used" { // which has who asked
			t.Errorf("an app did it, and the limits are the person's: %s", text)
		}
		if e.Number >= from {
			all = append(all, e)
		}
		return nil
	})
	if bad := c.Finish(end); err != nil || len(bad) > 0 {
		t.Fatalf("the trail: %v, %q", err, bad)
	}
	return all
}

// cause returns who caused an entry, in the words of trail.md. It goes by what a request proves alone, and not by how the trail counts it.
func cause(e trail.Entry) string {
	switch {
	case e.By+e.Secret+e.Key != "" && (slices.Contains([]string{"code_replayed", "refresh_reused", "proof_replayed"}, e.Event) || e.Reason == "assertion_replayed"):
		return "copy"
	case e.By != "" && e.App != "":
		return "app"
	case e.By != "" && e.By != e.Person:
		return "admin"
	case e.Secret+e.Key != "":
		return "machine"
	case e.Event == "sign_in_failed" && e.Reason == "blocked" && e.Session == "":
		return "passkey"
	case e.Session != "":
		return "session"
	case e.Peer != "":
		return "server"
	case e.Event == "line_used" || e.Change != "":
		return "line"
	case e.Person != "" && (e.Event == "change_asked" || e.Purpose == "invite"):
		return "link"
	case e.Client == "": // which most of these tests leave out too
		return "(itself|stranger)"
	}
	return "stranger"
}

// causes fails if anyone caused an event here that trail.md doesn't say can. Every test of a server ends with it, so the document, and the tests of
// the limits that go by it, are held against all that the tests do.
func (s *Server) causes(t *testing.T) {
	t.Helper()
	text, err := os.ReadFile("../../docs/trail.md")
	if err != nil {
		t.Fatal(err)
	}
	s.write(context.Background(), true)
	_, _, _ = s.store.Trail(context.Background(), "", func(one string) error { // some tests break the database
		var e trail.Entry
		if err := json.Unmarshal([]byte(one), &e); err != nil || e.Times > 0 { // which has only what they have in common
			return err
		}
		who := cause(e)
		if who == "session" { // which a passkey began, and nothing in an entry says if it was used again
			who = "(session|passkey)"
		}
		if !regexp.MustCompile("(?m)^\\| [^|]*`" + e.Event + "`[^|]*\\|.*\\| ([a-z]+, )*" + who + "(, [a-z]+)* \\|$").Match(text) {
			t.Errorf("trail.md doesn't say that this is by %s: %s", who, one)
		}
		return nil
	})
}

// next returns the number that the trail's next entry gets.
func (s *site) next(t *testing.T) int64 {
	t.Helper()
	return int64(len(s.trail(t, 0)) + 1)
}

// elsewhere returns a browser at another address, which calls itself something else.
func (s *site) elsewhere(t *testing.T, address, agent string) *browser {
	t.Helper()
	b := newBrowser(t, s.Server)
	b.move(address, agent)
	return b
}

// move gives a browser another address and name, with the cookies that it has.
func (b *browser) move(address, agent string) {
	was := b.client.Transport
	b.client.Transport = trip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.RemoteAddr = address + ":1"
		r.Header.Set("User-Agent", agent)
		return was.RoundTrip(r)
	})
}

// find returns the only entry of an event that fits.
func find(t *testing.T, all []trail.Entry, event string, fits func(trail.Entry) bool) trail.Entry {
	t.Helper()
	found := slices.DeleteFunc(slices.Clone(all), func(e trail.Entry) bool { return e.Event != event || !fits(e) })
	if len(found) != 1 {
		t.Fatalf("%d of %s fit, in %s", len(found), event, listing(all))
	}
	return found[0]
}

// always fits everything.
func always(trail.Entry) bool { return true }

// listing puts entries in a line each.
func listing(all []trail.Entry) string {
	var out strings.Builder
	for _, e := range all {
		raw, _ := json.Marshal(e)
		out.WriteString("\n" + string(raw))
	}
	return out.String()
}

const (
	thief  = "203.0.113.9"
	owner  = "198.51.100.7"
	stolen = "Thief/1.0 \u202e\u2066\u009b2J\x7f\u200b" // none of which may get to a terminal
)

// Someone uses a synced passkey on a machine of their own. All they did is there, tied to that device, and apart from what the owner did.
func TestTrailOfAStolenPasskey(t *testing.T) {
	s := start(t)
	b := s.elsewhere(t, owner, "Owner/1.0")
	key, invite := testkit.NewPasskey(), b.invite("ada@example.com", false)
	key.Options.BackupEligible = true
	var p prompt
	b.visit(testkit.Portal + "/join")
	b.post(testkit.Portal+"/api/invites/begin", fields{"invite": invite}, &p)
	if status := b.finish(invite, p, key); status != http.StatusOK || s.approve(t) != 1 {
		t.Fatalf("a passkey: %d", status)
	}
	from := s.next(t)
	_, mine := b.signIn(testkit.Issuer, key)
	s.token(t, testkit.Secret, "code", b.open(b.begin(), mine))

	other := s.elsewhere(t, thief, stolen)
	request := other.begin()
	session := other.signInFor(request, key)
	first := s.token(t, testkit.Secret, "code", other.open(request, session))
	second := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
	s.userinfo(t, second.Access)

	all := s.trail(t, from)
	in := find(t, all, "signed_in", func(e trail.Entry) bool { return e.Client == thief })
	if in.Person != "1" || in.Session != session || !in.New || !in.Synced || !in.Verified || in.App != "notes" || in.Request != request || in.Redirect != callback || in.Agent != stolen {
		t.Errorf("got %+v", in)
	}
	own := find(t, all, "signed_in", func(e trail.Entry) bool { return e.Client == owner })
	if own.Session != mine || own.Device == in.Device || own.Passkey != in.Passkey || in.Passkey != store.PasskeyHash(key.ID()) {
		t.Errorf("the owner's: %+v", own)
	}
	if asked := find(t, all, "passkey_asked", func(e trail.Entry) bool { return e.Client == thief }); asked.App != "notes" || asked.Request != request || asked.Redirect != callback {
		t.Errorf("got %+v", asked)
	}
	sid := store.SID(session, "notes")
	for _, event := range []string{"app_opened", "token_issued", "token_renewed", "token_used"} {
		e := find(t, all, event, func(e trail.Entry) bool { return e.Device == in.Device })
		if e.Session != session || e.Passkey != in.Passkey || e.App != "notes" || e.SID != sid || e.Person != "1" {
			t.Errorf("got %+v", e)
		}
	}
	find(t, all, "app_opened", func(e trail.Entry) bool { return e.Device == own.Device && e.Session == mine })
}

// A device is taken while its sessions live. What was used from then on is there, without a new sign-in.
func TestTrailOfAStolenDevice(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.move(owner, "Owner/1.0")
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	tokens := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	device := find(t, s.trail(t, 0), "signed_in", func(e trail.Entry) bool { return e.Session == session }).Device
	from, stolen := s.next(t), time.Now().Truncate(time.Millisecond)

	b.open(b.begin(), session)
	b.portal()
	s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", tokens.Refresh)
	all := s.trail(t, from)
	for _, event := range []string{"app_opened", "token_renewed"} {
		if e := find(t, all, event, always); e.Session != session || e.Device != device || e.Time.Before(stolen) {
			t.Errorf("got %+v", e)
		}
	}
	if e := find(t, all, "portal_used", always); e.Device == "" || e.Session == "" || e.Person != "1" || e.Client != owner {
		t.Errorf("got %+v", e)
	}
	if slices.ContainsFunc(all, func(e trail.Entry) bool { return e.Event == "signed_in" }) {
		t.Error("nobody signed in")
	}
}

// Whoever has a copy of the cookie is in the same session, from another address and with another browser.
func TestTrailOfACopiedCookie(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.move(owner, "Owner/1.0")
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	from := s.next(t)
	b.portal()
	b.open(b.begin(), session)
	copied := s.elsewhere(t, thief, stolen)
	copied.client.Jar = b.client.Jar
	copied.portal()
	copied.open(copied.begin(), session)
	all := s.trail(t, from)
	for _, event := range []string{"portal_used", "app_opened"} {
		mine := find(t, all, event, func(e trail.Entry) bool { return e.Client == owner && e.Agent == "Owner/1.0" })
		theirs := find(t, all, event, func(e trail.Entry) bool { return e.Client == thief && e.Agent == stolen })
		if mine.Session == "" || mine.Session != theirs.Session || mine.Device != theirs.Device {
			t.Errorf("%s in session %s and %s", event, mine.Session, theirs.Session)
		}
	}
}

// Every attempt is there with its app, and why it failed.
func TestTrailOfWhatWasTried(t *testing.T) {
	s := start(t)
	_, ada := s.member(t, "ada@example.com")
	_, ben := s.member(t, "ben@example.com") // who may use no app
	from := s.next(t)
	b := s.elsewhere(t, thief, stolen)

	request := b.begin()
	session := b.signInFor(request, ben)
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status != http.StatusForbidden {
		t.Fatalf("ben gets into Notes: %d", status)
	}

	answer := func(key *testkit.Passkey) {
		t.Helper()
		request := b.begin()
		var p prompt
		b.post(testkit.Issuer+"/api/requests/"+request+"/ask", nil, &p)
		if status := b.post(testkit.Issuer+"/api/sign-in", fields{"request": request, "id": p.ID, "answer": json.RawMessage(key.Answer(t, testkit.Issuer, p.Options))}, nil); status != http.StatusForbidden {
			t.Errorf("signing in: %d", status)
		}
	}
	unknown := testkit.NewPasskey()
	unknown.Options.UserHandle = []byte("1")
	answer(unknown)
	ada.Sign = func([]byte) []byte { return []byte("made up") }
	answer(ada)
	ada.Sign = nil
	if err := s.store.Block(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	answer(ada)
	request = b.begin() // where someone cancels
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/cancel", nil, nil); status != http.StatusOK {
		t.Fatalf("canceling: %d", status)
	}

	all := s.trail(t, from)
	if e := find(t, all, "app_refused", always); e.Person != "2" || e.App != "notes" || e.Session != session || e.Device == "" || e.Client != thief {
		t.Errorf("got %+v", e)
	}
	for reason, want := range map[string]trail.Entry{
		"unknown_passkey": {Passkey: store.PasskeyHash(unknown.ID())},
		"wrong_answer":    {Passkey: store.PasskeyHash(ada.ID()), Person: "1"},
		"blocked":         {Passkey: store.PasskeyHash(ada.ID()), Person: "1"},
	} {
		if e := find(t, all, "sign_in_failed", func(e trail.Entry) bool { return e.Reason == reason }); e.App != "notes" || e.Passkey != want.Passkey || e.Person != want.Person || e.Client != thief || e.Redirect == "" {
			t.Errorf("%s: %+v", reason, e)
		}
	}
	if e := find(t, all, "sign_in_canceled", always); e.App != "notes" || e.Request != request {
		t.Errorf("got %+v", e)
	}
}

// Someone with an admin's passkey changes things. Each is tied to their session, and what needed approval says whether it got it.
func TestTrailOfWhatWasChanged(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	_, victim := b.signIn(testkit.Issuer, key)
	eve := s.elsewhere(t, thief, stolen)
	_, session := eve.signIn(testkit.Portal, key)
	from := s.next(t)
	owned := func(e trail.Entry) trail.Entry {
		t.Helper()
		if e.Session != session || e.Client != thief || e.Device == "" || e.Passkey != store.PasskeyHash(key.ID()) || e.By != "" && e.By != "1" {
			t.Errorf("not tied to the session: %+v", e)
		}
		return e
	}

	if status, finish := eve.add("Mine", key, eve.keysOn()[0]); status != http.StatusOK {
		t.Fatalf("a passkey: %d", status)
	} else if status, _ := finish(); status != http.StatusOK {
		t.Fatalf("adding it: %d", status)
	}
	s.approveOverLink(t)
	ben := testkit.Accounts()[1]
	ben.Admin, ben.Name = true, "Benjamin"
	if status := eve.suggest(fields{"account": ben}); status != http.StatusOK {
		t.Fatalf("a change: %d", status)
	}
	if status := eve.suggest(fields{"remove": "3"}); status != http.StatusOK {
		t.Fatalf("a removal: %d", status)
	}
	if status := eve.post(testkit.Portal+"/api/sessions/end", fields{"session": victim, "where": "auth.example.com"}, nil); status != http.StatusOK {
		t.Fatalf("ending a session: %d", status)
	}
	eve.block(testkit.Portal, "2", key)

	all := s.trail(t, from)
	purpose := func(want facts.Purpose) func(trail.Entry) bool {
		return func(e trail.Entry) bool { return e.Purpose == string(want) }
	}
	asked := owned(find(t, all, "change_asked", purpose(facts.AddPasskey)))
	if added := find(t, all, "passkey_added", always); asked.Target == "" || added.Target != asked.Target || added.Person != "1" {
		t.Errorf("asked for %+v, and got %+v", asked, added)
	}
	change := owned(find(t, all, "change_asked", purpose(facts.SetAccount)))
	if change.Person != "2" || change.Was != "name: \"Ben\"\nadmin: no" || change.Is != "name: \"Benjamin\"\nadmin: yes" || change.Change == "" {
		t.Errorf("got %+v", change)
	}
	if removal := owned(find(t, all, "change_asked", purpose(facts.RemoveAccount))); removal.Is != "" || !strings.Contains(removal.Was, "username") || strings.Contains(removal.Was, testkit.Accounts()[2].Secrets[0].Hash) {
		t.Errorf("got %+v", removal)
	}
	if slices.ContainsFunc(all, func(e trail.Entry) bool { return e.Event == "account_saved" }) {
		t.Error("nobody approved it")
	}
	if ended := owned(find(t, all, "session_ended", always)); ended.Target != victim || ended.Person != "1" {
		t.Errorf("got %+v", ended)
	}
	if closed := find(t, all, "session_closed", func(e trail.Entry) bool { return e.Session == victim }); closed.Person != "1" || closed.Device == "" {
		t.Errorf("got %+v", closed)
	}
	if blocked := owned(find(t, all, "person_blocked", always)); blocked.Person != "2" {
		t.Errorf("got %+v", blocked)
	}

	from = s.next(t)
	s.approveOverLink(t)
	if saved := find(t, s.trail(t, from), "account_saved", always); saved.Change != change.Change || saved.Is != change.Is || saved.Person != "2" {
		t.Errorf("approved %+v, not %+v", saved, change)
	}
}

// approveOverLink signs what waits and pastes it, so that the server records it as from anyone who does.
func (s *site) approveOverLink(t *testing.T) {
	t.Helper()
	pending, err := s.store.Pending(t.Context())
	if err != nil || len(pending) == 0 {
		t.Fatalf("%d changes wait, %v", len(pending), err)
	}
	for _, p := range pending {
		s.use(t, p.Line)
	}
}

// Someone with a copied cookie opens one app over and over, so that the next thing they do is only counted. Each thing that's new is listed all
// the same. They can make up neither a target nor whose history they read.
func TestTrailOfAFlood(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	b.move(thief, stolen)
	from := s.next(t)
	for range 120 {
		b.open(b.begin(), session)
		b.get(testkit.Portal + "/api/history?of=" + rand.Text())
		b.post(testkit.Portal+"/api/confirm/ask", fields{"action": "invite", "target": rand.Text()}, nil)
	}
	s.ledger(t, b, session)
	elsewhere := s.elsewhere(t, owner, "Owner/1.0")
	elsewhere.client.Jar = b.client.Jar
	elsewhere.open(elsewhere.begin(), session)
	_, later := b.signIn(testkit.Issuer, key)
	b.open(b.begin(), later)
	b.get(testkit.Portal + "/api/history?of=1")
	all := s.trail(t, from)
	if e := find(t, all, "app_opened", func(e trail.Entry) bool { return e.App == "ledger" }); e.Session != session || e.Device == "" || e.Client != thief || e.Agent != stolen || e.SID == "" || e.Request == "" {
		t.Errorf("another app: %+v", e)
	}
	find(t, all, "app_opened", func(e trail.Entry) bool { return e.Client == owner && e.Session == session })
	find(t, all, "app_opened", func(e trail.Entry) bool { return e.Session == later })
	find(t, all, "portal_used", func(e trail.Entry) bool { return e.Purpose == "history" && e.Target == "1" })
	for _, e := range all {
		if e.Event == "passkey_asked" && e.Purpose == "invite" && e.Target != "" || e.Event == "portal_used" && e.Target != "" && e.Target != "1" {
			t.Errorf("a target that's made up: %+v", e)
		}
	}
	opened := 0
	for _, e := range all {
		if e.Event == "app_opened" {
			opened += max(e.Times, 1)
		}
	}
	if opened != 123 {
		t.Errorf("%d of 123 openings are counted", opened)
	}
}

// Whoever has one app's token shows it from ever new places, with and without the right kind of proof. What comes of another app's, from a new
// place and with a new program, is there all the same, and so is what the person themselves does from there.
func TestAppsUseUpOnlyTheirOwn(t *testing.T) {
	s, b, session := signedIn(t)
	b.move(owner, "Owner/1.0")
	held := s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).Access
	mine := testkit.AppKey
	_, other := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, s.ledger(t, b, session))
	bound := other["access_token"].(string)
	shows := func(token, from, agent, scheme string) int {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Issuer+"/userinfo", nil)
		r.RemoteAddr = from + ":1"
		r.Header.Set("User-Agent", agent)
		r.Header.Set("Authorization", scheme+" "+token)
		if token == bound && scheme == "DPoP" {
			r.Header.Set("DPoP", prove(t, mine, "GET", "/userinfo", "ath", ath(token)))
		}
		response, err := s.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode
	}
	from := s.next(t)
	for _, scheme := range []string{"DPoP", "Bearer"} { // or the first time would show by itself
		shows(bound, owner, "Owner/1.0", scheme)
	}
	for i := range 100 {
		shows(held, fmt.Sprintf("[2001:db8:%x::1]", i), rand.Text(), []string{"Bearer", "DPoP"}[i%2])
	}
	if used, refused := shows(bound, thief, stolen, "DPoP"), shows(bound, thief, stolen, "Bearer"); used != http.StatusOK || refused != http.StatusUnauthorized {
		t.Fatalf("the other app's token: %d, %d", used, refused)
	}
	copied := s.elsewhere(t, thief, stolen)
	copied.client.Jar = b.client.Jar
	copied.open(copied.begin(), session)
	all := s.trail(t, from)
	for _, event := range []string{"token_used", "app_request_refused"} {
		if e := find(t, all, event, func(e trail.Entry) bool { return e.App == "ledger" && e.Client == thief }); e.By != "ledger" || e.Agent != stolen || e.Person != "1" || e.Session != session {
			t.Errorf("got %+v", e)
		}
	}
	find(t, all, "app_opened", func(e trail.Entry) bool { return e.Client == thief && e.Agent == stolen && e.By == "" })
	if len(all) > 100 {
		t.Errorf("%d entries", len(all))
	}
}

// A machine that ends its token is there. Strangers guess at its secret, and then someone sends the right one from elsewhere: that's no guess, so it's
// listed with its name, however many there were.
func TestTrailOfAMachine(t *testing.T) {
	s := start(t)
	s.use(t, backup(func(a *accounts.Account) { a.From = []string{"192.0.2.0/24"} }))
	send := func(address, path, secret string, want int, pairs ...string) fields {
		at := trip(func(r *http.Request) (*http.Response, error) {
			r.RemoteAddr = address + ":1"
			return s.RoundTrip(r)
		})
		status, told := postForm(t, at, path, nil, append(pairs, "client_id", "backup", "client_secret", secret)...)
		if status != want {
			t.Errorf("%s from %s: %d", path, address, status)
		}
		return told
	}
	ask := []string{"grant_type", "client_credentials", "audience", "notes"}
	token, _ := send("192.0.2.1", "/oauth/token", testkit.Secret, http.StatusOK, ask...)["access_token"].(string)
	from := s.next(t)
	for _, ended := range []string{"made up", token} {
		send("192.0.2.1", "/oauth/revoke", testkit.Secret, http.StatusOK, "token", ended)
	}
	for i := range 50 {
		send(fmt.Sprintf("203.0.113.%d", 100+i), "/oauth/token", rand.Text(), http.StatusUnauthorized, ask...)
	}
	send(thief, "/oauth/token", testkit.Secret, http.StatusUnauthorized, ask...)
	all := s.trail(t, from)
	name := testkit.Accounts()[2].Secrets[0].Name()
	if e := find(t, all, "token_revoked", always); e.Person != "3" || e.Secret != name || e.Times != 0 {
		t.Errorf("got %+v", e)
	}
	if e := find(t, all, "machine_refused", func(e trail.Entry) bool { return e.Secret != "" }); e.Person != "3" || e.Secret != name || e.Client != thief || e.Reason != "from_another_address" {
		t.Errorf("got %+v", e)
	}
}

// An app that proved itself is no stranger, also when its request is about nobody. Neither what strangers try, nor a copy of what it used, leaves
// such a refusal without its name and place. The same goes for whoever has a link.
func TestProvenIsNoStranger(t *testing.T) {
	s, b, _ := signedIn(t)
	from := func(address, agent string) http.RoundTripper {
		return trip(func(r *http.Request) (*http.Response, error) {
			r.RemoteAddr = address + ":1"
			r.Header.Set("User-Agent", agent)
			return s.RoundTrip(r)
		})
	}
	invite := b.invite("ben@example.com", false)
	used := asLedger(t)
	since := s.next(t)
	postForm(t, from(owner, "Ledger/1.0"), "/oauth/introspect", nil, append(used, "token", "x")...) // so that the next is only from elsewhere
	for i := range 40 {
		at := from(fmt.Sprintf("[2001:db8:%x::1]", i), rand.Text())
		postForm(t, at, "/oauth/introspect", nil, "client_id", "ledger", "client_secret", rand.Text(), "token", "x")
		postForm(t, at, "/oauth/introspect", nil, append(used, "token", "x")...)
		newBrowser(t, s.Server).post(testkit.Issuer+"/api/sign-in", fields{"id": rand.Text(), "answer": fields{}}, nil)
	}
	postForm(t, from(thief, "Ledger/2.0"), "/oauth/introspect", nil, append(asLedger(t), "token", "x")...)
	postForm(t, from(thief, "Notes/2.0"), "/oauth/par", nil, "client_id", "notes", "client_secret", testkit.Secret, "redirect_uri", "https://other.example.com/")
	other := s.elsewhere(t, thief, stolen)
	var p prompt
	other.visit(testkit.Portal + "/join")
	other.post(testkit.Portal+"/api/invites/begin", fields{"invite": invite}, &p)
	if status := other.post(testkit.Portal+"/api/invites/add", fields{"invite": invite, "name": "x", "id": p.ID, "answer": fields{}}, nil); status != http.StatusForbidden {
		t.Errorf("a passkey that isn't one: %d", status)
	}
	all := s.trail(t, since)
	for app, reason := range map[string]string{"ledger": "token_ended", "notes": "invalid_request"} {
		if e := find(t, all, "app_request_refused", func(e trail.Entry) bool { return e.By == app && e.Client == thief }); e.App != app || e.Reason != reason || e.Person != "" {
			t.Errorf("got %+v", e)
		}
	}
	if e := find(t, all, "sign_in_failed", func(e trail.Entry) bool { return e.Client == thief }); e.Person != "2" || e.Purpose != "invite" || e.Reason != "unreadable" {
		t.Errorf("got %+v", e)
	}
	replayed := 0
	for _, e := range all {
		if e.Event == "proof_replayed" && e.By == "ledger" {
			replayed += max(e.Times, 1)
		}
	}
	if replayed != 40 {
		t.Errorf("%d of 40 copies are counted", replayed)
	}
}

// Whoever has a signed line can bring it again and again while it's valid. What's approved for that account next is there all the same, whole.
func TestTrailOfALineBroughtAgain(t *testing.T) {
	s := start(t)
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	line := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}).Text
	b := newBrowser(t, s.Server)
	from := s.next(t) // before, since reading the trail forgets what was listed
	b.invite("ben@example.com", false)
	for i := range 40 {
		again := s.elsewhere(t, fmt.Sprintf("[2001:db8:%x::1]", i), rand.Text())
		if status := again.paste(line); status != http.StatusOK {
			t.Fatalf("the line: %d", status)
		}
	}
	b.invite("ben@example.com", true)
	ben.Name = "Benedict"
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	all := s.trail(t, from)
	for _, event := range []string{"line_used", "account_saved"} {
		e := find(t, all, event, func(e trail.Entry) bool { return strings.Contains(e.Is, "Benedict") })
		if e.Person != "2" || e.Was != `name: "Benjamin"` || e.Is != `name: "Benedict"` || e.Change == "" || e.Times != 0 {
			t.Errorf("got %+v", e)
		}
	}
	if links := slices.DeleteFunc(all, func(e trail.Entry) bool { return e.Purpose != "invite" || e.Person != "2" || e.Times != 0 }); len(links) != 2 || links[0].Change == links[1].Change {
		t.Errorf("not both links: %s", listing(links))
	}
}

// An account is changed, changed back and changed again, so the trail must end with what it is now. A line that changes nothing, since the server
// has it already, isn't taken for a change, however often it's brought.
func TestTrailOfTheSameChangeAgain(t *testing.T) {
	s := start(t)
	saves := func(name string) string {
		t.Helper()
		ben := testkit.Accounts()[1]
		ben.Name = name
		line := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}).Text
		if status := newBrowser(t, s.Server).paste(line); status != http.StatusOK {
			t.Fatalf("the line: %d", status)
		}
		return line
	}
	changes := func(from int64, event string) (all []string) {
		t.Helper()
		for _, e := range s.trail(t, from) {
			if e.Event == event && e.Was+e.Is != "" && e.Times == 0 {
				all = append(all, e.Was+" to "+e.Is)
			}
		}
		return all
	}
	from := s.next(t)
	again := []string{saves("Benjamin"), saves("Ben"), saves("Benjamin")}[2]
	want := []string{`name: "Ben" to name: "Benjamin"`, `name: "Benjamin" to name: "Ben"`, `name: "Ben" to name: "Benjamin"`}
	for _, event := range []string{"line_used", "account_saved"} {
		if got := changes(from, event); !slices.Equal(got, want) {
			t.Errorf("%s: %q", event, got)
		}
	}
	s.use(t, facts.Line{Purpose: facts.RemoveAccount, Who: "2"})
	from = s.next(t)
	for range 40 {
		newBrowser(t, s.Server).paste(again)
	}
	if got := changes(from, "line_used"); len(got) > 0 {
		t.Errorf("%d changes, and there was none", len(got))
	}
}

// What a machine is refused once it has proved itself has its name, also if what it signed was used before.
func TestTrailOfARefusedMachine(t *testing.T) {
	s := signs(t)
	from := s.next(t)
	signed := asserting(t, machineKey)
	for range 2 {
		s.call(t, "/oauth/revoke", nil, append(signed, "token", "x")...)
	}
	if e := find(t, s.trail(t, from), "proof_replayed", always); e.Person != "3" || e.Key == "" {
		t.Errorf("got %+v", e)
	}
	s = start(t)
	if err := s.store.Block(t.Context(), "3"); err != nil {
		t.Fatal(err)
	}
	from = s.next(t)
	s.machine(t, "backup", testkit.Secret, "notes")
	if e := find(t, s.trail(t, from), "app_request_refused", always); e.Person != "3" || e.Secret == "" || e.App != "notes" {
		t.Errorf("got %+v", e)
	}
}

// passkeyMadeUp tries to confirm a new passkey in the portal with one that nobody knows, or with the one that's given.
func (b *browser) passkeyMadeUp(t *testing.T, key *testkit.Passkey) {
	t.Helper()
	proof := b.prove(testkit.Portal, "add-passkey", "", key)
	proof["name"] = "x"
	if status := b.post(testkit.Portal+"/api/passkeys/begin", proof, nil); status != http.StatusForbidden {
		t.Errorf("a passkey that isn't theirs: %d", status)
	}
}

// Whoever has an admin's cookies makes up passkeys, accounts and apps without end. Then what they do to someone who exists is there all the
// same, and so is that they did it from elsewhere.
func TestMadeUpNamesHideNothing(t *testing.T) {
	s := start(t)
	b, ada := s.admin(t)
	b.move(thief, stolen)
	from := s.next(t)
	for range 520 {
		b.passkeyMadeUp(t, testkit.NewPasskey())
	}
	for range 6 {
		for range 100 {
			if status := b.suggest(fields{"remove": "x" + rand.Text()[:8]}); status != http.StatusOK {
				t.Fatalf("a removal: %d", status)
			}
		}
		for _, c := range b.portal().Changes {
			if status := b.post(testkit.Portal+"/api/changes/cancel", fields{"change": c.ID}, nil); status != http.StatusOK {
				t.Fatalf("canceling: %d", status)
			}
		}
	}
	b.get(testkit.Portal + "/api/history?of=2")
	if status := b.suggest(fields{"remove": "2"}); status != http.StatusOK {
		t.Fatalf("ben's removal: %d", status)
	}
	for _, c := range b.portal().Changes {
		b.post(testkit.Portal+"/api/changes/cancel", fields{"change": c.ID}, nil)
	}
	elsewhere := s.elsewhere(t, owner, "Other/1.0")
	elsewhere.client.Jar = b.client.Jar
	elsewhere.passkeyMadeUp(t, testkit.NewPasskey())
	all := s.trail(t, from)
	for _, event := range []string{"change_asked", "change_canceled"} {
		if e := find(t, all, event, func(e trail.Entry) bool { return e.Person == "2" }); e.Unknown || e.By != "1" || e.Session == "" || e.Device == "" || e.Client != thief {
			t.Errorf("got %+v", e)
		}
	}
	find(t, all, "sign_in_failed", func(e trail.Entry) bool { return e.Client == owner && e.Session != "" })
	if len(all) > 600 {
		t.Errorf("%d entries", len(all))
	}

	// Someone else's passkey is still tried by whoever tries it, or a flood would use up what the other needs.
	other, ben := s.member(t, "ben@example.com")
	other.signIn(testkit.Portal, ben)
	ada.Sign = func([]byte) []byte { return []byte("made up") }
	from = s.next(t)
	other.passkeyMadeUp(t, ada)
	if e := find(t, s.trail(t, from), "sign_in_failed", always); e.Person != "2" || e.Passkey != store.PasskeyHash(ada.ID()) {
		t.Errorf("got %+v", e)
	}
}

// Whoever has the cookies of an admin, a member, or none, sends all that they can at once, while the trail is written as always. Nothing is
// missed, and what each session did after that is there.
func TestFloodBetweenTwoWrites(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	other, ben := s.member(t, "ben@example.com") // who may use no app
	_, benIn := other.signIn(testkit.Issuer, ben)
	_, benPortal := other.signIn(testkit.Portal, ben)
	from := s.next(t)
	var requests, refused []string
	var proofs []fields
	for i := range 500 {
		proof := b.prove(testkit.Portal, "add-passkey", "", testkit.NewPasskey())
		proof["name"] = "x"
		if proofs = append(proofs, proof); i < 100 {
			requests, refused = append(requests, b.begin()), append(refused, other.begin())
		}
	}
	last := b.enter(s.push(t, nil))
	ctx, stop := context.WithCancel(t.Context())
	var writer, burst sync.WaitGroup
	writer.Go(func() { s.record(ctx) })
	flood := func(as *browser, count int, do func(b *browser, i int)) {
		for worker := range 8 {
			burst.Go(func() {
				for i := worker; i < count; i += 8 {
					one := newBrowser(t, s.Server)
					one.client.Jar = as.client.Jar
					one.move(fmt.Sprintf("2001:db8:%x::1", i), rand.Text())
					do(one, i)
				}
			})
		}
	}
	flood(b, len(proofs), func(b *browser, i int) { b.post(testkit.Portal+"/api/passkeys/begin", proofs[i], nil) })
	flood(b, len(requests), func(b *browser, i int) { b.open(requests[i], session) })
	flood(b, 100, func(b *browser, _ int) { b.suggest(fields{"remove": "x" + rand.Text()[:8]}) })
	flood(other, len(refused), func(b *browser, i int) {
		b.post(testkit.Issuer+"/api/requests/"+refused[i]+"/continue", fields{"session": benIn}, nil)
	})
	for _, as := range []*browser{b, other} {
		flood(as, 200, func(b *browser, _ int) { b.get(testkit.Portal + "/api/portal") })
		flood(as, 200, func(b *browser, _ int) {
			b.post(testkit.Portal+"/api/confirm/ask", fields{"action": "add-passkey", "target": ""}, nil)
		})
	}
	flood(newBrowser(t, s.Server), 100, func(b *browser, _ int) {
		b.post(testkit.Portal+"/api/lines/use", fields{"line": rand.Text()}, nil)
		b.post(testkit.Issuer+"/api/sign-in/ask", nil, nil)
		b.post(testkit.Issuer+"/api/sign-in", fields{"id": rand.Text(), "answer": fields{}}, nil)
		s.userinfo(t, rand.Text())
	})
	burst.Wait()
	b.move(thief, stolen)
	b.open(last, session)
	other.move(thief, stolen)
	other.post(testkit.Portal+"/api/sign-out", fields{"session": benPortal}, nil)
	stop()
	writer.Wait()
	all := s.trail(t, from)
	if slices.ContainsFunc(all, func(e trail.Entry) bool { return e.Event == trail.Missed }) {
		t.Error("something was missed")
	}
	if e := find(t, all, "app_opened", func(e trail.Entry) bool { return e.App == "ledger" }); e.Session != session || e.Device == "" || e.Client != thief || e.Agent != stolen {
		t.Errorf("got %+v", e)
	}
	if e := find(t, all, "session_ended", always); e.Person != "2" || e.Client != thief || e.Session == "" {
		t.Errorf("got %+v", e)
	}
	opened := 0
	for _, e := range all {
		if e.Event == "app_opened" {
			opened += max(e.Times, 1)
		}
	}
	if opened != len(requests)+1 {
		t.Errorf("%d of %d openings are counted", opened, len(requests)+1)
	}
}

// TestNobodyHidesAnother has people do all that they can at once, while the trail is written as always: ten members who sign in again and again and
// end each session by its ID, one with a single session, an admin who makes up accounts, and strangers. Meanwhile ordinary people sign in, someone
// copies the cookie of each, and then opens an app that they hadn't. All of that must be there, in every one's own history.
func TestNobodyHidesAnother(t *testing.T) {
	const flooders, signIns, ordinary = 10, 100, 20
	s := start(t)
	type member struct {
		*browser
		key    *testkit.Passkey
		floods bool
	}
	joined := map[string]member{}
	for i := range flooders + ordinary {
		id := fmt.Sprint(100 + i)
		s.learn(t, facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{
			ID: id, Username: "u" + id, Name: "U" + id, Email: "u" + id + "@example.com", Apps: map[string][]string{"notes": {}, "ledger": {}},
		}})
		b, key := s.member(t, "u"+id+"@example.com")
		joined[id] = member{b, key, i < flooders}
	}
	admin, _ := s.admin(t)
	ctx, stop := context.WithCancel(t.Context())
	var writer, burst sync.WaitGroup
	turn := make(chan struct{}, 7) // since only eight may wait for a prompt, and one is for the others
	from := s.next(t)
	flood := func(as *browser, times int, do func(b *browser)) {
		burst.Go(func() {
			for i := range times {
				one := newBrowser(t, s.Server)
				one.client.Jar = as.client.Jar
				one.move(fmt.Sprintf("2001:db8:%x::1", i), rand.Text())
				do(one)
			}
		})
	}
	for i := range flooders {
		b := joined[fmt.Sprint(100+i)]
		_, session := b.signIn(testkit.Issuer, b.key)
		b.signIn(testkit.Portal, b.key)
		times := signIns
		if i == 0 {
			times *= 10
		}
		if i == 1 {
			flood(b.browser, times, func(b *browser) { b.open(b.begin(), session) })
			continue
		}
		flood(b.browser, times, func(*browser) {
			turn <- struct{}{}
			_, session := newBrowser(t, s.Server).signIn(testkit.Issuer, b.key)
			<-turn
			if status := b.post(testkit.Portal+"/api/sessions/end", fields{"session": session, "where": "auth.example.com"}, nil); status != http.StatusOK {
				t.Errorf("ending a session: %d", status)
			}
		})
	}
	flood(admin, signIns, func(b *browser) {
		b.suggest(fields{"remove": "x" + rand.Text()[:8]})
		b.portal()
	})
	flood(newBrowser(t, s.Server), signIns, func(b *browser) {
		b.post(testkit.Portal+"/api/lines/use", fields{"line": rand.Text()}, nil)
		b.post(testkit.Issuer+"/api/sign-in", fields{"id": rand.Text(), "answer": fields{}}, nil)
	})
	writer.Go(func() { s.record(ctx) })
	did := map[string]string{}
	for i := range ordinary {
		id := fmt.Sprint(100 + flooders + i)
		b, key := joined[id].browser, joined[id].key
		b.move(owner, "Owner/1.0")
		_, did[id] = b.signIn(testkit.Issuer, key)
		b.open(b.begin(), did[id])
		copied := s.elsewhere(t, thief, stolen)
		copied.client.Jar = b.client.Jar
		copied.open(copied.begin(), did[id])
		s.ledger(t, copied, did[id])
		_, ended := b.signIn(testkit.Issuer, key)
		b.post(testkit.Issuer+"/api/sign-out", fields{"session": ended}, nil)
	}
	burst.Wait()
	stop()
	writer.Wait()
	all := s.trail(t, from)
	for id, session := range did {
		own := slices.DeleteFunc(slices.Clone(all), func(e trail.Entry) bool { return e.Person != id })
		find(t, own, "app_opened", func(e trail.Entry) bool { return e.App == "notes" && e.Client == owner && e.Session == session })
		find(t, own, "app_opened", func(e trail.Entry) bool { return e.App == "notes" && e.Client == thief && e.Session == session })
		find(t, own, "app_opened", func(e trail.Entry) bool { return e.App == "ledger" && e.Client == thief && e.Session == session })
		if closed := slices.DeleteFunc(own, func(e trail.Entry) bool { return e.Event != "session_closed" }); len(closed) != 2 {
			t.Errorf("%d of 2 ended sessions of %s are there", len(closed), id)
		}
	}
	ended := 0
	for _, e := range all {
		if e.Event == "session_ended" && e.Person == "100" {
			ended += max(e.Times, 1)
		}
		if e.Event == trail.Missed && !joined[e.Person].floods {
			t.Errorf("missed: %+v", e)
		}
	}
	if ended != 10*signIns {
		t.Errorf("%d of %d are counted", ended, 10*signIns)
	}
}

// An app's log has its sid alone, which leads to the session, the device and the passkey, also once the session is gone.
func TestTrailFromAnAppsLog(t *testing.T) {
	s, b, session := signedIn(t)
	tokens := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	sid := sidOf(t, s.config, "notes", tokens.ID)
	b.get(testkit.Issuer + "/end_session?id_token_hint=" + tokens.ID)
	all := s.trail(t, 0)
	opened := find(t, all, "app_opened", func(e trail.Entry) bool { return e.SID == sid })
	in := find(t, all, "signed_in", func(e trail.Entry) bool { return e.Session == opened.Session })
	if in.Device == "" || in.Device != opened.Device || in.Passkey != opened.Passkey || in.Session != session {
		t.Errorf("the app was opened by %+v, who signed in as %+v", opened, in)
	}
	if ended := find(t, all, "session_ended", always); ended.By != "notes" || ended.Person != "1" {
		t.Errorf("got %+v", ended)
	}
}

// What was used before, or by the wrong one, is refused, and the trail says whose it was.
func TestTrailOfReplays(t *testing.T) {
	s, b, session := signedIn(t)
	code := b.open(b.begin(), session)
	s.token(t, testkit.Secret, "code", code)
	s.token(t, testkit.Secret, "code", code)
	tokens := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", tokens.Refresh)
	s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", tokens.Refresh)
	s.userinfo(t, tokens.Access)
	s.token(t, "wrong", "code", code)
	all := s.trail(t, 0)
	for _, event := range []string{"code_replayed", "refresh_reused"} {
		if e := find(t, all, event, always); e.Session != session || e.Device == "" || e.Passkey == "" || e.App != "notes" || e.Person != "1" {
			t.Errorf("got %+v", e)
		}
	}
	for _, reason := range []string{"token_ended", "wrong_credentials"} {
		find(t, all, "app_request_refused", func(e trail.Entry) bool { return e.Reason == reason })
	}
}

// Everything that lets someone in is used once, and none of it is in the trail, nor a hash that the database finds it by.
func TestTrailHoldsNoSecret(t *testing.T) {
	s := start(t)
	s.config.Beta.DeviceJoin = true
	b, key := s.admin(t)
	secrets := map[string]string{"app's and machine's secret": testkit.Secret, "machine's secret's hash": testkit.Accounts()[2].Secrets[0].Hash}
	keep := func(name, secret string) {
		t.Helper()
		if len(secret) < 20 {
			t.Fatalf("%s is %q", name, secret)
		}
		secrets[name] = secret
	}
	cookies := func(when string) {
		for _, at := range []string{testkit.Issuer, testkit.Portal} {
			site, _ := url.Parse(at)
			for _, c := range b.client.Jar.Cookies(site) {
				keep("cookie "+when+" at "+at, c.Value)
			}
		}
	}
	b.visit(testkit.Issuer + "/")
	cookies("before")
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	cookies("after")
	code := b.open(b.begin(), session)
	s.token(t, testkit.Secret, "code", code)
	s.token(t, testkit.Secret, "code", code)
	first := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	second := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
	s.userinfo(t, second.Access)
	s.userinfo(t, code) // sent where it doesn't belong
	s.token(t, second.Access, "code", second.Refresh)
	keep("code", code)
	keep("access token", second.Access)
	keep("used refresh token", first.Refresh)
	keep("refresh token", second.Refresh)
	keep("ID token", first.ID)
	machine := s.machine(t, "backup", testkit.Secret, "notes").Access
	s.introspect(t, "notes", testkit.Secret, machine)
	keep("machine token", machine)
	strict := s.ledger(t, b, session)
	proof := prove(t, testkit.AppKey, "POST", "/oauth/token")
	_, bound := s.redeem(t, []string{proof}, strict)
	s.redeem(t, []string{proof}, strict)
	keep("strict app's code", strict)
	keep("proof", proof)
	keep("bound access token", bound["access_token"].(string))

	ben := testkit.Accounts()[1]
	proven := b.prove(testkit.Portal, "invite", "2", key)
	proven["person"], proven["replace"] = "2", false
	var made struct{ Link string }
	b.post(testkit.Portal+"/api/invites/new", proven, &made)
	_, invite, _ := strings.Cut(made.Link, "#")
	keep("link", invite)
	_, joined := newBrowser(t, s.Server).join(invite)
	keep("whole ID of a new passkey", string(joined.ID()))
	_, kept := accounts.NewSecret(time.Now().Add(time.Hour))
	kept.Servers = []string{"auth.example.com"}
	backup := *backup(func(a *accounts.Account) { a.From = []string{accounts.Anywhere} }).Account
	backup.Secrets = append(backup.Secrets, kept)
	keep("hash of a new secret", kept.Hash)
	var why any
	if status := b.post(testkit.Portal+"/api/changes/suggest", fields{"account": backup}, &why); status != http.StatusOK {
		t.Fatalf("a secret: %v", why)
	}
	ben.Name = "Benjamin"
	line := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}).Text
	b.paste(line)
	keep("signed line", line)
	b.block(testkit.Portal, "2", key)

	left, there := b.leaves(testkit.Portal, auth, key)
	said, back := b.says(there, key)
	if came := b.returns(back); left != http.StatusOK || said != http.StatusOK || came != http.StatusOK {
		t.Fatalf("joining: %d, %d, %d", left, said, came)
	}
	_, begun := question(t, there)
	keep("join's value", begun["value"].(string))
	_, answer, _ := strings.Cut(back, "/#")
	ended, _ := url.ParseQuery(answer)
	keep("join's answer", ended.Get("device"))

	s.Server.write(t.Context(), true)
	seen, text := 0, ""
	if _, _, err := s.store.Trail(t.Context(), "", func(one string) error {
		seen++
		text += one
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if seen < 25 || !strings.Contains(text, session) || len(secrets) != 21 {
		t.Fatalf("%d entries, and %d secrets", seen, len(secrets))
	}
	for name, secret := range secrets {
		for what, form := range map[string]string{"": secret, "the hash of ": fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(form)) {
				t.Errorf("it has %sthe %s", what, name)
			}
		}
	}
}

// Each end of a join says which session, on which device, and the other server. A passkey that isn't theirs is refused there and at the portal, and
// it's in the trail of whoever is signed in.
func TestTrailOfWhatWasConfirmed(t *testing.T) {
	s := start(t)
	s.config.Beta.DeviceJoin = true
	b, key := s.admin(t)
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	_, ben := s.member(t, "ben@example.com")
	from := s.next(t)
	b.passkeyMadeUp(t, ben)
	_, there := b.leaves(testkit.Portal, auth, key)
	if said, _ := b.says(there, ben); said != http.StatusForbidden {
		t.Errorf("ben joins ada's devices: %d", said)
	}
	b.joins(auth, key)
	all := s.trail(t, from)
	for _, purpose := range []string{"add-passkey", "join-device"} {
		e := find(t, all, "sign_in_failed", func(e trail.Entry) bool { return e.Purpose == purpose })
		if e.Reason != "another_account" || e.Person != "1" || e.Session == "" || e.Device == "" || e.Passkey != store.PasskeyHash(ben.ID()) || e.Target != "" {
			t.Errorf("got %+v", e)
		}
	}
	here := func(e trail.Entry) bool { return e.Session == session }
	find(t, all, "passkey_asked", func(e trail.Entry) bool { return here(e) && e.Times == 0 })
	for name, fits := range map[string]func(trail.Entry) bool{"the sign-in page": here, "the portal": func(e trail.Entry) bool { return e.Session != session }} {
		if e := find(t, all, "device_joined", fits); e.Person != "1" || e.Device == "" || e.Session == "" || e.Peer != auth || e.Server != auth {
			t.Errorf("at %s: %+v", name, e)
		}
	}
}

// Whatever keeps the trail from being written, people still sign in, and an event says it. Nothing that fits in memory is lost.
func TestTrailKeepsNobodyOut(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	from := s.next(t)
	out := logged(t)
	signIn := func(when string) string {
		t.Helper()
		status, session := b.signIn(testkit.Issuer, key)
		if status != http.StatusOK {
			t.Fatalf("%s: %d", when, status)
		}
		return session
	}
	count := func(event string) int { return strings.Count(out.String(), `"event":"`+event+`"`) }

	s.write(t, "CREATE TRIGGER broken BEFORE INSERT ON trail BEGIN SELECT raise(ABORT, 'the disk is full'); END")
	first := signIn("while the trail can't be written")
	for range 3 {
		s.Server.write(t.Context(), false)
	}
	if count("trail_failed") != 1 {
		t.Errorf("trail_failed %d times", count("trail_failed"))
	}
	s.write(t, "DROP TRIGGER broken")
	all := s.trail(t, from)
	find(t, all, "signed_in", func(e trail.Entry) bool { return e.Session == first })
	find(t, all, "trail_failed", always)

	room := s.next(t) + 2
	s.write(t, "CREATE TRIGGER broken BEFORE INSERT ON trail BEGIN SELECT raise(ABORT, 'the disk is full'); END")
	signIn("while it can't be written again")
	s.Server.write(t.Context(), false)
	s.write(t, "DROP TRIGGER broken")
	s.config.Trail.Entries = room // so it's full right after it failed
	for i := range 4 {
		signIn("when it's full")
		s.Server.write(t.Context(), i == 3)
	}
	if count("trail_full") != 1 || !s.counts(t, `symbolon_events_total{event="trail_full"} 1`) {
		t.Errorf("trail_full %d times", count("trail_full"))
	}
	if all := s.trail(t, 0); all[len(all)-1].Event != trail.Full || int64(len(all)) != s.config.Trail.Entries {
		t.Errorf("it ends with %+v", all[len(all)-1])
	}
	s.config.Trail.Entries *= 2
	last := signIn("after that")
	all = s.trail(t, 0)
	find(t, all, "signed_in", func(e trail.Entry) bool { return e.Session == last })
	if missed := find(t, all, trail.Missed, always); missed.Times < 2 {
		t.Errorf("got %+v", missed)
	}
}

// within is wait with a limit, which a server that has to try again a minute later needs.
func within(t *testing.T, limit time.Duration, is func() bool) {
	t.Helper()
	for began := time.Now(); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Since(began) > limit {
			t.Fatalf("it didn't happen in %v", limit)
		}
	}
}

// Another writer can hold the database for seconds, or the disk can be that slow. What happens meanwhile waits in memory.
func TestNoRequestWaitsForTheTrail(t *testing.T) {
	s := start(t)
	from := s.next(t)
	db, err := sql.Open("sqlite", s.config.Database+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	held, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.events.Trace(t.Context(), "server_started") // or there'd be nothing to write
	var free atomic.Bool
	var tries atomic.Int64
	var writing sync.WaitGroup
	writing.Go(func() {
		for !free.Load() && t.Context().Err() == nil { // each time it gives up after five seconds
			s.Server.write(t.Context(), false)
			tries.Add(1)
		}
	})
	within(t, 30*time.Second, func() bool { // a request that waits for it is only answered after that try, however often this looks
		now, all := tries.Load(), make([]byte, 1<<20)
		if !strings.Contains(string(all[:runtime.Stack(all, true)]), "store.(*Store).Record(") {
			return false
		}
		for i := 0; i < 20 && tries.Load() == now; i++ {
			s.userinfo(t, "a token that nobody has")
		}
		return tries.Load() == now
	})
	free.Store(true)
	if err := held.Rollback(); err != nil {
		t.Fatal(err)
	}
	writing.Wait()
	find(t, s.trail(t, from), "app_request_refused", func(e trail.Entry) bool { return e.Times == 0 })
}

// The trail says that an older version ran, and stays whole.
func TestOlderVersionIsAGap(t *testing.T) {
	s := start(t)
	b, _ := s.admin(t)
	from := s.next(t)
	s.write(t, "UPDATE meta SET value = value WHERE key = 'written'") // as an older version does when it starts
	b.portal()
	if e := find(t, s.trail(t, from), trail.OlderVersion, always); e.Person != "" {
		t.Errorf("got %+v", e)
	}
	// This one, started again and changing an account, doesn't look like it.
	from = s.next(t)
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	again := &site{run(t, s.config), s.config}
	if all := again.trail(t, from); slices.ContainsFunc(all, func(e trail.Entry) bool { return e.Event == trail.OlderVersion }) {
		t.Errorf("got %s", listing(all))
	}
}

// People see their own history, admins everyone's, and nobody learns where an admin was.
func TestHistoryInThePortal(t *testing.T) {
	s := start(t)
	b, ada := s.admin(t)
	other, ben := s.member(t, "ben@example.com")
	other.move(owner, "Owner/1.0")
	b.move(thief, "Admin/1.0")
	b.signIn(testkit.Portal, ada)
	_, session := other.signIn(testkit.Issuer, ben)
	other.signIn(testkit.Portal, ben)
	s.config.Beta.DeviceJoin = true
	other.joins(auth, ben)
	end := b.prove(testkit.Portal, "end-session", "auth.example.com "+session, ada)
	end["session"], end["where"] = session, "auth.example.com"
	if status := b.post(testkit.Portal+"/api/sessions/end", end, nil); status != http.StatusOK {
		t.Fatalf("ending ben's session: %d", status)
	}
	s.Server.write(t.Context(), true)
	read := func(b *browser, query string) (int, web.History) {
		t.Helper()
		var out web.History
		status, _, body := b.get(testkit.Portal + "/api/history" + query)
		_ = json.Unmarshal([]byte(body), &out)
		return status, out
	}
	_, own := read(other, "")
	if ended := find(t, own.Entries, "session_ended", always); ended.By != "an admin" || ended.Client != "" || ended.Agent != "" || ended.Session != "" || ended.Device != "" || ended.Passkey != "" || ended.Target != session {
		t.Errorf("ben sees %+v", ended)
	}
	if joins := slices.DeleteFunc(slices.Clone(own.Entries), func(e trail.Entry) bool { return e.Event != "device_joined" || e.Client != owner }); len(joins) != 2 {
		t.Errorf("ben doesn't see from where he joined his devices: %s", listing(own.Entries))
	}
	for _, e := range own.Entries {
		if e.Person != "2" {
			t.Errorf("ben sees %+v", e)
		}
	}
	if raw := listing(own.Entries); strings.Contains(raw, thief) || strings.Contains(raw, "Admin/1.0") {
		t.Errorf("ben sees where the admin was: %s", raw)
	}
	for _, query := range []string{"?of=1", "?all=true", "?of=2"} {
		if status, got := read(other, query); status != http.StatusForbidden || len(got.Entries) > 0 {
			t.Errorf("ben gets %s: %d", query, status)
		}
		if status, got := read(b, query); status != http.StatusOK || len(got.Entries) == 0 {
			t.Errorf("an admin doesn't get %s: %d", query, status)
		}
	}
	if status, _ := read(newBrowser(t, s.Server), ""); status != http.StatusUnauthorized {
		t.Errorf("nobody gets %d", status)
	}
	// That someone tried is in it, also if they'd do more than read.
	other.post(testkit.Portal+"/api/changes/suggest", fields{"remove": "1"}, nil)
	b.suggest(fields{"remove": "2"})
	waits := fields{"change": b.portal().Changes[0].ID}
	other.post(testkit.Portal+"/api/changes/cancel", waits, nil)
	if status := b.post(testkit.Portal+"/api/changes/cancel", waits, nil); status != http.StatusOK {
		t.Errorf("ben canceled his own removal: %d", status)
	}
	for _, purpose := range []string{"history", "changes/suggest", "changes/cancel"} {
		if e := find(t, s.trail(t, 0), "portal_refused", func(e trail.Entry) bool { return e.Purpose == purpose && e.Times == 0 }); e.Person != "2" || e.Session == "" {
			t.Errorf("got %+v", e)
		}
	}
	// That an admin read it is in it too.
	if e := find(t, s.trail(t, 0), "portal_used", func(e trail.Entry) bool { return e.Purpose == "history" && e.Target == "1" }); e.Person != "1" {
		t.Errorf("got %+v", e)
	}

	if _, err := s.store.Record(t.Context(), slices.Repeat([]trail.Entry{{ID: "x", Event: "signed_in", Person: "2", Session: "s"}}, 250), 1000); err != nil {
		t.Fatal(err)
	}
	seen, before := map[int64]bool{}, int64(0)
	for range 10 {
		_, page := read(other, fmt.Sprint("?before=", before))
		for _, e := range page.Entries {
			if seen[e.Number] {
				t.Errorf("entry %d comes twice", e.Number)
			}
			seen[e.Number] = true
		}
		if before = page.Before; before == 0 {
			break
		}
	}
	if len(seen) < 250+len(own.Entries) || before != 0 {
		t.Errorf("%d entries, and more before %d", len(seen), before)
	}
}

// Any word can be an account's ID, also one that the trail has for something else. Whoever has it sees no more than others, and is masked like them.
func TestHistoryOfAWordsAccount(t *testing.T) {
	s := start(t)
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{ID: "idle", Username: "carol", Name: "Carol", Email: "carol@example.com", Admin: true}})
	b, ben := s.member(t, "ben@example.com")
	other, carol := s.member(t, "carol@example.com")
	b.move(owner, "Owner/1.0")
	_, session := b.signIn(testkit.Issuer, ben)
	b.signIn(testkit.Portal, ben)
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET created = ?1, used = ?1", time.Now().Add(-store.PortalIdle).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := b.get(testkit.Portal + "/api/status"); status != http.StatusUnauthorized {
		t.Fatalf("ben is still signed in: %d", status)
	}
	other.move(thief, "Admin/1.0")
	other.signIn(testkit.Portal, carol)
	end := other.prove(testkit.Portal, "end-session", "auth.example.com "+session, carol)
	end["session"], end["where"] = session, "auth.example.com"
	if status := other.post(testkit.Portal+"/api/sessions/end", end, nil); status != http.StatusOK {
		t.Fatalf("ending ben's session: %d", status)
	}
	s.Server.write(t.Context(), true)
	read := func(b *browser) (out web.History) {
		t.Helper()
		if status, _, body := b.get(testkit.Portal + "/api/history"); status != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
			t.Fatalf("a history: %d", status)
		}
		return out
	}
	theirs := slices.DeleteFunc(read(other).Entries, func(e trail.Entry) bool { return e.Person == "idle" })
	if len(theirs) != 1 || theirs[0].By != "idle" || theirs[0].Target != session {
		t.Errorf("of others, carol sees more than what she did: %s", listing(theirs))
	}
	b.signIn(testkit.Portal, ben)
	own := read(b).Entries
	if left := find(t, own, "session_ended", func(e trail.Entry) bool { return e.Reason == "idle" }); left.By != "" || left.Client != owner || left.Session == "" {
		t.Errorf("ben doesn't see where he was signed out: %+v", left)
	}
	if ended := find(t, own, "session_ended", func(e trail.Entry) bool { return e.Reason == "" }); ended.By != "an admin" || ended.Client != "" || ended.Agent != "" || ended.Session != "" || ended.Device != "" {
		t.Errorf("ben sees %+v", ended)
	}
}

// follows reads what a server has of another one's trail, checks that it's the start of that, whole, and returns how much it has.
func (s *site) follows(t *testing.T, other *site) int {
	t.Helper()
	var has, is []string
	for _, one := range []struct {
		from *site
		of   string
		to   *[]string
	}{{s, other.config.Name(), &has}, {other, "", &is}} {
		if _, _, err := one.from.store.Trail(t.Context(), one.of, func(text string) error {
			*one.to = append(*one.to, text)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(has) > len(is) || !slices.Equal(has, is[:len(has)]) {
		t.Fatalf("it has %q, and that's no start of %q", has, is)
	}
	return len(has)
}

// TestExpiredGoesAnyway has a server that never runs for an hour. What has expired goes all the same, but not in the first hour of a new trail.keep,
// or the others would miss it.
func TestExpiredGoesAnyway(t *testing.T) {
	s := start(t)
	s.write(t, "DROP TRIGGER trail_stays")
	after := func(by time.Duration, gone bool) {
		t.Helper()
		s.events.Trace(t.Context(), "server_started")
		s.trail(t, 0)
		s.write(t, fmt.Sprintf(`UPDATE trail SET time = time - 1000 * 3600 * 24 * 4;
			UPDATE meta SET value = substr(value, 1, instr(value, ' ')) || (substr(value, instr(value, ' ') + 1) - %d) WHERE key = 'keep'`, by.Milliseconds()))
		again := &site{run(t, s.config), s.config}
		was := again.trail(t, 0)[0].Number
		if err := again.expire(t.Context()); err != nil {
			t.Fatal(err)
		}
		if is := again.trail(t, 0)[0].Number; is > was != gone {
			t.Errorf("after %v with keep at %v: the first was %d, and is %d", by, time.Duration(s.config.Trail.Keep), was, is)
		}
	}
	for _, keep := range []time.Duration{48 * time.Hour, 25 * time.Hour} {
		s.config.Trail.Keep = config.Duration(keep)
		after(0, false)
		after(59*time.Minute, false)
		after(2*time.Minute, true)
		after(0, true)
	}
	after(-48*time.Hour, false) // noted by a clock that was ahead
	after(61*time.Minute, true)
}

// TestTrailOutlivesItsServer has the other server away, on both sides of a restart. People sign in all the same, and this one is ready. Once it's back
// it gets everything, in order. Then someone writes this one's trail again, and the other one still has what they did, and says so.
func TestTrailOutlivesItsServer(t *testing.T) {
	a, b := testkit.Configs(t)
	a.Trail.SendTo = []string{b.Name()}
	first, second := upgraded(t, a, b)
	ready := func() {
		t.Helper()
		w := httptest.NewRecorder()
		first.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
		if w.Code != http.StatusOK {
			t.Errorf("not ready: %d", w.Code)
		}
	}
	address := a.Peers[0].Address
	a.Peers[0].Address = "127.0.0.1:1" // where nobody answers
	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { first.peers.Run(ctx) })
	first.seed(t)
	browser, key := first.member(t, "ada@example.com")
	signIn := func() string {
		t.Helper()
		status, session := browser.signIn(testkit.Issuer, key)
		if status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		return session
	}
	signIn()
	first.trail(t, 0)
	ready()
	if second.follows(t, first) > 0 {
		t.Fatal("it isn't away, so this tests nothing")
	}
	stop()
	running.Wait()

	a.Peers[0].Address = address
	again := &site{run(t, a), a}
	ctx, stop = context.WithCancel(t.Context())
	running.Go(func() { again.peers.Run(ctx) })
	defer func() { stop(); running.Wait() }()
	arrives := func(limit time.Duration) {
		t.Helper()
		count := len(again.trail(t, 0))
		within(t, limit, func() bool { return second.follows(t, again) >= count })
	}
	arrives(2 * time.Minute)
	browser = newBrowser(t, again.Server)
	thiefs := signIn()
	arrives(45 * time.Second) // without waiting for the next minute
	ready()
	from := second.next(t)
	if got := second.trail(t, 0); slices.ContainsFunc(got, func(e trail.Entry) bool { return e.Event == "peer_trail_changed" }) {
		t.Errorf("an alarm: %s", listing(got))
	}

	again.write(t, "DELETE FROM trail; DELETE FROM meta WHERE key = 'trail'")
	again.events.Trace(t.Context(), "server_started")
	again.trail(t, 0)
	within(t, 2*time.Minute, func() bool {
		return slices.ContainsFunc(second.trail(t, from), func(e trail.Entry) bool {
			return e.Event == "peer_trail_changed" && e.Peer == a.Name() && e.Reason == "went_back"
		})
	})
	kept := false
	if _, _, err := second.store.Trail(t.Context(), a.Name(), func(text string) error {
		kept = kept || strings.Contains(text, thiefs)
		return nil
	}); err != nil || !kept {
		t.Errorf("what the thief did is gone: %v", err)
	}
}

// TestTrailBesideTheRealThing has the last release share a database with this version, then go on alone, and then this one again. The trail is
// whole at the end, and says when the last release ran. The other server has a copy, and saw nothing wrong.
func TestTrailBesideTheRealThing(t *testing.T) {
	released, this := versions(t)
	t.Parallel()
	a, b := testkit.Configs(t)
	copied := []string{b.Name()}
	a.Trail.SendTo = copied
	now := launch(t, [2]string{this, this}, a, b)
	key := join(t, this, now, "1", "ada")
	signIn := func(at *process) string {
		t.Helper()
		ada := at.browse()
		status, session := ada.signIn(testkit.Issuer, key)
		if status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		ada.open(ada.begin(), session)
		return session
	}
	read := func() (all []trail.Entry) {
		t.Helper()
		db, err := store.OpenAsIs(t.Context(), a.Database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close() //nolint:errcheck // a test
		var c trail.Check
		end, _, err := db.Trail(t.Context(), "", func(text string) error {
			e, bad := c.Next(text)
			if all = append(all, e); bad != "" {
				t.Error(bad)
			}
			return nil
		})
		if bad := c.Finish(end); err != nil || len(bad) > 0 {
			t.Errorf("%v, %q", err, bad)
		}
		return all
	}
	has := func(session string) {
		wait(t, func() bool {
			return slices.ContainsFunc(read(), func(e trail.Entry) bool { return e.Session == session && e.Event == "app_opened" })
		})
	}
	ran := func() (older []time.Time) {
		for _, e := range read() {
			if e.Event == trail.OlderVersion {
				older = append(older, e.Time)
			}
		}
		return older
	}

	has(signIn(now[0]))
	if got := ran(); len(got) > 0 {
		t.Errorf("an older version ran at %v", got)
	}
	began := time.Now().Truncate(time.Millisecond)
	a.Trail.SendTo = nil // which the last release doesn't know
	old := launch(t, [2]string{released, released}, a, b)
	signIn(old[0])
	has(signIn(now[0]))
	wait(t, func() bool { return len(ran()) > 0 })
	beside := len(ran())
	now[0].stop()
	now[1].stop()
	old[0].stop()
	old[1].stop()
	old = launch(t, [2]string{released, released}, a, b)
	signIn(old[0])
	old[0].stop()
	old[1].stop()
	a.Trail.SendTo = copied
	last := launch(t, [2]string{this, this}, a, b)
	wait(t, func() bool { return len(ran()) > beside })
	for _, at := range ran() {
		if at.Before(began) {
			t.Errorf("an older version ran at %v, before %v", at, began)
		}
	}
	starts := 0
	for _, e := range read() {
		if e.Event == "server_started" {
			starts++
		}
	}
	if starts != 2 {
		t.Errorf("this version started %d times", starts)
	}

	session := signIn(last[0])
	// The first may have called before the other one listened, and tries again after a minute, or once something changes.
	if status := last[0].browse().paste(testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &testkit.Accounts()[1]}).Text); status != http.StatusOK {
		t.Fatalf("another account: %d", status)
	}
	db, err := store.OpenAsIs(t.Context(), b.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	of := func(peer string) string {
		var all strings.Builder
		if _, _, err := db.Trail(t.Context(), peer, func(text string) error {
			all.WriteString(text + "\n")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return all.String()
	}
	wait(t, func() bool { return strings.Contains(of(a.Name()), session) })
	var c trail.Check
	for text := range strings.Lines(of(a.Name())) {
		if _, bad := c.Next(strings.TrimSuffix(text, "\n")); bad != "" {
			t.Errorf("the copy: %s", bad)
		}
	}
	if own := of(""); strings.Contains(own, "peer_trail_changed") {
		t.Errorf("an alarm: %s", own)
	}
}
