package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/web"
)

func named(in fields, name string) fields {
	in["name"] = name
	return in
}

func TestPromptsAreForKnownActions(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, key)
	if status := ada.post(testkit.Portal+"/api/confirm/ask", fields{"action": "register", "target": "x"}, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("got %d", status)
	}
}

func TestBlock(t *testing.T) {
	s := start(t)
	ada, adaKey := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, adaKey)
	ben, benKey := s.member(t, "ben@example.com")
	ben.signIn(testkit.Portal, benKey)
	block := func(b *browser, key *testkit.Passkey, person string) int {
		in := b.prove(testkit.Portal, "block", person, key)
		in["person"] = person
		return b.post(testkit.Portal+"/api/people/block", in, nil)
	}
	if status := block(ben, benKey, "1"); status != http.StatusForbidden {
		t.Errorf("a member blocked an admin: %d", status)
	}
	if status := block(ada, benKey, "2"); status != http.StatusForbidden {
		t.Errorf("another person's passkey confirmed it: %d", status)
	}
	if _, _, body := ben.get(testkit.Portal + "/api/portal"); strings.Contains(body, "ada@example.com") {
		t.Error("a member sees other people")
	}
	if status := block(ada, adaKey, "2"); status != http.StatusOK {
		t.Fatalf("block: %d", status)
	}
	if _, _, body := ben.get(testkit.Portal + "/api/portal"); strings.Contains(body, "ben@example.com") {
		t.Error("the blocked person is still signed in")
	}
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusForbidden {
		t.Errorf("the blocked person signs in: %d", status)
	}
	if status, _ := ben.join(ben.invite("ben@example.com", false)); status != http.StatusForbidden {
		t.Errorf("the blocked person adds a passkey: %d", status)
	}
	if status := ben.post(testkit.Portal+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusUnauthorized {
		t.Errorf("the blocked person asks to be let in: %d", status)
	}
	if status := ada.post(testkit.Portal+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusOK {
		t.Errorf("asking to unblock: %d", status)
	}
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusForbidden {
		t.Errorf("asking alone lets them in: %d", status)
	}
	s.approve(t)
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusOK {
		t.Errorf("the unblocked person can't sign in: %d", status)
	}
}

// A cookie copied before a sign-in, or from an earlier one, must gain nothing from it.
func TestCopiedCookie(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	thief := newBrowser(t, s.Server)
	for range 2 {
		for _, origin := range []string{testkit.Portal, testkit.Issuer} {
			address, _ := url.Parse(origin)
			thief.client.Jar.SetCookies(address, b.client.Jar.Cookies(address))
			b.signIn(origin, key)
		}
		for _, page := range []string{testkit.Portal + "/api/portal", testkit.Issuer + "/api/accounts"} {
			if _, _, body := b.get(page); !strings.Contains(body, "ada@example.com") {
				t.Errorf("%s: the person isn't signed in", page)
			}
			if _, _, body := thief.get(page); strings.Contains(body, "ada@example.com") {
				t.Errorf("%s: the copied cookie is signed in", page)
			}
		}
	}
}

// A page that loads while another tab signs in must not bring the old cookie back.
func TestSlowPageKeepsTheSignIn(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.visit(testkit.Issuer + "/")
	address, _ := url.Parse(testkit.Issuer)
	before := newBrowser(t, s.Server)
	before.client.Jar.SetCookies(address, b.client.Jar.Cookies(address))
	b.signIn(testkit.Issuer, key)
	r, _ := before.client.Get(testkit.Issuer + "/")
	b.client.Jar.SetCookies(address, r.Cookies())
	if _, _, body := b.get(testkit.Issuer + "/api/accounts"); !strings.Contains(body, "ada@example.com") {
		t.Error("the sign-in is gone")
	}
}

// Signing out of the portal must not uncover whoever used this browser before.
func TestPortalShowsOnePerson(t *testing.T) {
	s := start(t)
	b, adaKey := s.member(t, "ada@example.com")
	_, benKey := s.member(t, "ben@example.com")
	b.signIn(testkit.Portal, adaKey)
	_, session := b.signIn(testkit.Portal, benKey)
	b.post(testkit.Portal+"/api/sign-out", fields{"session": session}, nil)
	if _, _, body := b.get(testkit.Portal + "/api/portal"); strings.Contains(body, "ada@example.com") {
		t.Error("the person before is signed in again")
	}
}

func TestEndSession(t *testing.T) {
	s := start(t)
	ada, adaKey := s.member(t, "ada@example.com")
	_, adaSession := ada.signIn(testkit.Portal, adaKey)
	ben, benKey := s.member(t, "ben@example.com")
	_, benSession := ben.signIn(testkit.Portal, benKey)
	end := func(b *browser, session string, proof fields) int {
		proof["session"] = session
		return b.post(testkit.Portal+"/api/sessions/end", proof, nil)
	}
	if status := end(ben, adaSession, ben.prove(testkit.Portal, "end-session", adaSession, benKey)); status != http.StatusForbidden {
		t.Errorf("a member ended another's session: %d", status)
	}
	if status := end(ada, benSession, fields{}); status != http.StatusForbidden {
		t.Errorf("an admin ended a session without a passkey: %d", status)
	}
	if status := end(ada, benSession, ada.prove(testkit.Portal, "end-session", benSession, adaKey)); status != http.StatusOK {
		t.Errorf("an admin couldn't end a session: %d", status)
	}
	// The cookies are still there, and worth nothing.
	if _, _, body := ben.get(testkit.Portal + "/api/portal"); strings.Contains(body, "ben@example.com") {
		t.Error("the session that an admin ended goes on")
	}
	if status := end(ada, adaSession, fields{}); status != http.StatusOK {
		t.Errorf("one's own session: %d", status)
	}
	if _, _, body := ada.get(testkit.Portal + "/api/portal"); strings.Contains(body, "ada@example.com") {
		t.Error("one's own session goes on")
	}
	for origin, page := range map[string]string{testkit.Portal: "/api/portal", testkit.Issuer: "/api/accounts"} {
		_, session := ada.signIn(origin, adaKey)
		if status := ada.post(origin+"/api/sign-out", fields{"session": session}, nil); status != http.StatusOK {
			t.Errorf("signing out: %d", status)
		}
		if _, _, body := ada.get(origin + page); strings.Contains(body, "ada@example.com") {
			t.Errorf("%s: still signed in", origin)
		}
	}
}

// A sign-in ends when its time is over, though the browser keeps its cookie and nobody has cleaned up yet.
func TestSignInEnds(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	// after lets that much time pass, but for the portal's shorter limit without use.
	after := func(past time.Duration) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET reusable = reusable - ?1, expires = expires - ?1", past.Milliseconds()); err != nil {
			t.Fatal(err)
		}
	}
	signedIn := func(want bool) {
		t.Helper()
		for _, page := range []string{testkit.Portal + "/api/portal", testkit.Issuer + "/api/accounts"} {
			if _, _, body := b.get(page); strings.Contains(body, "ada@example.com") != want {
				t.Errorf("%s: signed in is %v", page, !want)
			}
		}
		if all, err := s.store.Sessions(t.Context()); err != nil || len(all) > 0 != want {
			t.Errorf("listed: %+v, %v", all, err)
		}
	}
	const last = time.Minute
	after(time.Duration(s.config.Session) - last)
	signedIn(true)
	after(last)
	signedIn(false)
	if status := b.post(testkit.Issuer+"/api/requests/"+b.begin()+"/continue", fields{"session": session}, nil); status != http.StatusUnauthorized {
		t.Errorf("it opens an app: %d", status)
	}
}

// The server signs an idle portal out by itself, whatever the page does, and only the portal.
func TestIdlePortalSignsOut(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	// idle makes every session as old as that, and unused since.
	idle := func(past time.Duration) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET created = ?1, used = ?1", time.Now().Add(-past).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	signedIn := func(origin, path string) bool {
		t.Helper()
		_, _, body := b.get(origin + path)
		return strings.Contains(body, "ada@example.com")
	}
	status := func() int {
		t.Helper()
		status, _, _ := b.get(testkit.Portal + "/api/status")
		return status
	}

	// Polling works until then, but isn't use.
	idle(store.PortalIdle - time.Second)
	if got := status(); got != http.StatusOK {
		t.Fatalf("polling before the end: %d", got)
	}
	time.Sleep(1100 * time.Millisecond)
	if got := status(); got != http.StatusUnauthorized {
		t.Errorf("polling kept the portal signed in: %d", got)
	}
	if signedIn(testkit.Portal, "/api/portal") {
		t.Error("the portal is still signed in")
	}
	if !signedIn(testkit.Issuer, "/api/accounts") {
		t.Error("the sign-in for apps ended too")
	}

	_, session := b.signIn(testkit.Portal, key)
	idle(store.PortalIdle - time.Second)
	if !signedIn(testkit.Portal, "/api/portal") {
		t.Error("signed out too early")
	}
	time.Sleep(1100 * time.Millisecond)
	if !signedIn(testkit.Portal, "/api/portal") {
		t.Error("use doesn't count")
	}

	// Without a poll or page load first, an action is refused all the same.
	idle(store.PortalIdle)
	if got := b.post(testkit.Portal+"/api/sessions/end", fields{"session": session}, nil); got != http.StatusUnauthorized {
		t.Errorf("an idle portal took an action: %d", got)
	}

	// A closed page never comes back to be told.
	b.signIn(testkit.Portal, key)
	idle(store.PortalIdle)
	if err := s.store.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	left, err := s.store.Sessions(t.Context())
	if err != nil || len(left) != 1 || left[0].Portal {
		t.Errorf("after a purge: %+v, %v", left, err)
	}
}

func TestOtherSitesCantPost(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Portal, key)
	body, _ := json.Marshal(fields{"session": session})
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Portal+"/api/sign-out", strings.NewReader(string(body)))
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Origin", "https://evil.example.com")
	response, err := b.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Errorf("got %d", response.StatusCode)
	}
}

// Another site's page can't keep an idle portal signed in by asking for it again and again.
func TestOtherSitesCantAsk(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.signIn(testkit.Portal, key)
	for from, want := range map[string]int{"same-site": http.StatusForbidden, "cross-site": http.StatusForbidden, "same-origin": http.StatusOK} {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Portal+"/api/portal", nil)
		r.Header.Set("Sec-Fetch-Site", from)
		response, err := b.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Errorf("%s: got %d", from, response.StatusCode)
		}
	}
}

// TestSwap runs two versions on one database, as a deploy does.
func TestSwap(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	request := b.begin()
	s.Server = run(t, s.config)
	b.client.Transport = s.Server
	_, session := b.signIn(testkit.Issuer, key)
	if got := s.token(t, testkit.Secret, "code", b.open(request, session)); got.ID == "" {
		t.Errorf("got %+v", got)
	}
}

// The operator sees why, in the log: nobody else can reach this port.
func TestHealthSaysWhatFails(t *testing.T) {
	s := start(t)
	health := func() int {
		w := httptest.NewRecorder()
		s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
		return w.Code
	}
	if got := health(); got != http.StatusOK {
		t.Errorf("got %d", got)
	}
	out := logged(t)
	_ = s.store.Close()
	if got := health(); got != http.StatusServiceUnavailable || !strings.Contains(out.String(), "database is closed") {
		t.Errorf("got %d and %s", got, out)
	}
}

// Traffic must not go to a server that others refuse or that waits, but one that's down or in trouble holds up no swap.
func TestReadyToSwitchTraffic(t *testing.T) {
	first, second := pair(t)
	answers := func(s *Server, code int, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
		if w.Code != code || w.Body.String() != body {
			t.Errorf("got %d and %q, not %q", w.Code, w.Body, body)
		}
	}
	talks := func(want peers.Result) {
		t.Helper()
		_ = first.peers.Talk(t.Context(), "auth2.example.com")
		if all, err := first.peers.Status(t.Context()); err != nil || all[0].Result != want {
			t.Fatalf("got %+v, %v", all, err)
		}
	}
	const ready, refused = "ready\n", "no: auth2.example.com refuses this server. The log there says why\n"
	talks(peers.Reached)
	answers(first.Server, http.StatusOK, ready)
	key := second.config.Peers[0].Key
	second.config.Peers[0].Key = first.config.Peers[0].Key // not the first one's
	talks(peers.Refused)
	answers(first.Server, http.StatusServiceUnavailable, refused)
	second.config.Peers[0].Key = key
	talks(peers.Reached)
	answers(first.Server, http.StatusOK, ready)
	_ = second.store.Close()
	talks(peers.Refused)
	answers(first.Server, http.StatusOK, ready)
	address := first.config.Peers[0].Address
	first.config.Peers[0].Address = free(t)
	talks(peers.Unreachable)
	answers(first.Server, http.StatusOK, ready)

	// Every reason is said at once.
	first.config.Peers[0].Address, second.config.Peers[0].Key = address, first.config.Peers[0].Key
	talks(peers.Refused)
	other, err := hybrid.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.store.Trust(t.Context(), other.Public(), testkit.RPID); err != nil {
		t.Fatal(err)
	}
	const waits = "no: this server waits for symbolon approve --baseline\n"
	answers(first.Server, http.StatusServiceUnavailable, waits+refused)
	_ = first.store.Close()
	answers(first.Server, http.StatusServiceUnavailable, "no: the database doesn't answer. The log says why\n")
}

func TestMetrics(t *testing.T) {
	s := start(t)
	s.member(t, "ada@example.com")
	w := httptest.NewRecorder()
	s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`symbolon_events_total{event="line_used"} 1`, `symbolon_events_total{event="code_replayed"} 0`,
		`symbolon_machine_secret_expires_timestamp_seconds{account="3"}`, "symbolon_state_info{", "symbolon_signing_key_info{",
		`symbolon_build_info{version="dev"} 1`, `symbolon_config_info{sha256="` + s.config.Hash + `"} 1`,
		"symbolon_waiting 0", "symbolon_clashes 0",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("no %s in:\n%s", want, w.Body)
		}
	}
	// A whole word: a hash may hold the letters.
	if name := regexp.MustCompile(`(?i)\bada\b`).FindString(w.Body.String()); name != "" {
		t.Error("the metrics name a person")
	}
}

// devices returns the sessions that the portal shows by device, or fails if one has none.
func devices(t *testing.T, sessions []web.Session) map[string][]web.Session {
	t.Helper()
	all := map[string][]web.Session{}
	for _, one := range sessions {
		if one.Device == nil {
			t.Fatalf("a session without a device: %+v", one)
		}
		all[one.Device.ID] = append(all[one.Device.ID], one)
	}
	return all
}

func TestSignInsAreGroupedByDevice(t *testing.T) {
	s := start(t)
	ada, key := s.admin(t)
	_, benKey := s.member(t, "ben@example.com")
	home := ada.portal().Sessions[0]
	if home.Device == nil || !home.Device.New || !home.Device.Here || home.Device.Since != home.Created || home.Where != "account.example.com" {
		t.Fatalf("the portal's own: %+v", home)
	}
	out := logged(t)
	desk := newBrowser(t, s.Server)
	desk.client.Transport = trip(func(r *http.Request) (*http.Response, error) {
		r.RemoteAddr = "192.0.2.7:1234"
		return s.RoundTrip(r)
	})
	for range 4 {
		desk.signIn(testkit.Issuer, key)
	}
	fresh := desk.begin("prompt", "login")
	desk.open(fresh, desk.signInFor(fresh, key))
	if text := out.String(); strings.Count(text, `"new_device":true`) != 1 || strings.Count(text, `"new_device":false`) != 4 {
		t.Errorf("the events: %s", text)
	}
	for range 2 { // two private windows of the same browser, or two like it
		newBrowser(t, s.Server).signIn(testkit.Issuer, key)
	}
	desk.signIn(testkit.Issuer, benKey)

	mine := devices(t, ada.portal().Sessions)
	var of []int
	var five string
	for id, all := range mine {
		if of = append(of, len(all)); len(all) == 5 {
			five = id
		}
	}
	if slices.Sort(of); !slices.Equal(of, []int{1, 1, 1, 5}) {
		t.Fatalf("sign-ins on each device: %v", of)
	}
	if last := mine[five][0]; last.Address != "192.0.2.7" || last.Where != "auth.example.com" || len(last.Apps) != 1 || last.Passkey != "Laptop" {
		t.Errorf("the last one: %+v", last)
	}

	// Ben used the same browser, and neither of them hears of the other. An admin sees his device, and not what he calls it.
	ben := newBrowser(t, s.Server)
	ben.signIn(testkit.Portal, benKey)
	var his string
	for id, all := range devices(t, ben.portal().Sessions) {
		if mine[id] != nil {
			t.Error("two people have the same device")
		}
		if all[0].Where == "auth.example.com" {
			if his = id; !all[0].Device.New {
				t.Error("it isn't new to him, so someone else used it")
			}
		}
	}
	rename := func(b *browser, by *testkit.Passkey, asked, device string) int {
		t.Helper()
		in := named(b.prove(testkit.Portal, "rename-device", asked, by), " Ben's  desk ")
		in["device"] = device
		return b.post(testkit.Portal+"/api/devices/rename", in, nil)
	}
	if status := rename(ben, benKey, his, his); status != http.StatusOK || devices(t, ben.portal().Sessions)[his][0].Device.Name != "Ben's desk" {
		t.Errorf("renaming: %d", status)
	}
	if status := rename(ben, benKey, his, five); status != http.StatusForbidden {
		t.Errorf("the proof for one device renames another: %d", status)
	}
	if status := rename(ada, key, his, his); status != http.StatusNotFound {
		t.Errorf("an admin renames another's: %d", status)
	}
	if status := ben.post(testkit.Portal+"/api/devices/rename", fields{"device": his, "name": "x", "id": "", "answer": fields{}}, nil); status != http.StatusForbidden {
		t.Errorf("without a passkey: %d", status)
	}
	for _, person := range ada.portal().People {
		if person.ID == "2" && devices(t, person.Sessions)[his][0].Device.Name != "" {
			t.Error("an admin sees the name")
		}
	}

	end := func(b *browser, device string, in fields) int {
		t.Helper()
		in["device"] = device
		return b.post(testkit.Portal+"/api/devices/end", in, nil)
	}
	for name, status := range map[string]int{
		"another's":                    end(ben, five, ben.prove(testkit.Portal, "end-device", five, benKey)),
		"an admin without a passkey":   end(ada, his, fields{}),
		"an admin with proof for more": end(ada, his, ada.prove(testkit.Portal, "end-device", five, key)),
		"proof for a session":          end(ada, his, ada.prove(testkit.Portal, "end-session", his, key)),
	} {
		if status != http.StatusForbidden {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status := end(ada, "", fields{}); status != http.StatusUnprocessableEntity {
		t.Errorf("no device: %d", status)
	}
	if status := end(ada, five, fields{}); status != http.StatusOK || len(ada.portal().Sessions) != 3 {
		t.Errorf("one's own: %d, and %d sessions are left", status, len(ada.portal().Sessions))
	}
	if _, _, body := desk.get(testkit.Issuer + "/api/accounts"); strings.Contains(body, "ada@example.com") || !strings.Contains(body, "ben@example.com") {
		t.Errorf("signed in there: %s", body)
	}
	if status := end(ada, his, ada.prove(testkit.Portal, "end-device", his, key)); status != http.StatusOK {
		t.Errorf("an admin couldn't end it: %d", status)
	}
	if _, _, body := desk.get(testkit.Issuer + "/api/accounts"); strings.Contains(body, "ben@example.com") {
		t.Error("he's still signed in there")
	}
}

func TestDeviceEndsFromAnotherServer(t *testing.T) {
	first, second := pair(t)
	ada, key := first.admin(t)
	first.talk(t)
	there := newBrowser(t, second.Server)
	for range 3 {
		there.signIn(testkit.Other, key)
	}
	_, kept := newBrowser(t, second.Server).signIn(testkit.Other, key)
	first.talk(t)
	for id, all := range devices(t, ada.portal().Sessions) {
		if len(all) == 3 {
			if all[0].Where != "auth2.example.com" || all[0].Device.Here || all[0].Address != "" {
				t.Errorf("another server's: %+v", all[0])
			}
			if status := ada.post(testkit.Portal+"/api/devices/end", fields{"device": id}, nil); status != http.StatusOK {
				t.Fatalf("ending it: %d", status)
			}
		}
	}
	if left := ada.portal().Sessions; len(left) != 2 {
		t.Errorf("shown: %+v", left)
	}
	first.talk(t)
	if left, err := second.store.Sessions(t.Context()); err != nil || len(left) != 1 || left[0].ID != kept {
		t.Errorf("left there: %+v, %v", left, err)
	}
}
