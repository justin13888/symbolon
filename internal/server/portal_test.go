package server

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/line"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/web"
)

func TestSignedLine(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	signed := s.line(t, line.AddPasskey, "ada@example.com")
	if status, _ := b.recover(signed); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if status, _ := b.recover(signed); status != http.StatusForbidden {
		t.Errorf("a used line: got %d", status)
	}
	if status, _ := b.recover(s.line(t, line.AddPasskey, "nobody@example.com")); status != http.StatusNotFound {
		t.Errorf("an unknown email: got %d", status)
	}
	// A line that unblocks can't register a passkey, also by skipping the first step.
	status := b.post(testkit.Portal+"/api/lines/add-passkey", fields{"line": s.line(t, line.Unblock, "ada@example.com"), "id": "x", "answer": fields{}}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("an unblocking line: got %d", status)
	}
}

// What a line was for is told only once it has passed every check.
func TestRefusedLinesLookAlike(t *testing.T) {
	s := start(t)
	other, _ := hybrid.GenerateKey()
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com"}
	seen := map[string][]string{}
	for _, l := range []line.Line{
		{Purpose: line.SetAccount, Account: &eve},
		{Purpose: line.AddPasskey, Who: "eve"},
		{Purpose: line.Unblock, Who: "eve"},
		{Purpose: line.StartOver, Who: "eve"},
		{Purpose: line.RemoveAccount, Who: "eve"},
	} {
		sign := func(key *hybrid.PrivateKey, audience string, at time.Time) string {
			l.Audience = audience
			text, err := line.Sign(key, l, at, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			return text
		}
		used := sign(s.keys.Line, testkit.Portal, time.Now())
		b := newBrowser(t, s.Server)
		switch l.Purpose {
		case line.AddPasskey, line.StartOver:
			if status, _ := b.recover(used); status != http.StatusOK {
				t.Fatalf("%s: %d", l.Purpose, status)
			}
		case line.Unblock:
			if err := s.store.Block(t.Context(), "4"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(1100 * time.Millisecond) // lines are signed in whole seconds, and must be newer than the block
			used = sign(s.keys.Line, testkit.Portal, time.Now())
			fallthrough
		default:
			if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": used}, nil); status != http.StatusOK {
				t.Fatalf("%s: %d", l.Purpose, status)
			}
		}
		for name, text := range map[string]string{
			"used": used, "forged": sign(other, testkit.Portal, time.Now()), "expired": sign(s.keys.Line, testkit.Portal, time.Now().Add(-time.Hour)),
			"another portal's": sign(s.keys.Line, "https://account.example.org", time.Now()), "changed": used[:len(used)-9] + "AAAAAAAAA",
		} {
			for _, path := range []string{"use", "add-passkey"} {
				var out json.RawMessage
				status := b.post(testkit.Portal+"/api/lines/"+path, map[string]fields{"use": {"line": text}, "add-passkey": {"line": text, "id": "x", "answer": fields{}}}[path], &out)
				answer := http.StatusText(status) + " " + string(out)
				seen[answer] = append(seen[answer], string(l.Purpose)+" "+name+" "+path)
			}
		}
	}
	if len(seen) != 1 {
		t.Errorf("%d different answers: %v", len(seen), seen)
	}
}

// A passkey from a line is stored whole or not at all, wherever the server dies, and works before anyone names it.
func TestPasskeyByLineOutlivesCrashes(t *testing.T) {
	for _, purpose := range []line.Purpose{line.AddPasskey, line.StartOver} {
		t.Run(string(purpose), func(t *testing.T) {
			s := start(t)
			b, before := s.member(t, "ada@example.com")
			had := map[line.Purpose]int{line.AddPasskey: 1, line.StartOver: 0}[purpose]
			crash := func() {
				t.Helper()
				_ = s.store.Close()
				s.Server = run(t, s.config)
				b.client.Transport = s.Server
			}
			// passkeys returns their names, oldest first.
			passkeys := func() []string {
				t.Helper()
				all, err := s.store.Passkeys(t.Context(), "1")
				if err != nil {
					t.Fatal(err)
				}
				names := make([]string, len(all))
				for i, p := range all {
					names[i] = p.Name
				}
				return names
			}
			signed := s.line(t, purpose, "ada@example.com")
			ask := func() (p prompt) {
				t.Helper()
				var out struct{ Prompt prompt }
				if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": signed}, &out); status != http.StatusOK {
					t.Fatalf("using the line: %d", status)
				}
				return out.Prompt
			}
			add := func(p prompt, key *testkit.Passkey) int {
				t.Helper()
				return b.post(testkit.Portal+"/api/lines/add-passkey", fields{
					"line": signed, "id": p.ID, "answer": json.RawMessage(key.Register(t, testkit.Portal, p.Options)),
				}, nil)
			}

			// Before the device made a passkey, and before the server got it.
			ask()
			crash()
			lost := ask()
			if got := passkeys(); len(got) != 1 {
				t.Fatalf("a prompt changed something: %q", got)
			}

			// While it's stored: nothing of the change stays, and the line still works.
			db, err := sql.Open("sqlite", s.config.Database)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close() //nolint:errcheck // a test
			if _, err := db.ExecContext(t.Context(), "CREATE TRIGGER dies BEFORE INSERT ON passkeys BEGIN SELECT RAISE(ABORT, 'dies'); END"); err != nil {
				t.Fatal(err)
			}
			if status := add(lost, testkit.NewPasskey()); status != http.StatusInternalServerError {
				t.Errorf("storing it failed, but got %d", status)
			}
			crash()
			if _, err := db.ExecContext(t.Context(), "DROP TRIGGER dies"); err != nil {
				t.Fatal(err)
			}
			if status, _ := b.signIn(testkit.Portal, before); status != http.StatusOK || len(passkeys()) != 1 {
				t.Errorf("the passkey from before: %d, of %q", status, passkeys())
			}

			// Between the prompt and its answer, which another process may take. The answer to this may get lost.
			key, prompt := testkit.NewPasskey(), ask()
			crash()
			if status := add(prompt, key); status != http.StatusOK {
				t.Fatalf("adding it: %d", status)
			}
			crash()
			if got := passkeys(); len(got) != had+1 || got[had] != "New passkey" {
				t.Fatalf("got %q", got)
			}
			if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": signed}, nil); status != http.StatusForbidden {
				t.Errorf("the line works again: %d", status)
			}

			// Before it's named, and while it is. Naming takes what any other renaming does.
			all, _ := s.store.Passkeys(t.Context(), "1")
			id := base64.RawURLEncoding.EncodeToString(all[had].ID)
			rename := func(b *browser, proof fields) int {
				proof["passkey"] = id
				return b.post(testkit.Portal+"/api/passkeys/rename", named(proof, "Laptop"), nil)
			}
			stranger := newBrowser(t, s.Server)
			if status := rename(stranger, fields{"id": "", "answer": fields{}}); status != http.StatusUnauthorized {
				t.Errorf("naming it without signing in: %d", status)
			}
			if status, _ := b.signIn(testkit.Portal, key); status != http.StatusOK {
				t.Fatalf("the unnamed passkey: %d", status)
			}
			if status := rename(b, fields{"id": "", "answer": fields{}}); status != http.StatusForbidden {
				t.Errorf("naming it without a passkey: %d", status)
			}
			proof := b.prove(testkit.Portal, "rename-passkey", id, key)
			crash()
			if got := passkeys(); got[had] != "New passkey" {
				t.Errorf("got %q", got)
			}
			if status := rename(b, proof); status != http.StatusOK {
				t.Errorf("naming it: %d", status)
			}
			crash()
			if got := passkeys(); got[had] != "Laptop" {
				t.Errorf("got %q", got)
			}
		})
	}
}

func TestPasskeys(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.signIn(testkit.Portal, key)
	add := func() *testkit.Passkey {
		t.Helper()
		var p prompt
		if status := b.post(testkit.Portal+"/api/passkeys/begin", named(b.prove(testkit.Portal, "add-passkey", "", key), "phone"), &p); status != http.StatusOK {
			t.Fatalf("begin: %d", status)
		}
		added := testkit.NewPasskey()
		if status := b.post(testkit.Portal+"/api/passkeys/add", fields{"id": p.ID, "name": "new", "answer": json.RawMessage(added.Register(t, testkit.Portal, p.Options))}, nil); status != http.StatusOK {
			t.Fatalf("add: %d", status)
		}
		return added
	}
	remove := func(id string, proof fields) int {
		proof["passkey"] = id
		return b.post(testkit.Portal+"/api/passkeys/remove", proof, nil)
	}
	second := add()
	if status := b.post(testkit.Portal+"/api/passkeys/rename", fields{"passkey": b.keysOn()[0], "name": "x", "id": "", "answer": fields{}}, nil); status != http.StatusForbidden {
		t.Errorf("renaming without a passkey: got %d", status)
	}
	first := b.keysOn()[0]
	if status := remove(first, b.prove(testkit.Portal, "remove-passkey", first, key)); status != http.StatusConflict {
		t.Errorf("removing one of two: got %d", status)
	}
	add()
	if status := remove(first, b.prove(testkit.Portal, "remove-passkey", b.keysOn()[1], key)); status != http.StatusForbidden {
		t.Errorf("a prompt for another passkey: got %d", status)
	}
	if status := remove(first, b.prove(testkit.Portal, "", "", key)); status != http.StatusForbidden {
		t.Errorf("a sign-in prompt: got %d", status)
	}
	if status := remove(first, b.prove(testkit.Portal, "remove-passkey", first, second)); status != http.StatusOK {
		t.Errorf("removing one of three: got %d", status)
	}
	if status, _ := b.signIn(testkit.Portal, key); status != http.StatusForbidden {
		t.Errorf("the removed passkey signs in: %d", status)
	}
	if status := b.post(testkit.Portal+"/api/passkeys/rename", fields{"passkey": first, "name": "x", "id": "", "answer": fields{}}, nil); status != http.StatusUnauthorized {
		t.Errorf("its session goes on: %d", status)
	}
}

func named(in fields, name string) fields {
	in["name"] = name
	return in
}

// The device keeps a passkey it created even if the server then refuses it, so refusals must come first.
func TestRefusedBeforeTheDeviceCreatesAPasskey(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, key)
	for name, want := range map[string]int{
		strings.Repeat("ж", 60): http.StatusOK, strings.Repeat("ж", 61): http.StatusBadRequest, "  ": http.StatusBadRequest,
	} {
		if status := ada.post(testkit.Portal+"/api/passkeys/begin", named(ada.prove(testkit.Portal, "add-passkey", "", key), name), nil); status != want {
			t.Errorf("begin with %q: got %d, want %d", name, status, want)
		}
	}
	if err := s.store.Block(t.Context(), "2"); err != nil {
		t.Fatal(err)
	}
	signed := s.line(t, line.AddPasskey, "ben@example.com")
	if status := ada.post(testkit.Portal+"/api/lines/use", fields{"line": signed}, nil); status != http.StatusForbidden {
		t.Errorf("blocked: got %d", status)
	}
}

func TestHugeKeyIsRefused(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	b.visit(testkit.Portal + "/line")
	for size, want := range map[int]int{512: http.StatusOK, 8 << 10: http.StatusForbidden} {
		signed := s.line(t, line.AddPasskey, "ada@example.com")
		var out struct{ Prompt prompt }
		b.post(testkit.Portal+"/api/lines/use", fields{"line": signed}, &out)
		answer := testkit.RegisterRSA(t, testkit.Portal, out.Prompt.Options, size)
		in := fields{"line": signed, "id": out.Prompt.ID, "answer": json.RawMessage(answer)}
		if status := b.post(testkit.Portal+"/api/lines/add-passkey", in, nil); status != want {
			t.Errorf("%d-byte modulus: got %d, want %d", size, status, want)
		}
	}
}

func TestPromptsAreForKnownActions(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, key)
	if status := ada.post(testkit.Portal+"/api/confirm/ask", fields{"action": "register", "target": "x"}, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("got %d", status)
	}
}

func TestPendingPasskeyDiesWithItsSession(t *testing.T) {
	s := start(t)
	ada, stolen := s.member(t, "ada@example.com")
	ben, benKey := s.member(t, "ben@example.com")
	_, session := ben.signIn(testkit.Portal, stolen)
	var p prompt
	if status := ben.post(testkit.Portal+"/api/passkeys/begin", named(ben.prove(testkit.Portal, "add-passkey", "", stolen), "backdoor"), &p); status != http.StatusOK {
		t.Fatalf("begin: %d", status)
	}
	ada.signIn(testkit.Portal, stolen)
	if status := ada.post(testkit.Portal+"/api/sessions/end", fields{"session": session}, nil); status != http.StatusOK {
		t.Fatalf("end: %d", status)
	}
	ben.signIn(testkit.Portal, benKey)
	key := testkit.NewPasskey()
	in := fields{"id": p.ID, "name": "backdoor", "answer": json.RawMessage(key.Register(t, testkit.Portal, p.Options))}
	if status := ben.post(testkit.Portal+"/api/passkeys/add", in, nil); status != http.StatusForbidden {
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
	if status, _ := ben.recover(s.line(t, line.AddPasskey, "ben@example.com")); status != http.StatusForbidden {
		t.Errorf("the blocked person adds a passkey: %d", status)
	}
	if status := ben.post(testkit.Portal+"/api/lines/use", fields{"line": s.line(t, line.Unblock, "ben@example.com")}, nil); status != http.StatusOK {
		t.Errorf("unblock: %d", status)
	}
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
	if status := end(ada, adaSession, fields{}); status != http.StatusOK {
		t.Errorf("one's own session: %d", status)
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

// TestReplica follows one person across both servers.
func TestReplica(t *testing.T) {
	portal, replica, keys := testkit.Configs(t)
	away := run(t, replica)
	link := httptest.NewUnstartedServer(away.Sync.Handler)
	link.TLS = away.Sync.TLSConfig
	link.StartTLS()
	defer link.Close()
	portal.Portal.Target.Address = link.Listener.Addr().String()
	home := &site{run(t, portal), portal, keys}
	home.seed(t)
	send := func() {
		t.Helper()
		time.Sleep(2 * time.Millisecond) // a later snapshot needs a later millisecond
		if err := home.sender.Send(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	ada, adaKey := home.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, adaKey)
	_, benKey := home.member(t, "ben@example.com")
	send()

	var now struct{ Replica web.Replica }
	_, _, body := ada.get(testkit.Portal + "/api/status")
	if _ = json.Unmarshal([]byte(body), &now); now.Replica.Name != "auth2.example.com" || !now.Replica.Reachable || !now.Replica.InStep {
		t.Errorf("the replica's status: %s", body)
	}
	if status, _, body := newBrowser(t, home.Server).get(testkit.Portal + "/api/status"); status != http.StatusUnauthorized || strings.Contains(body, "auth2") {
		t.Errorf("a stranger sees the replica: %d %s", status, body)
	}

	ben := newBrowser(t, away)
	ben.visit(testkit.Replica + "/")
	status, session := ben.signIn(testkit.Replica, benKey)
	if status != http.StatusOK {
		t.Fatalf("signing in on the replica: %d", status)
	}
	send()
	if _, _, body := ada.get(testkit.Portal + "/api/portal"); !strings.Contains(body, session) || !strings.Contains(body, "auth2.example.com") {
		t.Error("the portal doesn't show the replica's session")
	}
	var seen web.SignedIn
	_, _, body = ada.get(testkit.Portal + "/api/portal")
	_ = json.Unmarshal([]byte(body), &seen)
	sessions := slices.Clone(seen.Portal.Sessions)
	for _, person := range seen.Portal.People {
		sessions = append(sessions, person.Sessions...)
	}
	if len(sessions) != 2 || sessions[0].Passkey != "New passkey" || sessions[1].Passkey != "New passkey" {
		t.Errorf("the sessions don't name their passkeys: %s", body)
	}
	in := ada.prove(testkit.Portal, "end-session", session, adaKey)
	in["session"] = session
	if status := ada.post(testkit.Portal+"/api/sessions/end", in, nil); status != http.StatusOK {
		t.Fatalf("ending it: %d", status)
	}
	send()
	if _, _, body := ben.get(testkit.Replica + "/api/accounts"); strings.Contains(body, "ben@example.com") {
		t.Error("the replica's session goes on")
	}
	in = ada.prove(testkit.Portal, "block", "2", adaKey)
	in["person"] = "2"
	ada.post(testkit.Portal+"/api/people/block", in, nil)
	send()
	if status, _ := ben.signIn(testkit.Replica, benKey); status != http.StatusForbidden {
		t.Errorf("the blocked person signs in on the replica: %d", status)
	}
	if status, _, _ := ben.get(testkit.Portal + "/api/portal"); status != http.StatusMisdirectedRequest {
		t.Errorf("the replica serves the portal: %d", status)
	}
}

// TestStaleReplica cuts a replica off from its portal.
func TestStaleReplica(t *testing.T) {
	portal, c, keys := testkit.Configs(t)
	c.Replica.MaxStaleness = config.Duration(time.Hour)
	home, away := &site{run(t, portal), portal, keys}, run(t, c)
	home.seed(t)
	_, key := home.member(t, "ada@example.com")
	state, err := home.store.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := away.store.Apply(t.Context(), state, time.Now().Add(-59*time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, away)
	status, session := b.signIn(testkit.Replica, key)
	if status != http.StatusOK {
		t.Fatalf("with a copy that's fresh enough: %d", status)
	}
	_, next, _ := b.get(strings.Replace(authorize(), testkit.Issuer, testkit.Replica, 1))
	request := next.Query().Get("request")
	c.Replica.MaxStaleness = config.Duration(58 * time.Minute) // rather than wait
	if status := b.post(testkit.Replica+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status != http.StatusServiceUnavailable {
		t.Errorf("opening an app: %d", status)
	}
	if status, _ := b.signIn(testkit.Replica, key); status != http.StatusServiceUnavailable {
		t.Errorf("signing in: %d", status)
	}
	for _, grant := range []string{"refresh_token", "client_credentials"} {
		form := url.Values{"grant_type": {grant}, "refresh_token": {"x"}, "audience": {"notes"}, "client_id": {"backup"}, "client_secret": {testkit.Secret}}
		response, err := b.client.PostForm(testkit.Replica+"/oauth/token", form)
		if err != nil || response.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s: %v %v", grant, response.StatusCode, err)
		}
	}
	w := httptest.NewRecorder()
	if err := away.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="stale_replica"} 4`) || !strings.Contains(w.Body.String(), `{event="internal_error"} 0`) {
		t.Errorf("got %v", w.Body)
	}
	c.Replica.MaxStaleness = config.Duration(time.Hour)
	if err := away.store.Apply(t.Context(), state, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.signIn(testkit.Replica, key); status != http.StatusServiceUnavailable {
		t.Errorf("with a copy from the future, whose age nobody knows: %d", status)
	}
	c.Replica.MaxStaleness = 0
	if status, _ := b.signIn(testkit.Replica, key); status != http.StatusOK {
		t.Errorf("without a limit: %d", status)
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

func TestMetrics(t *testing.T) {
	s := start(t)
	s.member(t, "ada@example.com")
	w := httptest.NewRecorder()
	s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`symbolon_events_total{event="line_used"} 1`, `symbolon_events_total{event="code_replayed"} 0`,
		`symbolon_machine_secret_expires_timestamp_seconds{account="3"}`, "symbolon_state_info{", "symbolon_signing_key_info{",
		`symbolon_build_info{version="dev"} 1`, `symbolon_config_info{sha256="` + s.config.Hash + `"} 1`,
		`symbolon_delivery_result{result="delivered"} 0`, "symbolon_delivery_attempt_timestamp_seconds 0",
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

// Moving the portal to another name under the RP ID changes nothing but where it answers.
func TestPortalMoves(t *testing.T) {
	const moved = "https://people.example.com"
	c, replica, keys := testkit.Configs(t)
	away := run(t, replica)
	link := httptest.NewUnstartedServer(away.Sync.Handler)
	link.TLS = away.Sync.TLSConfig
	link.StartTLS()
	defer link.Close()
	c.Portal.Target.Address = link.Listener.Addr().String()
	s := &site{run(t, c), c, keys}
	s.seed(t)

	b, passkey := s.member(t, "ada@example.com")
	b.signIn(testkit.Portal, passkey)
	_, session := b.signIn(testkit.Issuer, passkey)
	notes := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	mine := key()
	_, strict := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, s.ledger(t, b, session))
	access, refresh := strict["access_token"].(string), strict["refresh_token"].(string)
	had := b.keysOn()
	old := s.line(t, line.AddPasskey, "ada@example.com")
	before, err := s.store.State(t.Context())
	if err != nil || len(had) != 1 {
		t.Fatal(had, err)
	}

	config, portal := *c, *c.Portal
	portal.URL, config.Portal = moved, &portal
	after := run(t, &config)
	b.client.Transport = after
	if now, err := after.store.State(t.Context()); err != nil || !reflect.DeepEqual(now, before) {
		t.Errorf("accounts, passkeys or blocks changed: %+v, %v", now, err)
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
	time.Sleep(2 * time.Millisecond) // a later snapshot needs a later millisecond
	if err := after.sender.Send(t.Context()); err != nil {
		t.Errorf("the replica, whose configuration is as it was: %v", err)
	}

	// The old name is gone, with whatever was signed in or signed for there.
	if status, _, _ := b.get(testkit.Portal + "/"); status != http.StatusMisdirectedRequest {
		t.Errorf("the old address: %d", status)
	}
	b.visit(moved + "/")
	if _, _, body := b.get(moved + "/api/portal"); strings.Contains(body, "ada@example.com") {
		t.Errorf("still signed in to the portal: %s", body)
	}
	use := func(text string) int { return b.post(moved+"/api/lines/use", fields{"line": text}, nil) }
	if status := use(old); status == http.StatusOK {
		t.Error("a line for the old address works")
	}
	fresh, err := line.Sign(keys.Line, line.Line{Audience: moved, Purpose: line.AddPasskey, Who: "ada@example.com"}, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if status := use(fresh); status != http.StatusOK {
		t.Errorf("a line for the new address: %d", status)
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
