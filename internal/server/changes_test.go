package server

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/web"
)

// admin returns a browser that Ada is signed in to the portal on, and her passkey.
func (s *site) admin(t *testing.T) (*browser, *testkit.Passkey) {
	t.Helper()
	b, key := s.member(t, "ada@example.com")
	b.signIn(testkit.Portal, key)
	return b, key
}

// suggest asks for a change of an account.
func (b *browser) suggest(change fields) int {
	b.t.Helper()
	return b.post(testkit.Portal+"/api/changes/suggest", change, nil)
}

// portal returns what the page shows.
func (b *browser) portal() web.Portal {
	b.t.Helper()
	var seen web.SignedIn
	_, _, body := b.get(testkit.Portal + "/api/portal")
	if err := json.Unmarshal([]byte(body), &seen); err != nil || seen.Portal == nil {
		b.t.Fatalf("%v in %s", err, body)
	}
	return *seen.Portal
}

func TestSuggestedChangeNeedsApproval(t *testing.T) {
	s := start(t)
	ada, _ := s.admin(t)
	ben := testkit.Accounts()[1]
	ben.Name, ben.Admin = "Benjamin", true
	if status := ada.suggest(fields{"account": ben}); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if now, _ := s.store.Account(t.Context(), "2"); now.Name != "Ben" || now.Admin {
		t.Errorf("it changed at once: %+v", now)
	}
	shown := ada.portal().Changes
	if len(shown) != 1 || shown[0].Purpose != "set-account" || shown[0].Name != "Ben" || shown[0].Record.Name != "Benjamin" {
		t.Fatalf("got %+v", shown)
	}
	if left := time.Duration(shown[0].Left) * time.Millisecond; left > facts.MaxLifetime || left < facts.MaxLifetime-time.Minute {
		t.Errorf("it waits for %s", left)
	}
	if status := ada.suggest(fields{"remove": "2"}); status != http.StatusConflict {
		t.Errorf("a second change of the account: %d", status)
	}
	if status := ada.post(testkit.Portal+"/api/changes/cancel", fields{"change": shown[0].ID}, nil); status != http.StatusOK || s.approve(t) != 0 {
		t.Errorf("cancelling: %d", status)
	}
	if status := ada.suggest(fields{"account": ben}); status != http.StatusOK || s.approve(t) != 1 {
		t.Errorf("again: %d", status)
	}
	if now, _ := s.store.Account(t.Context(), "2"); now.Name != "Benjamin" || !now.Admin {
		t.Errorf("after the approval: %+v", now)
	}
	if left := ada.portal().Changes; len(left) != 0 {
		t.Errorf("still waiting: %+v", left)
	}
	if status := ada.suggest(fields{"remove": "2"}); status != http.StatusOK || s.approve(t) != 1 {
		t.Errorf("removing: %d", status)
	}
	if _, err := s.store.Account(t.Context(), "2"); err == nil {
		t.Error("the account is still there")
	}
}

func TestSuggestRefuses(t *testing.T) {
	s := start(t)
	ada, _ := s.admin(t)
	person := func(change func(*accounts.Account)) fields {
		a := accounts.Account{ID: "9", Username: "eve", Name: "Eve", Email: "eve@example.com"}
		change(&a)
		return fields{"account": a}
	}
	for name, tt := range map[string]struct {
		change fields
		want   int
	}{
		"someone's email":     {person(func(a *accounts.Account) { a.Email = "BEN@example.com" }), http.StatusConflict},
		"someone's username":  {person(func(a *accounts.Account) { a.Username = "ben" }), http.StatusConflict},
		"a machine's ID":      {person(func(a *accounts.Account) { a.ID = "3" }), http.StatusConflict},
		"no name":             {person(func(a *accounts.Account) { a.Name = "" }), http.StatusBadRequest},
		"oneself":             {fields{"remove": "1"}, http.StatusConflict},
		"who isn't blocked":   {fields{"unblock": "2"}, http.StatusNotFound},
		"nothing":             {fields{}, http.StatusNotFound},
		"what nobody defined": {fields{"account": testkit.Accounts()[1], "more": 1}, http.StatusUnprocessableEntity},
	} {
		if status := ada.suggest(tt.change); status != tt.want {
			t.Errorf("%s: got %d, want %d", name, status, tt.want)
		}
	}
	if s.approve(t) != 0 {
		t.Error("something waits")
	}
}

// Members see and change no one else's, and can't make links.
func TestChangesAreForAdmins(t *testing.T) {
	s := start(t)
	ada, adaKey := s.admin(t)
	ben, benKey := s.member(t, "ben@example.com")
	ben.signIn(testkit.Portal, benKey)
	if status := ben.suggest(fields{"account": testkit.Accounts()[1]}); status != http.StatusForbidden {
		t.Errorf("a member changes their account: %d", status)
	}
	ada.suggest(fields{"account": testkit.Accounts()[1]})
	change := ada.portal().Changes[0].ID
	if seen := ben.portal(); len(seen.Changes) != 0 || len(seen.Apps) != 0 || len(seen.People) != 0 {
		t.Errorf("a member sees %+v", seen)
	}
	for _, path := range []string{"cancel", "request"} {
		if status := ben.post(testkit.Portal+"/api/changes/"+path, fields{"change": change}, nil); status == http.StatusOK {
			t.Errorf("a member may %s it", path)
		}
	}
	invite := func(b *browser, key *testkit.Passkey, target string) int {
		in := b.prove(testkit.Portal, "invite", target, key)
		in["person"], in["replace"] = "2", true
		return b.post(testkit.Portal+"/api/invites/new", in, nil)
	}
	for name, tt := range map[string]struct {
		by     *browser
		key    *testkit.Passkey
		target string
		want   int
	}{
		"a member": {ben, benKey, "2", http.StatusForbidden}, "for another": {ada, adaKey, "1", http.StatusForbidden},
		"another's passkey": {ada, benKey, "2", http.StatusForbidden}, "an admin": {ada, adaKey, "2", http.StatusOK},
	} {
		if status := invite(tt.by, tt.key, tt.target); status != tt.want {
			t.Errorf("a link, %s: got %d", name, status)
		}
	}
}

func TestLinkWorksOnce(t *testing.T) {
	s, _ := pair(t) // of which the second has said nothing yet
	ada, key := s.admin(t)
	in := ada.prove(testkit.Portal, "invite", "2", key)
	in["person"], in["replace"] = "2", false
	var made struct{ Link string }
	if status := ada.post(testkit.Portal+"/api/invites/new", in, &made); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	secret, found := strings.CutPrefix(made.Link, testkit.Portal+"/join#")
	if !found {
		t.Fatalf("got %q", made.Link)
	}
	ben := newBrowser(t, s.Server)
	look := func() (state web.InviteState) {
		t.Helper()
		ben.post(testkit.Portal+"/api/invites/look", fields{"invite": secret}, &state)
		return state
	}
	if got := look(); got.Name != "Ben" || got.State != "open" {
		t.Errorf("got %+v", got)
	}
	status, benKey := ben.join(secret)
	if status != http.StatusOK {
		t.Fatalf("making the passkey: %d", status)
	}
	got := look()
	if got.State != "waiting" || !strings.HasPrefix(got.Request, "symbolon-request-v1.") {
		t.Errorf("got %+v", got)
	}
	if held, err := approve.ReadRequest(got.Request); err != nil || held.Version != "" || len(held.Reads) > 0 || len(held.Lacking) > 0 || len(held.LackingKeys) > 0 {
		t.Errorf("whoever has a link is told of the servers' versions: %+v, %v", held, err)
	}
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusForbidden {
		t.Errorf("a passkey nobody approved signs in: %d", status)
	}
	if status, _ := ben.join(secret); status != http.StatusForbidden {
		t.Errorf("the link works again: %d", status)
	}
	s.approve(t)
	if got := look(); got.State != "approved" {
		t.Errorf("got %+v", got)
	}
	if status, _ := ben.signIn(testkit.Issuer, benKey); status != http.StatusOK {
		t.Errorf("the approved passkey: %d", status)
	}
	if status := ben.post(testkit.Portal+"/api/invites/look", fields{"invite": "made up"}, nil); status != http.StatusForbidden {
		t.Errorf("a made-up link: %d", status)
	}
}

func TestSignedLine(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	sign := func(l facts.Line) string { return testkit.Sign(t, l).Text }
	line := sign(facts.Line{Purpose: facts.Invite, Who: "ada@example.com"})
	if status := b.paste(line); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if status := b.paste(line); status != http.StatusForbidden {
		t.Errorf("a used line: got %d", status)
	}
	if status := b.paste(sign(facts.Line{Purpose: facts.Invite, Who: "nobody@example.com"})); status != http.StatusNotFound {
		t.Errorf("an unknown email: got %d", status)
	}
	if status := b.paste(sign(facts.Line{Purpose: facts.Invite, Who: "backup"})); status != http.StatusBadRequest {
		t.Errorf("a machine: got %d", status)
	}
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com", Apps: map[string][]string{"notes": {}}}
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &eve})
	for name, change := range map[string]func(*accounts.Account){
		"someone's email":    func(a *accounts.Account) { a.ID, a.Username, a.Email = "5", "x", "ADA@example.com" },
		"someone's username": func(a *accounts.Account) { a.ID, a.Username = "5", "ada" },
	} {
		taken := eve
		change(&taken)
		if status := b.paste(sign(facts.Line{Purpose: facts.SetAccount, Account: &taken})); status != http.StatusConflict {
			t.Errorf("%s: got %d", name, status)
		}
	}

	// A signed change applies to a session that's already open.
	_, key := s.member(t, "eve@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	eve.Apps = nil
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &eve})
	if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
		t.Error("a token outlives the access it came from")
	}
	if again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh); again.Access != "" {
		t.Error("a refresh token outlives the access it came from")
	}
	s.use(t, facts.Line{Purpose: facts.RemoveAccount, Who: "4"})
	if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusForbidden {
		t.Errorf("a removed person signs in: %d", status)
	}
	// The same ID starts with nothing.
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &eve})
	if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusForbidden {
		t.Errorf("a removed passkey came back: %d", status)
	}
}

// What a line was for is told only once it has passed every check.
func TestRefusedLinesLookAlike(t *testing.T) {
	s := start(t)
	other, _ := hybrid.GenerateKey()
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com"}
	b, seen := newBrowser(t, s.Server), map[string][]string{}
	for _, l := range []facts.Line{
		{Purpose: facts.SetAccount, Account: &eve},
		{Purpose: facts.Invite, Who: "eve"},
		{Purpose: facts.Unblock, Who: "4", Lifts: []string{"x"}},
		{Purpose: facts.RemoveAccount, Who: "4"},
	} {
		sign := func(key *hybrid.PrivateKey, audience string, at time.Time) string {
			l.Audience = audience
			signed, err := facts.Sign(key, l, at, 0, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			return signed.Text
		}
		good := sign(testkit.LineKey(), testkit.RPID, time.Now())
		for name, text := range map[string]string{
			"forged": sign(other, testkit.RPID, time.Now()), "expired": sign(testkit.LineKey(), testkit.RPID, time.Now().Add(-time.Hour)),
			"early":                sign(testkit.LineKey(), testkit.RPID, time.Now().Add(time.Hour)),
			"another deployment's": sign(testkit.LineKey(), "example.org", time.Now()), "changed": good[:len(good)-9] + "AAAAAAAAA",
		} {
			var out json.RawMessage
			status := b.post(testkit.Portal+"/api/lines/use", fields{"line": text}, &out)
			answer := http.StatusText(status) + " " + string(out)
			seen[answer] = append(seen[answer], string(l.Purpose)+" "+name)
		}
	}
	if len(seen) != 1 || seen["Forbidden "] != nil {
		t.Errorf("%d different answers: %v", len(seen), seen)
	}
}

// An alert on refused lines mustn't go off for what any visitor can type.
func TestNonsenseIsNoRefusedLine(t *testing.T) {
	s := start(t)
	other, _ := hybrid.GenerateKey()
	forged := testkit.SignWith(t, other, facts.Line{Purpose: facts.RemoveAccount, Who: "1"}).Text
	b := newBrowser(t, s.Server)
	for _, text := range []string{"", "nonsense", "symbolon-line-v2.a.b", forged} {
		if status := b.paste(text); status != http.StatusForbidden {
			t.Errorf("%.30q: %d", text, status)
		}
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="line_refused"} 1`) || !strings.Contains(w.Body.String(), `{event="line_malformed"} 3`) {
		t.Errorf("got %v", w.Body)
	}
}

func TestStartOver(t *testing.T) {
	s := start(t)
	thief, stolen := s.member(t, "ada@example.com")
	thief.signIn(testkit.Portal, stolen)
	if err := s.store.Block(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	ada := newBrowser(t, s.Server)
	status, key := ada.join(ada.invite("ada@example.com", true))
	if status != http.StatusOK {
		t.Fatalf("starting over: %d", status)
	}
	// Asking alone changes nothing: the old passkeys and the block go when the new one is approved.
	if kept, _ := s.store.Passkeys(t.Context(), "1"); len(kept) != 1 {
		t.Errorf("%d passkeys before the approval", len(kept))
	}
	if status, _ := ada.signIn(testkit.Portal, key); status != http.StatusForbidden {
		t.Errorf("before the approval: %d", status)
	}
	s.approve(t)
	if status, _ := ada.signIn(testkit.Portal, key); status != http.StatusOK {
		t.Errorf("the new passkey: %d", status)
	}
	if status, _ := thief.signIn(testkit.Portal, stolen); status != http.StatusForbidden {
		t.Errorf("the stolen passkey: %d", status)
	}
}

// A prompt from one link must not be finished with another, or without one.
func TestPromptStaysWithItsLink(t *testing.T) {
	s := start(t)
	b, _ := s.member(t, "ada@example.com")
	plain, over := b.invite("ada", false), b.invite("ada", true)
	for _, pair := range [][2]string{{plain, over}, {over, plain}, {plain, ""}} {
		var p prompt
		b.post(testkit.Portal+"/api/invites/begin", fields{"invite": pair[0]}, &p)
		if status := b.finish(pair[1], p, testkit.NewPasskey()); status != http.StatusForbidden {
			t.Errorf("got %d", status)
		}
	}
	if s.approve(t) != 0 {
		t.Error("something waits")
	}
}

// A passkey from a link is stored whole or not at all, wherever the server dies.
func TestPasskeyByLinkOutlivesCrashes(t *testing.T) {
	for _, replace := range []bool{false, true} {
		s := start(t)
		b, before := s.member(t, "ada@example.com")
		had := map[bool]int{false: 1, true: 0}[replace]
		crash := func() {
			t.Helper()
			_ = s.store.Close()
			s.Server = run(t, s.config)
			b.client.Transport = s.Server
		}
		count := func() int {
			t.Helper()
			all, err := s.store.Passkeys(t.Context(), "1")
			if err != nil {
				t.Fatal(err)
			}
			return len(all)
		}
		secret := b.invite("ada", replace)
		ask := func() (p prompt) {
			t.Helper()
			if status := b.post(testkit.Portal+"/api/invites/begin", fields{"invite": secret}, &p); status != http.StatusOK {
				t.Fatalf("asking: %d", status)
			}
			return p
		}

		// Before the device made a passkey, and before the server got it.
		ask()
		crash()
		lost := ask()

		// While it's stored: nothing of the change stays, and the link still works.
		db, err := sql.Open("sqlite", s.config.Database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close() //nolint:errcheck // a test
		if _, err := db.ExecContext(t.Context(), "CREATE TRIGGER dies BEFORE INSERT ON pending BEGIN SELECT RAISE(ABORT, 'dies'); END"); err != nil {
			t.Fatal(err)
		}
		if status := b.finish(secret, lost, testkit.NewPasskey()); status != http.StatusInternalServerError {
			t.Errorf("storing it failed, but got %d", status)
		}
		crash()
		if _, err := db.ExecContext(t.Context(), "DROP TRIGGER dies"); err != nil {
			t.Fatal(err)
		}
		if status, _ := b.signIn(testkit.Portal, before); status != http.StatusOK || count() != 1 {
			t.Errorf("the passkey from before: %d, of %d", status, count())
		}

		// Between the prompt and its answer, which another process may take, and before the approval.
		key, p := testkit.NewPasskey(), ask()
		crash()
		if status := b.finish(secret, p, key); status != http.StatusOK {
			t.Fatalf("adding it: %d", status)
		}
		crash()
		if got := s.approve(t); got != 1 {
			t.Fatalf("%d changes wait", got)
		}
		crash()
		if status, _ := b.signIn(testkit.Portal, key); status != http.StatusOK || count() != had+1 {
			t.Errorf("the new passkey: %d, of %d", status, count())
		}
	}
}

// add asks for another passkey of one's own, and returns the prompt and what confirmed it.
func (b *browser) add(name string, with *testkit.Passkey, id string) (int, func() (int, *testkit.Passkey)) {
	b.t.Helper()
	var p prompt
	status := b.post(testkit.Portal+"/api/passkeys/begin", named(b.prove(testkit.Portal, "add-passkey", "", with), name), &p)
	return status, func() (int, *testkit.Passkey) {
		added := testkit.NewPasskey()
		return b.post(testkit.Portal+"/api/passkeys/add", fields{
			"id": p.ID, "name": name, "with": id, "answer": json.RawMessage(added.Register(b.t, testkit.Portal, p.Options)),
		}, nil), added
	}
}

func TestPasskeys(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	first := b.keysOn()[0]
	add := func() *testkit.Passkey {
		t.Helper()
		status, finish := b.add("new", key, first)
		if status != http.StatusOK {
			t.Fatalf("begin: %d", status)
		}
		status, added := finish()
		if status != http.StatusOK || len(b.portal().Changes) != 1 {
			t.Fatalf("add: %d", status)
		}
		if status, _ := newBrowser(t, s.Server).signIn(testkit.Portal, added); status != http.StatusForbidden {
			t.Errorf("it signs in before the approval: %d", status)
		}
		s.approve(t)
		return added
	}
	remove := func(id string, proof fields) int {
		proof["passkey"] = id
		return b.post(testkit.Portal+"/api/passkeys/remove", proof, nil)
	}
	second := add()
	if status := b.post(testkit.Portal+"/api/passkeys/rename", fields{"passkey": first, "name": "x", "id": "", "answer": fields{}}, nil); status != http.StatusForbidden {
		t.Errorf("renaming without a passkey: got %d", status)
	}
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

// Someone who stole a passkey may have asked for another one with it, and wait to finish or to have it approved.
func TestRemovedPasskeyCantAddAnother(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	_, stolen := s.member(t, "ada@example.com")
	s.member(t, "ada@example.com")
	all, _ := s.store.Passkeys(t.Context(), "1")
	id := base64.RawURLEncoding.EncodeToString(all[1].ID)
	if _, finish := b.add("x", key, id); finish != nil {
		if status, _ := finish(); status != http.StatusForbidden {
			t.Errorf("naming another passkey than the one that confirmed it: %d", status)
		}
	}
	_, late := b.add("x", stolen, id)
	_, waits := b.add("x", stolen, id)
	if status, _ := waits(); status != http.StatusOK {
		t.Fatalf("add: %d", status)
	}
	if err := s.store.RemovePasskey(t.Context(), "1", all[1].ID); err != nil {
		t.Fatal(err)
	}
	if left := b.portal().Changes; len(left) != 0 {
		t.Errorf("what it asked for still waits: %+v", left)
	}
	if status, _ := late(); status != http.StatusNotFound && status != http.StatusForbidden {
		t.Errorf("finishing: %d", status)
	}
	if s.approve(t) != 0 {
		t.Error("something waits")
	}
}

// The device keeps a passkey it created even if the server then refuses it, so refusals must come first.
func TestRefusedBeforeTheDeviceCreatesAPasskey(t *testing.T) {
	s := start(t)
	ada, key := s.admin(t)
	for name, want := range map[string]int{
		strings.Repeat("ж", 60): http.StatusOK, strings.Repeat("ж", 61): http.StatusBadRequest, "  ": http.StatusBadRequest,
	} {
		if status, _ := ada.add(name, key, ""); status != want {
			t.Errorf("begin with %q: got %d, want %d", name, status, want)
		}
	}
	invite := ada.invite("ben", false)
	if err := s.store.Block(t.Context(), "2"); err != nil {
		t.Fatal(err)
	}
	if status, _ := ada.join(invite); status != http.StatusForbidden {
		t.Errorf("blocked: got %d", status)
	}
}

func TestHugeKeyIsRefused(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	b.visit(testkit.Portal + "/join")
	for size, want := range map[int]int{512: http.StatusOK, 8 << 10: http.StatusForbidden} {
		var p prompt
		invite := b.invite("ada", false)
		b.post(testkit.Portal+"/api/invites/begin", fields{"invite": invite}, &p)
		answer := testkit.RegisterRSA(t, testkit.Portal, p.Options, size)
		in := fields{"invite": invite, "name": "x", "id": p.ID, "answer": json.RawMessage(answer)}
		if status := b.post(testkit.Portal+"/api/invites/add", in, nil); status != want {
			t.Errorf("%d-byte modulus: got %d, want %d", size, status, want)
		}
	}
}

// A line that was signed before the last change of the same account must not undo it.
func TestApproverSendsOnlyFreshChanges(t *testing.T) {
	s := start(t)
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com"}
	expired, err := facts.Sign(testkit.LineKey(), facts.Line{Audience: testkit.RPID, Purpose: facts.SetAccount, Account: &eve}, time.Now().Add(-time.Hour), 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	invite := testkit.Sign(t, facts.Line{Purpose: facts.Invite, Who: "1"})
	public := httptest.NewServer(s.Public)
	t.Cleanup(public.Close)
	portal := approve.Server{Portal: s.config.Portal.URL, Via: public.URL}
	taken, err := portal.Send(t.Context(), testkit.LineKey(), []string{expired.Text, invite.Text})
	if err != nil || len(taken.Refused) != 2 || slices.Contains(taken.Refused, "") {
		t.Errorf("got %+v, %v", taken, err)
	}
	if _, err := s.store.Account(t.Context(), "4"); err == nil {
		t.Error("an expired line made an account")
	}
}

// docs/deployment.md says what a signing clock that's ahead does: a line's end decides, and nobody can tell when it was really signed.
func TestLineOfAFastClock(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	for _, tt := range []struct {
		ahead, lifetime time.Duration
		want            int
	}{{10 * time.Minute, time.Minute, http.StatusOK}, {2 * time.Minute, facts.MaxLifetime, http.StatusForbidden}, {-2 * time.Minute, time.Minute, http.StatusForbidden}} {
		l, err := facts.Sign(testkit.LineKey(), facts.Line{Audience: testkit.RPID, Purpose: facts.Invite, Who: "ben"}, time.Now().Add(tt.ahead), 0, tt.lifetime)
		if err != nil {
			t.Fatal(err)
		}
		if status := b.paste(l.Text); status != tt.want {
			t.Errorf("a line for %v from a clock that's %v ahead: got %d, want %d", tt.lifetime, tt.ahead, status, tt.want)
		}
	}
}

// What a later version signed may be newer than what the approver is shown, so it's told. A request also goes to whoever has a
// link, so it has no line that nobody here can read.
func TestApproverHearsOfLaterLines(t *testing.T) {
	s := start(t)
	ada, _ := s.admin(t)
	later := testkit.Later(t, testkit.LineKey(), "x")
	if err := s.store.Keep(t.Context(), []string{later}); err != nil {
		t.Fatal(err)
	}
	if status := ada.suggest(fields{"remove": "2"}); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	public := httptest.NewServer(s.Public)
	t.Cleanup(public.Close)
	held, err := approve.Server{Portal: s.config.Portal.URL, Via: public.URL}.Fetch(t.Context(), testkit.LineKey())
	if err != nil {
		t.Fatal(err)
	}
	world, err := approve.Merge(testkit.LineKey().Public(), []*approve.Held{held}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if changes, problems := world.Changes(); len(changes) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "update this command") {
		t.Errorf("got %+v, %q", changes, problems)
	}

	var written web.Written
	ada.post(testkit.Portal+"/api/changes/request", fields{"change": ada.portal().Changes[0].ID}, &written)
	request, err := approve.ReadRequest(written.Text)
	if err != nil || slices.Contains(request.Lines, later) {
		t.Errorf("a request: %+v, %v", request, err)
	}
}

// What was signed about an account may be in a list of all of them. An admin's request has it, and that of whoever has a link has nothing
// about anyone else.
func TestRequestAfterABaseline(t *testing.T) {
	s := start(t)
	ada, _ := s.admin(t)
	_, tables, _, err := s.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.use(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: tables.Accounts, Passkeys: tables.Passkeys}})
	shown := func(text string) (*approve.Held, approve.Change) {
		t.Helper()
		held, err := approve.ReadRequest(text)
		if err != nil {
			t.Fatal(err)
		}
		world, err := approve.Merge(testkit.LineKey().Public(), []*approve.Held{held}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		world.Alone = true
		changes, problems := world.Changes()
		if len(changes) != 1 || len(problems) != 0 {
			t.Fatalf("got %+v, %q", changes, problems)
		}
		return held, changes[0]
	}

	secret, ben := ada.invite("ben", false), newBrowser(t, s.Server)
	if status, _ := ben.join(secret); status != http.StatusOK {
		t.Fatalf("making the passkey: %d", status)
	}
	look := func() string {
		t.Helper()
		var state web.InviteState
		ben.post(testkit.Portal+"/api/invites/look", fields{"invite": secret}, &state)
		return state.Request
	}
	held, c := shown(look())
	if len(held.Lines)+len(held.Accounts)+len(held.Passkeys) > 0 || !strings.Contains(c.Title, "nothing signed about") {
		t.Errorf("a link's holder gets %+v, and %s", held, c.Title)
	}
	written := func() string {
		t.Helper()
		var out web.Written
		ada.post(testkit.Portal+"/api/changes/request", fields{"change": ada.portal().Changes[0].ID}, &out)
		return out.Text
	}
	if _, c := shown(written()); c.Title != `New passkey for "Ben", account "2"` {
		t.Errorf("an admin gets %s", c.Title)
	}
	s.approve(t)

	// A line of his own is newer than the list, and all that anyone needs.
	renamed := testkit.Accounts()[1]
	renamed.Name = "Benjamin"
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &renamed})
	if status := ada.suggest(fields{"remove": "2"}); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if held, c := shown(written()); len(held.Lines) != 1 || c.Title != `Remove "Benjamin", account "2"` {
		t.Errorf("got %d lines, and %s", len(held.Lines), c.Title)
	}
	s.approve(t)
	if status := ada.suggest(fields{"account": renamed}); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if _, c := shown(written()); c.Title != `New account "2"` {
		t.Errorf("after he was removed: %s", c.Title)
	}
}

func TestOldLinesAreRefused(t *testing.T) {
	s := start(t)
	ben := testkit.Accounts()[1]
	admin := ben
	admin.Admin = true
	old := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &admin})
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	if status := newBrowser(t, s.Server).paste(old.Text); status != http.StatusConflict {
		t.Errorf("got %d", status)
	}
	if now, _ := s.store.Account(t.Context(), "2"); now.Admin {
		t.Error("an old line made an admin")
	}
}

func TestWhatEndsAMachinesToken(t *testing.T) {
	save := func(change func(*accounts.Account)) func(*site) error {
		return func(s *site) error {
			s.use(t, backup(change))
			return nil
		}
	}
	for name, end := range map[string]func(*site) error{
		"a new secret": save(func(a *accounts.Account) {
			_, kept := accounts.NewSecret(time.Now().Add(time.Hour))
			kept.Servers = a.Secrets[0].Servers
			a.Secrets = []accounts.Secret{kept}
		}),
		"an ended one":           save(func(a *accounts.Account) { a.Secrets[0].Expires = time.Now() }),
		"one for another server": save(func(a *accounts.Account) { a.Secrets[0].Servers = []string{"auth2.example.com"} }),
		"lost access":            save(func(a *accounts.Account) { a.Apps = nil }),
		"a removal": func(s *site) error {
			s.use(t, facts.Line{Purpose: facts.RemoveAccount, Who: "3"})
			return nil
		},
		"a block": func(s *site) error { return s.store.Block(t.Context(), "3") },
		"a short block": func(s *site) error {
			_ = s.store.Block(t.Context(), "3")
			blocks, err := s.store.Learned(t.Context())
			s.use(t, facts.Line{Purpose: facts.Unblock, Who: "3", Lifts: []string{blocks["3"][0].ID}})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			got := s.machine(t, "backup", testkit.Secret, "notes")
			if err := end(s); err != nil {
				t.Fatal(err)
			}
			if _, about := s.introspect(t, "notes", testkit.Secret, got.Access); about["active"] != false {
				t.Errorf("got %v", about)
			}
			if again := s.machine(t, "backup", testkit.Secret, "notes"); (again.Access != "") != (name == "a short block") {
				t.Errorf("asking again: %+v", again)
			}
		})
	}
}
