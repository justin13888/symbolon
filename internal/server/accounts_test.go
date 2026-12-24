package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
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

// machine asks for a token as the machine account, and returns it with any error.
func (s *Server) machine(t *testing.T, username, secret, app string) tokens {
	t.Helper()
	return s.token(t, secret, "grant_type", "client_credentials", "client", username, "audience", app)
}

// introspect asks about a token as an app.
func (s *Server) introspect(t *testing.T, app, secret, token string) (int, fields) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	r.Host = strings.TrimPrefix(s.config.Issuer, "https://")
	r.URL.Host = r.Host
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(app, secret)
	response, _ := s.RoundTrip(r)
	var out fields
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, out
}

func TestAccountsComeFromSignedLines(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com", Apps: map[string][]string{"notes": {}}}
	other, _ := hybrid.GenerateKey()
	forged, _ := line.Sign(other, line.Line{Audience: testkit.Portal, Purpose: line.SetAccount, Account: &eve}, time.Now(), time.Minute)
	if status, _ := b.recover(forged); status != http.StatusForbidden {
		t.Errorf("another key's line: got %d", status)
	}
	signed := s.sign(t, line.Line{Purpose: line.SetAccount, Account: &eve})
	for _, want := range []int{http.StatusOK, http.StatusForbidden} {
		if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": signed, "name": ""}, nil); status != want {
			t.Errorf("got %d, want %d", status, want)
		}
	}
	use := func(a accounts.Account) int {
		return b.post(testkit.Portal+"/api/lines/use", fields{"line": s.sign(t, line.Line{Purpose: line.SetAccount, Account: &a}), "name": ""}, nil)
	}
	for name, change := range map[string]func(*accounts.Account){
		"someone's email":     func(a *accounts.Account) { a.ID, a.Username, a.Email = "5", "x", "ADA@example.com" },
		"someone's username":  func(a *accounts.Account) { a.ID, a.Username = "5", "ada" },
		"a machine's ID":      func(a *accounts.Account) { a.ID = "3" },
		"a person as machine": func(a *accounts.Account) { a.Email, a.Machine = "", true },
	} {
		taken := eve
		change(&taken)
		if status := use(taken); status != http.StatusConflict {
			t.Errorf("%s: got %d", name, status)
		}
	}

	// A signed change applies to a session that's already open.
	_, key := s.member(t, "eve@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	eve.Apps = nil
	if status := use(eve); status != http.StatusOK {
		t.Fatalf("changing: %d", status)
	}
	if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
		t.Error("a token outlives the access it came from")
	}
	if again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh); again.Access != "" {
		t.Error("a refresh token outlives the access it came from")
	}
	if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": s.line(t, line.RemoveAccount, "eve"), "name": ""}, nil); status != http.StatusOK {
		t.Fatalf("removing: %d", status)
	}
	if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusForbidden {
		t.Errorf("a removed person signs in: %d", status)
	}
	// The same ID starts with nothing.
	if use(eve) != http.StatusOK {
		t.Fatal("can't save the account again")
	}
	if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusForbidden {
		t.Errorf("a removed passkey came back: %d", status)
	}
}

// An alert on refused lines mustn't go off for what any visitor can type.
func TestNonsenseIsNoRefusedLine(t *testing.T) {
	s := start(t)
	other, _ := hybrid.GenerateKey()
	forged, _ := line.Sign(other, line.Line{Audience: testkit.Portal, Purpose: line.Unblock, Who: "ada"}, time.Now(), time.Minute)
	b := newBrowser(t, s.Server)
	for _, text := range []string{"", "nonsense", "symbolon-line-v1.a.b", forged} {
		if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": text, "name": "x"}, nil); status != http.StatusForbidden {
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
	signed := s.line(t, line.StartOver, "ada@example.com")
	// Only starting changes nothing: the old passkeys go when the new one exists.
	if status := ada.post(testkit.Portal+"/api/lines/use", fields{"line": signed, "name": "x"}, nil); status != http.StatusOK {
		t.Fatalf("starting: %d", status)
	}
	if kept, _ := s.store.Passkeys(t.Context(), "1"); len(kept) != 1 {
		t.Errorf("%d passkeys before the new one exists", len(kept))
	}
	status, key := ada.recover(signed)
	if status != http.StatusOK {
		t.Fatalf("starting over: %d", status)
	}
	if status, _ := ada.signIn(testkit.Portal, key); status != http.StatusOK {
		t.Errorf("the new passkey: %d", status)
	}
	if status, _ := thief.signIn(testkit.Portal, stolen); status != http.StatusForbidden {
		t.Errorf("the stolen passkey: %d", status)
	}
	w := httptest.NewRecorder()
	if _ = s.events.Write(w, nil); !strings.Contains(w.Body.String(), `{event="person_unblocked"} 1`) {
		t.Error("lifting the block isn't counted")
	}
	if status, _ := thief.recover(signed); status != http.StatusForbidden {
		t.Errorf("the line again: %d", status)
	}
}

// A prompt from a plain line must not be finished as one that starts over, or the reverse.
func TestLineKeepsItsPurpose(t *testing.T) {
	s := start(t)
	b, _ := s.member(t, "ada@example.com")
	plain, over := s.line(t, line.AddPasskey, "ada@example.com"), s.line(t, line.StartOver, "ada@example.com")
	for _, pair := range [][2]string{{plain, over}, {over, plain}} {
		var out struct{ Prompt prompt }
		b.post(testkit.Portal+"/api/lines/use", fields{"line": pair[0], "name": "x"}, &out)
		key := testkit.NewPasskey()
		if status := b.post(testkit.Portal+"/api/lines/add-passkey", fields{
			"line": pair[1], "name": "x", "id": out.Prompt.ID, "answer": json.RawMessage(key.Register(t, testkit.Portal, out.Prompt.Options)),
		}, nil); status != http.StatusForbidden {
			t.Errorf("got %d", status)
		}
	}
	for _, purpose := range []line.Purpose{line.AddPasskey, line.StartOver} {
		if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": s.line(t, purpose, "backup"), "name": "x"}, nil); status != http.StatusBadRequest {
			t.Errorf("%s for a machine: got %d", purpose, status)
		}
	}
}

func TestMachine(t *testing.T) {
	s := start(t)
	got := s.machine(t, "backup", testkit.Secret, "notes")
	if got.Access == "" || got.ID != "" || got.Refresh != "" {
		t.Fatalf("got %+v", got)
	}
	status, about := s.introspect(t, "notes", testkit.Secret, got.Access)
	for name, want := range (fields{"active": true, "aud": "notes", "iss": testkit.Issuer, "sub": "3", "username": "backup", "groups": []any{"reader"}}) {
		if status != http.StatusOK || !reflect.DeepEqual(about[name], want) {
			t.Errorf("%s: got %v, want %v", name, about[name], want)
		}
	}
	for name, tt := range map[string][3]string{
		"wrong secret":          {"backup", "wrong", "notes"},
		"no secret":             {"backup", "", "notes"},
		"a person":              {"ada", "", "notes"},
		"an app":                {"notes", testkit.Secret, "notes"},
		"nobody":                {"nobody", testkit.Secret, "notes"},
		"an app it may not use": {"backup", testkit.Secret, "short"},
		"no app":                {"backup", testkit.Secret, ""},
	} {
		if got := s.machine(t, tt[0], tt[1], tt[2]); got.Access != "" || got.Error == "" {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	both := testkit.Accounts()[2]
	both.Apps["short"] = nil
	s.use(t, line.Line{Purpose: line.SetAccount, Account: &both})
	if status, _ := s.introspect(t, "notes", "wrong", got.Access); status < http.StatusBadRequest {
		t.Errorf("asking with a wrong secret: %d", status)
	}
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	person := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	for name, tt := range map[string][2]string{"another app's token": {"short", got.Access}, "a person's token": {"notes", person.Access}, "no token": {"notes", ""}} {
		if status, about := s.introspect(t, tt[0], testkit.Secret, tt[1]); status != http.StatusOK || !reflect.DeepEqual(about, fields{"active": false}) {
			t.Errorf("%s: got %d %v", name, status, about)
		}
	}
	if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
		t.Error("a machine's token works at userinfo")
	}
}

func TestWhatEndsAMachinesToken(t *testing.T) {
	machine := testkit.Accounts()[2]
	later := store.Line{ID: "x", Created: time.Now().Add(time.Minute).UnixMilli()}
	for name, end := range map[string]func(*site) error{
		"a new secret": func(s *site) error {
			_, kept := accounts.NewSecret(time.Now().Add(time.Hour))
			a := machine
			a.Secrets = []accounts.Secret{kept}
			return s.store.SetAccount(t.Context(), a, later)
		},
		"an ended one": func(s *site) error {
			a := machine
			a.Secrets = []accounts.Secret{{Hash: a.Secrets[0].Hash, Expires: time.Now()}}
			return s.store.SetAccount(t.Context(), a, later)
		},
		"lost access": func(s *site) error { a := machine; a.Apps = nil; return s.store.SetAccount(t.Context(), a, later) },
		"a removal":   func(s *site) error { return s.store.RemoveAccount(t.Context(), "3", later) },
		"a block":     func(s *site) error { return s.store.Block(t.Context(), "3") },
		"a short block": func(s *site) error {
			_ = s.store.Block(t.Context(), "3")
			return s.store.Unblock(t.Context(), "3", later)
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

// Secrets are shown to nobody, even though an admin can copy the account.
func TestAccountsAreForAdmins(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, key)
	ben, benKey := s.member(t, "ben@example.com")
	ben.signIn(testkit.Portal, benKey)
	_, _, all := ada.get(testkit.Portal + "/api/portal")
	if !strings.Contains(all, "Backup") || strings.Contains(all, testkit.Secret) {
		t.Errorf("got %s", all)
	}
	if _, _, own := ben.get(testkit.Portal + "/api/portal"); strings.Contains(own, "ada@example.com") || strings.Contains(own, "Backup") {
		t.Errorf("a member sees others: %s", own)
	}
}

// An unused line mustn't undo what came after it was signed.
func TestOldLinesAreRefused(t *testing.T) {
	ben := testkit.Accounts()[1]
	admin := ben
	admin.Admin = true
	old := time.Now().Add(-5 * time.Second)
	lines := map[string]line.Line{
		"start-over":  {Purpose: line.StartOver, Who: "ben"},
		"add-passkey": {Purpose: line.AddPasskey, Who: "ben"},
		"unblock":     {Purpose: line.Unblock, Who: "ben"},
		"set-account": {Purpose: line.SetAccount, Account: &admin},
	}
	for name, later := range map[string]func(*testing.T, *site){
		"a block": func(t *testing.T, s *site) { _ = s.store.Block(t.Context(), "2") },
		"a start-over": func(t *testing.T, s *site) {
			if status, _ := newBrowser(t, s.Server).recover(s.line(t, line.StartOver, "ben")); status != http.StatusOK {
				t.Fatalf("starting over: %d", status)
			}
		},
		"a change": func(t *testing.T, s *site) { s.use(t, line.Line{Purpose: line.SetAccount, Account: &ben}) },
		"a removal and return": func(t *testing.T, s *site) {
			s.use(t, line.Line{Purpose: line.RemoveAccount, Who: "ben"})
			s.use(t, line.Line{Purpose: line.SetAccount, Account: &ben})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			later(t, s)
			for kind, l := range lines {
				l.Audience = testkit.Portal
				text, err := line.Sign(s.keys.Line, l, old, line.MaxLifetime)
				if err != nil {
					t.Fatal(err)
				}
				if status := newBrowser(t, s.Server).post(testkit.Portal+"/api/lines/use", fields{"line": text, "name": "x"}, nil); status != http.StatusForbidden {
					t.Errorf("an older %s: got %d", kind, status)
				}
			}
		})
	}
}

// use signs a line now, and uses it.
func (s *site) use(t *testing.T, l line.Line) {
	t.Helper()
	if status := newBrowser(t, s.Server).post(testkit.Portal+"/api/lines/use", fields{"line": s.sign(t, l), "name": "x"}, nil); status != http.StatusOK {
		t.Fatalf("%s: %d", l.Purpose, status)
	}
}

// Someone who stole a passkey may have asked for another one with it, and wait to finish.
func TestRemovedPasskeyCantAddAnother(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, stolen := s.member(t, "ada@example.com")
	s.member(t, "ada@example.com")
	b.signIn(testkit.Portal, key)
	var p prompt
	if status := b.post(testkit.Portal+"/api/passkeys/begin", named(b.prove(testkit.Portal, "add-passkey", "", stolen), "x"), &p); status != http.StatusOK {
		t.Fatalf("begin: %d", status)
	}
	all, _ := s.store.Passkeys(t.Context(), "1")
	if err := s.store.RemovePasskey(t.Context(), "1", all[1].ID); err != nil {
		t.Fatal(err)
	}
	added := testkit.NewPasskey()
	answer := json.RawMessage(added.Register(t, testkit.Portal, p.Options))
	if status := b.post(testkit.Portal+"/api/passkeys/add", fields{"id": p.ID, "name": "x", "answer": answer}, nil); status != http.StatusForbidden {
		t.Errorf("got %d", status)
	}
}

// Signing with someone else's ID is an easy mistake, so the page must show it.
func TestOverwritingIsShown(t *testing.T) {
	s := start(t)
	eve := accounts.Account{ID: "2", Username: "eve", Name: "Eve", Email: "eve@example.com", Admin: true}
	var out struct{ Done string }
	newBrowser(t, s.Server).post(testkit.Portal+"/api/lines/use", fields{"line": s.sign(t, line.Line{Purpose: line.SetAccount, Account: &eve}), "name": ""}, &out)
	if want := "Saved account 2: Eve (eve, an admin). It was Ben (ben)."; out.Done != want {
		t.Errorf("got %q, want %q", out.Done, want)
	}
}

// What the portal copies must be the account it came from, once it's signed and pasted back.
func TestCopiedAccountIsTheSame(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	ada.signIn(testkit.Portal, key)
	before, err := s.store.Accounts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, _, body := ada.get(testkit.Portal + "/api/portal")
	var seen web.SignedIn
	if err := json.Unmarshal([]byte(body), &seen); err != nil || len(seen.Portal.People) != len(before) {
		t.Fatalf("%v in %s", err, body)
	}
	for i, person := range seen.Portal.People {
		path := filepath.Join(t.TempDir(), "account.toml")
		if err := os.WriteFile(path, []byte(person.Record), 0o600); err != nil {
			t.Fatal(err)
		}
		var copied accounts.Account
		if err := config.Decode(path, &copied); err != nil {
			t.Fatal(err)
		}
		s.use(t, line.Line{Purpose: line.SetAccount, Account: &copied})
		if after, err := s.store.Account(t.Context(), person.ID); err != nil || !reflect.DeepEqual(*after, before[i]) {
			t.Errorf("%v, got %+v, want %+v", err, after, before[i])
		}
	}
}
