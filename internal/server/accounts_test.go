package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/line"
	"github.com/justin13888/symbolon/internal/testkit"
)

func TestAccountsComeFromSignedLines(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com", Apps: map[string][]string{"notes": {}}}
	other, _ := hybrid.GenerateKey()
	forged, _ := line.Sign(other, line.Line{Audience: testkit.Portal, Purpose: line.SetAccount, Account: &eve}, time.Now())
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
				text, err := line.Sign(s.keys.Line, l, old)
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
