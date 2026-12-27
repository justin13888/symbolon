package server

import (
	"bytes"
	"crypto/sha512"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

// madeUp is a line key of another scheme, both halves in one. It's worth nothing but for tests.
type madeUp string

func (k madeUp) String() string { return "made-up." + string(k) }

func (k madeUp) Sign(purpose string, message []byte) ([]byte, error) {
	sum := sha512.Sum512([]byte(string(k) + "\x00" + purpose + "\x00" + string(message)))
	return bytes.Repeat(sum[:], hybrid.SignatureSize)[:hybrid.SignatureSize], nil
}

func (k madeUp) Verify(purpose string, message, signature []byte) error {
	if want, _ := k.Sign(purpose, message); !bytes.Equal(want, signature) {
		return hybrid.ErrSignature
	}
	return nil
}

// everyone fails unless exactly these people can sign in at both servers, with the passkey they have.
func everyone(t *testing.T, when string, keys map[string]*testkit.Passkey, want string, first, second *site) {
	t.Helper()
	for name, s := range map[string]*site{testkit.Issuer: first, testkit.Other: second} {
		for who, key := range keys {
			if in := signsIn(t, s, name, key); in != strings.Contains(want, who) {
				t.Errorf("%s, %s signs in at %s: %v", when, who, name, in)
			}
		}
	}
}

// people gives four people an account and a passkey. Of these, cyd is blocked, and ben was.
func people(t *testing.T, first *site) map[string]*testkit.Passkey {
	t.Helper()
	keys := map[string]*testkit.Passkey{}
	_, keys["ada"] = first.admin(t)
	_, keys["ben"] = first.member(t, "ben")
	for id, name := range map[string]string{"4": "cyd", "5": "dee"} {
		first.use(t, facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{ID: id, Username: name, Name: name, Email: name + "@example.com"}})
		_, keys[name] = first.member(t, name)
	}
	first.keepOut(t, "2")
	first.unblock(t, "2")
	first.keepOut(t, "4")
	return keys
}

// keepOut blocks someone at this server.
func (s *site) keepOut(t *testing.T, who string) {
	t.Helper()
	if err := s.store.Block(t.Context(), who); err != nil {
		t.Fatal(err)
	}
}

// restarted stops both servers and starts them again, on the same databases.
func restarted(t *testing.T, first, second *site) (*site, *site) {
	t.Helper()
	_, _ = first.store.Close(), second.store.Close()
	return upgraded(t, first.config, second.config)
}

// TestLaterLineInADatabase starts from what a later version left, on one server, and has it work with the other.
func TestLaterLineInADatabase(t *testing.T) {
	first, second := pair(t)
	keys := people(t, first)
	first.talk(t)
	db, err := sql.Open("sqlite", first.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "INSERT INTO signed (id, text) VALUES ('x', ?)", testkit.Later(t, testkit.LineKey(), "x")); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	first, second = restarted(t, first, second)
	first.talk(t)
	second.keepOut(t, "5")
	first.talk(t)
	everyone(t, "with a later line", keys, "ada ben", first, second)
	same(t, first, second)
	for _, s := range []*site{first, second} {
		w := httptest.NewRecorder()
		s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		for _, want := range []string{"symbolon_later_lines 1\n", "symbolon_waiting 0\n", "symbolon_events_total{event=\"peer_refused\"} 0\n"} {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("the metrics lack %q", want)
			}
		}
	}
}

// TestAnotherScheme replaces the line key by one of another scheme, on one server after the other, as docs/deployment.md says. The
// signatures have the size that symbolon-line-v2 fixes: a real scheme comes with a version of its own, which says its size.
func TestAnotherScheme(t *testing.T) {
	first, second := pair(t)
	keys := people(t, first)
	first.talk(t)
	everyone(t, "before", keys, "ada ben dee", first, second)

	next := madeUp("next")
	second.config.LineKey = next
	first, second = restarted(t, first, second)
	first.keepOut(t, "5") // which needs no line key, so it gets through
	first.talk(t)
	if first.waiting(t) || !second.waiting(t) || !signsIn(t, first, testkit.Issuer, keys["ben"]) || !signsIn(t, second, testkit.Other, keys["ada"]) {
		t.Error("halfway, a server doesn't wait, or keeps people out")
	}
	if signsIn(t, second, testkit.Other, keys["dee"]) || signsIn(t, second, testkit.Other, keys["cyd"]) {
		t.Error("halfway, a block is lost")
	}

	first.config.LineKey = next
	first, second = restarted(t, first, second)
	first.talk(t)
	everyone(t, "waiting", keys, "ada", first, second) // the old key had let ben in again
	_, held, wait, err := first.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other, err := second.store.Wait(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	enter := func(key facts.Signer, l facts.Line) int {
		return newBrowser(t, first.Server).paste(testkit.SignWith(t, key, l).Text)
	}
	list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: held.Accounts, Passkeys: held.Passkeys, Waits: []string{wait, other}}}
	if status := enter(testkit.LineKey(), list); status == http.StatusOK || !first.waiting(t) {
		t.Errorf("the old key still counts: %d", status)
	}
	if status := enter(next, list); status != http.StatusOK {
		t.Fatalf("the list: %d", status)
	}
	first.talk(t)
	if first.waiting(t) || second.waiting(t) {
		t.Error("still waiting")
	}
	everyone(t, "after", keys, "ada", first, second)
	blocks, err := first.store.Learned(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lift := facts.Line{Purpose: facts.Unblock, Who: "2"}
	for _, b := range blocks["2"] {
		lift.Lifts = append(lift.Lifts, b.ID)
	}
	if status := enter(next, lift); status != http.StatusOK {
		t.Fatalf("unblocking: %d", status)
	}
	first.talk(t)
	everyone(t, "at the end", keys, "ada ben", first, second)
	same(t, first, second)
}
