package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/server"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// portal is a running server, and its database as another process sees it.
type portal struct {
	*store.Store
	// at is what --server takes.
	at string
}

func started(t *testing.T, c *config.Config) portal {
	t.Helper()
	s, err := server.New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	public := httptest.NewServer(s.Public)
	t.Cleanup(public.Close)
	db, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Trust(t.Context(), c.LineKey, c.RPID); err != nil {
		t.Fatal(err)
	}
	return portal{db, c.Portal.URL + "=" + public.URL}
}

// keyFile writes a key where --key finds it.
func keyFile(t *testing.T, key *hybrid.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "line.key")
	if err := os.WriteFile(path, []byte(key.Encode()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// shown runs approve --show.
func shown(t *testing.T, args ...string) (changes []approve.Change) {
	t.Helper()
	if err := json.Unmarshal([]byte(symbolon(t, append([]string{"approve", "--show"}, args...)...)), &changes); err != nil {
		t.Fatal(err)
	}
	return changes
}

func (p portal) name(t *testing.T, account string) string {
	t.Helper()
	a, err := p.Account(t.Context(), account)
	if err != nil {
		t.Fatal(err)
	}
	return a.Name
}

func TestApprove(t *testing.T) {
	c, d := testkit.Configs(t)
	first, second := started(t, c), started(t, d)
	seed := testkit.Seed(t)
	for _, p := range []portal{first, second} {
		if err := p.Learn(t.Context(), seed, nil); err != nil {
			t.Fatal(err)
		}
	}
	suggest := func(p portal, name string) {
		t.Helper()
		ben := testkit.Accounts()[1]
		ben.Name = name
		if err := p.Suggest(t.Context(), facts.Line{Purpose: facts.SetAccount, Account: &ben}, "1"); err != nil {
			t.Fatal(err)
		}
	}
	to := []string{"--key", keyFile(t, testkit.LineKey()), "--server", first.at, "--server", second.at}
	if got := shown(t, to...); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	suggest(first, "Benjamin")
	changes := shown(t, to...)
	if len(changes) != 1 || !strings.Contains(changes[0].Text, `"Benjamin"`) || first.name(t, "2") != "Ben" {
		t.Fatalf("got %+v", changes)
	}

	// Someone swaps it for another one after it was shown.
	pending, _ := first.Pending(t.Context())
	if err := first.Withdraw(t.Context(), pending[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	suggest(first, "Mallory")
	if _, err := try(t, append([]string{"approve", "--approve", changes[0].Hash}, to...)...); err == nil || first.name(t, "2") != "Ben" {
		t.Errorf("it signed another change than the one shown: %v", err)
	}
	pending, _ = first.Pending(t.Context())
	_ = first.Withdraw(t.Context(), pending[0].ID, "")
	suggest(first, "Benjamin")

	// It reaches both, though only one was asked.
	symbolon(t, append([]string{"approve", "--approve", changes[0].Hash}, to...)...)
	if a, b := first.name(t, "2"), second.name(t, "2"); a != "Benjamin" || b != "Benjamin" {
		t.Errorf("got %s and %s", a, b)
	}
	if left, _ := first.Pending(t.Context()); len(left) != 0 {
		t.Errorf("still waiting: %+v", left)
	}

	other, _ := hybrid.GenerateKey()
	if _, err := try(t, "approve", "--show", "--key", keyFile(t, other), "--server", first.at); err == nil {
		t.Error("another key sees what waits")
	}
}

// A dialog shows only what --show prints. One written before there were warnings still finds what it knows, and its answer counts.
func TestShowHasTheWarnings(t *testing.T) {
	p := started(t, testkit.Servers(t, 1)[0])
	if err := p.Learn(t.Context(), testkit.Seed(t), nil); err != nil {
		t.Fatal(err)
	}
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	if err := p.Suggest(t.Context(), facts.Line{Purpose: facts.SetAccount, Account: &ben}, "1"); err != nil {
		t.Fatal(err)
	}
	// hostile answers as a portal that someone took over.
	hostile := func(name string, h approve.Held) string {
		public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			h.Name, h.RPID, h.Now = name, testkit.RPID, time.Now().UnixMilli()
			_ = json.NewEncoder(w).Encode(h)
		}))
		t.Cleanup(public.Close)
		return "https://" + name + ".example.com=" + public.URL
	}
	other, _ := hybrid.GenerateKey()
	forged := testkit.SignWith(t, other, facts.Line{Purpose: facts.RemoveAccount, Who: "1"})
	liar := hostile("liar", approve.Held{Lines: []string{forged.Text}, Pending: []approve.Pending{{Line: facts.Line{Purpose: facts.RemoveAccount, Who: "\u202e"}}}})
	flood := hostile("flood", approve.Held{Pending: make([]approve.Pending, store.MaxSuggested+1)})
	to := []string{"--key", keyFile(t, testkit.LineKey()), "--server", p.at, "--server", liar, "--server", flood, "--server", "https://gone.example.com=http://127.0.0.1:1"}

	changes := shown(t, to...)
	if len(changes) != 1 {
		t.Fatalf("got %+v", changes)
	}
	for _, want := range []string{
		"https://flood.example.com didn't answer, and gets what you approve from the others: https://flood.example.com sent 101 pending changes",
		"https://gone.example.com didn't answer", "Ignored: https://liar.example.com holds 1 line that this key didn't sign",
		`Can't be approved: https://liar.example.com: a change of account "\u202e"`,
	} {
		if !slices.ContainsFunc(changes[0].Warnings, func(text string) bool { return strings.HasPrefix(text, want) }) {
			t.Errorf("no warning that %s in %q", want, changes[0].Warnings)
		}
	}
	if len(changes[0].Warnings) != 4 {
		t.Errorf("got %q", changes[0].Warnings)
	}

	var before []map[string]any
	if err := json.Unmarshal([]byte(symbolon(t, append([]string{"approve", "--show"}, to[:4]...)...)), &before); err != nil || len(before) != 1 || len(before[0]) != 3 {
		t.Fatalf("with nothing to warn of: %v, %v", before, err)
	}
	if before[0]["title"] != changes[0].Title || before[0]["text"] != changes[0].Text || before[0]["hash"] != changes[0].Hash {
		t.Errorf("warnings change what's shown and signed: %v, %+v", before, changes)
	}
	symbolon(t, append([]string{"approve", "--approve", changes[0].Hash}, to...)...)
	if got := p.name(t, "2"); got != "Benjamin" {
		t.Errorf("got %s", got)
	}

	// A request says as much, and so does a baseline.
	text, err := approve.WriteRequest(approve.Held{RPID: testkit.RPID, Now: time.Now().UnixMilli(), Lines: []string{forged.Text}, Pending: []approve.Pending{{Line: facts.Line{Purpose: facts.RemoveAccount, Who: "2"}}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "request")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][]approve.Change{
		"a request": shown(t, to[0], to[1], "--request", path), "a baseline": shown(t, append(to[:6:6], "--baseline", testkit.Portal)...),
	} {
		if len(got) != 1 || len(got[0].Warnings) != 1 || !strings.Contains(got[0].Warnings[0], "holds 1 line that this key didn't sign") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestApproveARequest(t *testing.T) {
	p := started(t, testkit.Servers(t, 1)[0])
	key := testkit.FakePasskey("2", "key")
	text, err := approve.WriteRequest(approve.Held{
		Name: "a", RPID: testkit.RPID, Now: testkit.Sign(t, facts.Line{Purpose: facts.RemoveAccount, Who: "x"}).Time,
		Pending: []approve.Pending{{Line: facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "request")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	to := []string{"--key", keyFile(t, testkit.LineKey()), "--request", path}
	changes := shown(t, to...)
	if len(changes) != 1 || !strings.Contains(changes[0].Title, "nothing signed about") {
		t.Fatalf("got %+v", changes)
	}
	line, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, strings.TrimSpace(symbolon(t, append([]string{"approve", "--approve", changes[0].Hash}, to...)...)))
	if err != nil || line.Passkey.Key() != key.Key() {
		t.Fatalf("got %+v, %v", line, err)
	}
	if err := p.Learn(t.Context(), testkit.Seed(t), nil); err != nil {
		t.Fatal(err)
	}
}

// proof returns a header that was signed some minutes from now.
func proof(t *testing.T, key *hybrid.PrivateKey, portal string, minutes int, body string) string {
	t.Helper()
	header, err := approve.Prove(key, portal, "dev", []byte(body), time.Now().Add(time.Duration(minutes)*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return header
}

// Without the line key, nobody hears what waits, whatever they send.
func TestStrangersCantApprove(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	p := started(t, c)
	if err := p.Learn(t.Context(), testkit.Seed(t), nil); err != nil {
		t.Fatal(err)
	}
	_, address, _ := strings.Cut(p.at, "=")
	ask := func(method, header, body string) (int, string) {
		r, _ := http.NewRequestWithContext(t.Context(), method, address+approve.Path, strings.NewReader(body))
		r.Host = strings.TrimPrefix(testkit.Portal, "https://")
		if header != "" {
			r.Header.Set(approve.Header, header)
		}
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close() //nolint:errcheck // a test
		text := make([]byte, 100)
		n, _ := response.Body.Read(text)
		return response.StatusCode, string(text[:n])
	}
	other, _ := hybrid.GenerateKey()
	good := proof(t, testkit.LineKey(), testkit.Portal, 0, "")
	if status, _ := ask(http.MethodGet, good, ""); status != http.StatusOK {
		t.Fatalf("the approver: %d", status)
	}
	line := `{"lines":["x"]}`
	for name, tt := range map[string][3]string{
		"no proof":             {http.MethodGet, "", ""},
		"nonsense":             {http.MethodGet, "a.b", ""},
		"another key":          {http.MethodGet, proof(t, other, testkit.Portal, 0, ""), ""},
		"another portal":       {http.MethodGet, proof(t, testkit.LineKey(), testkit.Portal2, 0, ""), ""},
		"an old proof":         {http.MethodGet, proof(t, testkit.LineKey(), testkit.Portal, -2, ""), ""},
		"one from the future":  {http.MethodGet, proof(t, testkit.LineKey(), testkit.Portal, 2, ""), ""},
		"another body":         {http.MethodPost, good, line},
		"a changed proof":      {http.MethodGet, good[:len(good)-4] + "AAAA", ""},
		"a line instead of it": {http.MethodGet, strings.TrimPrefix(testkit.Sign(t, facts.Line{Purpose: facts.Invite, Who: "x"}).Text, "symbolon-line-v2."), ""},
	} {
		if status, body := ask(tt[0], tt[1], tt[2]); status != http.StatusForbidden || body != "refused\n" {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	// Its own key signs lines too, but only a line counts as one.
	if status, body := ask(http.MethodPost, proof(t, testkit.LineKey(), testkit.Portal, 0, line), line); status != http.StatusOK || !strings.Contains(body, "refused") {
		t.Errorf("a line that isn't one: %d %s", status, body)
	}
}

func TestBaselineEndsTheWait(t *testing.T) {
	c, d := testkit.Configs(t)
	first := started(t, c)
	if err := first.Learn(t.Context(), testkit.Seed(t), nil); err != nil {
		t.Fatal(err)
	}
	// Another line key, as if the last one was lost. Both servers must be told.
	next, _ := hybrid.GenerateKey()
	c.LineKey, d.LineKey = next.Public(), next.Public()
	again, second := started(t, c), started(t, d)
	to := []string{"--key", keyFile(t, next), "--server", again.at, "--server", second.at, "--baseline", testkit.Portal}
	if wait, _ := again.Wait(t.Context()); wait == "" {
		t.Fatal("a new line key is taken without a baseline")
	}
	if _, err := try(t, "approve", "--show", "--key", to[1], "--server", again.at, "--baseline", testkit.Portal); err == nil {
		t.Error("a server that wasn't asked is ignored")
	}
	changes := shown(t, to...)
	if len(changes) != 1 {
		t.Fatalf("got %+v", changes)
	}
	symbolon(t, append([]string{"approve", "--approve", changes[0].Hash}, to...)...)
	for _, p := range []portal{again, second} {
		if wait, err := p.Wait(t.Context()); wait != "" || err != nil || p.name(t, "1") != "Ada" {
			t.Errorf("%s still waits: %q, %v", p.at, wait, err)
		}
	}
}
