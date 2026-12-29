package server

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// machineKey is the private key of the machine that signing returns.
var machineKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))

// signing returns the machine of testkit's with a key in place of its secret, changed.
func signing(change func(*accounts.Account)) facts.Line {
	return backup(func(a *accounts.Account) {
		a.Secrets, a.LegacyWithoutDPoP = nil, false
		a.Keys = []accounts.Key{accounts.NewKey(machineKey.Public().(ed25519.PublicKey))}
		change(a)
	})
}

// asserting returns the parameters with which the machine proves itself.
func asserting(t *testing.T, key ed25519.PrivateKey, changes ...any) []string {
	t.Helper()
	claims := ledgerClaims(append([]any{"iss", "backup", "sub", "backup"}, changes...)...)
	return []string{"client_assertion_type", assertionType, "client_assertion", sign(t, jose.EdDSA, key, nil, claims)}
}

// asks has the machine ask for a token at notes, with proofs.
func asks(t *testing.T, at http.RoundTripper, proofs []string, pairs ...string) (int, fields) {
	t.Helper()
	return postForm(t, at, "/oauth/token", proofs, append([]string{"grant_type", "client_credentials", "audience", "notes"}, pairs...)...)
}

// signs returns a server whose machine has a key.
func signs(t *testing.T) *site {
	t.Helper()
	s := start(t)
	s.use(t, signing(func(*accounts.Account) {}))
	return s
}

// bound returns a token for the machine, bound to a key.
func (s *site) bound(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	status, got := asks(t, s, []string{prove(t, key, "POST", "/oauth/token")}, asserting(t, machineKey)...)
	access, _ := got["access_token"].(string)
	if status != http.StatusOK || access == "" || got["token_type"] != "DPoP" || got["refresh_token"] != nil {
		t.Fatalf("got %d %v", status, got)
	}
	return access
}

func TestMachineProvesItsKey(t *testing.T) {
	s := signs(t)
	mine := key()
	access := s.bound(t, mine)
	_, about := s.introspect(t, "notes", testkit.Secret, access)
	if cnf, _ := about["cnf"].(fields); about["active"] != true || about["token_type"] != "DPoP" || cnf["jkt"] != thumbprint(mine) || about["sub"] != "3" || about["machine"] != true {
		t.Errorf("the app that takes the token can't check it: %v", about)
	}
	if status, got := asks(t, s, []string{prove(t, mine, "POST", "/oauth/token")}, asserting(t, machineKey, "aud", testkit.Issuer, "iat", time.Now().Add(12*time.Second).Unix())...); status != http.StatusOK {
		t.Errorf("a clock that's a bit fast: %d %v", status, got)
	}
}

// notes is an app that machines call, and checks what docs/deployment.md asks of one: it asks about the token, and checks its proof by RFC 9449
// section 4.3 and 7.1.
func (s *site) notes(t *testing.T, authorization string, proofs ...string) bool {
	t.Helper()
	scheme, token, _ := strings.Cut(authorization, " ")
	_, about := s.introspect(t, "notes", testkit.Secret, token)
	bound, _ := about["cnf"].(fields)
	if about["active"] != true || bound == nil {
		return about["active"] == true && scheme == "Bearer"
	}
	if scheme != "DPoP" || len(proofs) != 1 {
		return false
	}
	parsed, err := jose.ParseSignedCompact(proofs[0], []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || parsed.Signatures[0].Header.JSONWebKey == nil {
		return false
	}
	key := parsed.Signatures[0].Header.JSONWebKey
	raw, err := parsed.Verify(key)
	var claims fields
	print, _ := key.Thumbprint(crypto.SHA256)
	return err == nil && json.Unmarshal(raw, &claims) == nil && base64.RawURLEncoding.EncodeToString(print) == bound["jkt"] &&
		claims["htm"] == "GET" && claims["htu"] == "https://notes.example.com/api" && claims["ath"] == ath(token)
}

// A thief has the token, and all that was sent with it, but not the key. TestStolenTokens has the same for people's.
func TestStolenMachineToken(t *testing.T) {
	s := signs(t)
	mine := key()
	access := s.bound(t, mine)
	there := func(key ed25519.PrivateKey, changes ...any) string {
		return prove(t, key, "GET", "", append([]any{"htu", "https://notes.example.com/api", "ath", ath(access)}, changes...)...)
	}
	if !s.notes(t, "DPoP "+access, there(mine)) {
		t.Fatal("the machine itself is refused")
	}
	for name, tt := range map[string]struct {
		authorization string
		proofs        []string
	}{
		"as a bearer token":           {"Bearer " + access, nil},
		"as a bearer token, proven":   {"Bearer " + access, []string{there(mine)}},
		"without a proof":             {"DPoP " + access, nil},
		"with the thief's key":        {"DPoP " + access, []string{there(key())}},
		"with the machine's own key":  {"DPoP " + access, []string{there(machineKey)}}, // which isn't what it's bound to
		"with the proof for symbolon": {"DPoP " + access, []string{prove(t, mine, "POST", "/oauth/token")}},
	} {
		if s.notes(t, tt.authorization, tt.proofs...) {
			t.Errorf("a stolen token works %s", name)
		}
	}
	if status, about := s.introspect(t, "mail", testkit.Secret, access); status != http.StatusOK || about["active"] != false {
		t.Errorf("another app: %d %v", status, about)
	}
	if status, _, _ := s.person(t, "DPoP", access, prove(t, mine, "GET", "/userinfo", "ath", ath(access))); status != http.StatusUnauthorized {
		t.Errorf("at userinfo: %d", status)
	}
}

// Whatever is wrong with the proof, the answer is the same, and the log says what it was.
func TestMachineAssertionIsChecked(t *testing.T) {
	s := signs(t)
	out := logged(t)
	at := func(offset time.Duration) int64 { return time.Now().Add(offset).Unix() }
	used := asserting(t, machineKey)
	if status, got := asks(t, s, []string{prove(t, key(), "POST", "/oauth/token")}, used...); status != http.StatusOK {
		t.Fatal(got)
	}
	for name, tt := range map[string]struct {
		pairs []string
		why   string
	}{
		"used before":        {used, "assertion_replayed"},
		"another key":        {asserting(t, key()), "assertion_wrong_key"},
		"an app's key":       {asserting(t, testkit.AppKey), "assertion_wrong_key"},
		"another server":     {asserting(t, machineKey, "aud", testkit.Other), "assertion_claims"},
		"the token endpoint": {asserting(t, machineKey, "aud", testkit.Issuer+"/oauth/token"), "assertion_claims"},
		"no server":          {asserting(t, machineKey, "aud", nil), "assertion_claims"},
		"another issuer":     {asserting(t, machineKey, "iss", "ledger"), "assertion_claims"},
		"another client ID":  {append(asserting(t, machineKey), "client_id", "ledger"), "assertion_claims"},
		"no ID":              {asserting(t, machineKey, "jti", nil), "assertion_claims"},
		"expired":            {asserting(t, machineKey, "exp", at(-time.Second)), "assertion_time"},
		"no end":             {asserting(t, machineKey, "exp", nil), "assertion_time"},
		"too long":           {asserting(t, machineKey, "exp", at(11*time.Minute)), "assertion_time"},
		"from the future":    {asserting(t, machineKey, "nbf", at(time.Minute)), "assertion_time"},
		"a secret":           {[]string{"client_id", "backup", "client_secret", testkit.Secret}, "unknown"},
		"nothing":            {[]string{"client_id", "backup"}, "unknown"},
	} {
		out.Reset()
		status, got := asks(t, s, []string{prove(t, key(), "POST", "/oauth/token")}, tt.pairs...)
		if text, _ := got["error_description"].(string); status != http.StatusUnauthorized || got["error"] != "invalid_client" || !strings.HasPrefix(text, "wrong client ID or ") {
			t.Errorf("%s: %d %v", name, status, got)
		}
		if !strings.Contains(out.String(), `"event":"machine_refused","person":"3","reason":"`+tt.why+`"`) {
			t.Errorf("%s: the log says %s", name, out)
		}
	}
	for name, pairs := range map[string][]string{
		"a list of servers":     asserting(t, machineKey, "aud", []string{testkit.Issuer}),
		"a secret beside it":    append(asserting(t, machineKey), "client_id", "backup", "client_secret", testkit.Secret),
		"another type":          append(asserting(t, machineKey), "client_assertion_type", "x"),
		"nobody":                asserting(t, machineKey, "iss", "nobody", "sub", "nobody"),
		"a person":              asserting(t, machineKey, "iss", "ada", "sub", "ada"),
		"an app":                asLedger(t),
		"another algorithm":     {"client_assertion_type", assertionType, "client_assertion", sign(t, jose.HS256, []byte(machineKey.Public().(ed25519.PublicKey)), nil, ledgerClaims("iss", "backup", "sub", "backup"))},
		"no signature":          {"client_assertion_type", assertionType, "client_assertion", "eyJhbGciOiJub25lIn0.e30."},
		"an app it may not use": append(asserting(t, machineKey), "audience", "short"),
	} {
		if status, got := asks(t, s, []string{prove(t, key(), "POST", "/oauth/token")}, pairs...); status < http.StatusBadRequest || got["access_token"] != nil {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
}

// A machine with a key never gets a token that works without one. What it signed isn't used up by a request that gets none.
func TestMachineMustProveAKey(t *testing.T) {
	s := signs(t)
	mine := key()
	asserted := asserting(t, machineKey)
	used := prove(t, mine, "POST", "/oauth/token")
	if status, got := asks(t, s, []string{used}, asserting(t, machineKey)...); status != http.StatusOK {
		t.Fatal(got)
	}
	for name, proofs := range map[string][]string{
		"none":               nil,
		"one that was used":  {used},
		"two":                {prove(t, mine, "POST", "/oauth/token"), prove(t, mine, "POST", "/oauth/token")},
		"one for revoking":   {prove(t, mine, "POST", "/oauth/revoke")},
		"one for elsewhere":  {prove(t, mine, "POST", "/oauth/token", "htu", testkit.Other+"/oauth/token")},
		"one that's too old": {prove(t, mine, "POST", "/oauth/token", "iat", time.Now().Add(-2*time.Minute).Unix())},
		"nonsense":           {"x"},
	} {
		if status, got := asks(t, s, proofs, asserted...); status != http.StatusBadRequest || got["error"] != "invalid_dpop_proof" {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
	if status, got := asks(t, s, []string{prove(t, mine, "POST", "/oauth/token")}, asserted...); status != http.StatusOK {
		t.Errorf("the right one, at last: %d %v", status, got)
	}
}

// A server that was taken over has what a machine signed for it, and gives itself a token. Neither is worth anything at another one, though the
// account names no servers. That's not so for a secret, as TestSecretWorksOnlyWhereItsFor has it.
func TestAssertionIsWorthNothingElsewhere(t *testing.T) {
	hostile, honest := pair(t)
	hostile.talk(t)
	hostile.use(t, signing(func(*accounts.Account) {}))
	hostile.talk(t)
	mine, there := key(), honest.at(testkit.Other)
	sent := asserting(t, machineKey)
	if status, got := asks(t, there, []string{prove(t, mine, "POST", "/oauth/token", "htu", testkit.Other+"/oauth/token")}, sent...); status != http.StatusUnauthorized {
		t.Errorf("what was sent to the hostile one: %d %v", status, got)
	}
	taken := hostile.bound(t, mine)
	if _, about := honest.introspect(t, "notes", testkit.Secret, taken); about["active"] != false {
		t.Errorf("its token: %v", about)
	}
	if status, got := asks(t, there, []string{prove(t, mine, "POST", "/oauth/token", "htu", testkit.Other+"/oauth/token")}, asserting(t, machineKey, "aud", testkit.Other)...); status != http.StatusOK {
		t.Errorf("the machine itself, with the same key: %d %v", status, got)
	}
}

// A stolen key is worth nothing from another address either.
func TestMachineWithAKeyCallsFromItsAddress(t *testing.T) {
	s := signs(t)
	access := s.bound(t, key())
	s.use(t, signing(func(a *accounts.Account) { a.From = []string{"203.0.113.9"} }))
	out := logged(t)
	if status, got := asks(t, s, []string{prove(t, key(), "POST", "/oauth/token")}, asserting(t, machineKey)...); status != http.StatusUnauthorized {
		t.Errorf("got %d %v", status, got)
	}
	name := accounts.NewKey(machineKey.Public().(ed25519.PublicKey)).Name()
	if !strings.Contains(out.String(), `"reason":"from_another_address","key":"`+name+`"`) {
		t.Errorf("the log says %s", out)
	}
	if status, _ := postForm(t, s, "/oauth/revoke", nil, append(asserting(t, machineKey), "token", access)...); status != http.StatusUnauthorized {
		t.Errorf("revoking: %d", status)
	}
}

func TestWhatEndsAMachinesBoundToken(t *testing.T) {
	save := func(l facts.Line) func(*site) error { return func(s *site) error { s.use(t, l); return nil } }
	for name, end := range map[string]func(*site) error{
		"another key": save(signing(func(a *accounts.Account) {
			a.Keys = []accounts.Key{accounts.NewKey(key().Public().(ed25519.PublicKey))}
		})),
		"a secret instead": save(backup(func(*accounts.Account) {})),
		"lost access":      save(signing(func(a *accounts.Account) { a.Apps = nil })),
		"a removal":        save(facts.Line{Purpose: facts.RemoveAccount, Who: "3"}),
		"a block":          func(s *site) error { return s.store.Block(t.Context(), "3") },
	} {
		s := signs(t)
		access := s.bound(t, key())
		if err := end(s); err != nil {
			t.Fatal(err)
		}
		if _, about := s.introspect(t, "notes", testkit.Secret, access); about["active"] != false {
			t.Errorf("%s: got %v", name, about)
		}
		if status, got := asks(t, s, []string{prove(t, key(), "POST", "/oauth/token")}, asserting(t, machineKey)...); got["access_token"] != nil {
			t.Errorf("%s, asking again: %d %v", name, status, got)
		}
	}
	// Beside another key, both work.
	s := signs(t)
	access := s.bound(t, key())
	s.use(t, signing(func(a *accounts.Account) {
		a.Keys = append(a.Keys, accounts.NewKey(key().Public().(ed25519.PublicKey)))
	}))
	if _, about := s.introspect(t, "notes", testkit.Secret, access); about["active"] != true {
		t.Errorf("a second key ends the first: %v", about)
	}
}

func TestMachineRevokesItsBoundToken(t *testing.T) {
	s := signs(t)
	access := s.bound(t, key())
	works := func() bool {
		_, about := s.introspect(t, "notes", testkit.Secret, access)
		return about["active"] == true
	}
	used := asserting(t, machineKey)
	if status, _ := postForm(t, s, "/oauth/revoke", nil, append(used, "token", "nonsense")...); status != http.StatusOK {
		t.Errorf("what's no token: %d", status)
	}
	for name, pairs := range map[string][]string{
		"by another key":        asserting(t, key()),
		"with a used assertion": used,
		"with only its name":    {"client_id", "backup"},
		"by nobody":             asserting(t, machineKey, "iss", "nobody", "sub", "nobody"),
	} {
		if status, _ := postForm(t, s, "/oauth/revoke", nil, append(pairs, "token", access)...); status != http.StatusUnauthorized || !works() {
			t.Errorf("%s: %d, and it works: %v", name, status, works())
		}
	}
	if status, _ := postForm(t, s, "/oauth/revoke", nil, append(asserting(t, machineKey), "token", access)...); status != http.StatusOK || works() {
		t.Errorf("by itself: %d, and it works: %v", status, works())
	}
}

// Whoever replaces a key can see whether the old one is still in use, and no key has an end that an alert would wait for.
func TestKeySaysWhenItWasUsed(t *testing.T) {
	s := signs(t)
	ada, _ := s.admin(t)
	name := accounts.NewKey(machineKey.Public().(ed25519.PublicKey)).Name()
	metrics := func() string {
		w := httptest.NewRecorder()
		s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		return w.Body.String()
	}
	unused := `symbolon_machine_key_used_timestamp_seconds{account="3",key="` + name + `"} 0` + "\n"
	if got := metrics(); !strings.Contains(got, unused) || strings.Contains(got, "symbolon_machine_secret") {
		t.Errorf("before: %s", got)
	}
	out := logged(t)
	s.bound(t, key())
	if !strings.Contains(out.String(), `"event":"app_opened","person":"3","app":"notes","key":"`+name+`"`) {
		t.Errorf("which key was used isn't told: %s", out)
	}
	s.use(t, signing(func(a *accounts.Account) { a.Name = "Renamed" }))
	if strings.Contains(metrics(), unused) {
		t.Error("its use isn't told, or a change of the account forgets it")
	}
	for _, one := range ada.portal().People {
		if one.Machine && (len(one.Keys) != 1 || one.Keys[0].Name != name || one.Keys[0].Used < time.Now().Add(-time.Minute).UnixMilli() || len(one.Secrets) > 0) {
			t.Errorf("the page shows %+v", one.Keys)
		}
	}
	s.use(t, backup(func(*accounts.Account) {}))
	if uses, err := s.store.SecretUses(t.Context()); err != nil || len(uses) > 0 {
		t.Errorf("kept %v of one that's gone, %v", uses, err)
	}
}

// Until every server can read all that's new about machines, none can have a key, and one with a secret has nothing new to say. A server that
// claims only a part holds back no more than one that claims nothing. Then a machine has either by choice.
func TestMachineKeysWaitForEveryServer(t *testing.T) {
	first, _ := pair(t)
	ada, _ := first.admin(t)
	public := httptest.NewServer(first.Public)
	defer public.Close()
	everyWay := func(l facts.Line) map[string]string {
		t.Helper()
		text := testkit.Sign(t, l).Text
		taken, err := approve.Server{Portal: testkit.Portal, Via: public.URL}.Send(t.Context(), testkit.LineKey(), []string{text})
		if err != nil {
			t.Fatal(err)
		}
		var line struct{ Detail string }
		newBrowser(t, first.Server).post(testkit.Portal+"/api/lines/use", fields{"line": text}, &line)
		return map[string]string{"the portal": ada.suggested(fields{"account": l.Account}), "a line": line.Detail, "the approver": taken.Refused[0]}
	}
	refused := func(what, want string, l facts.Line) {
		t.Helper()
		for way, why := range everyWay(l) {
			if !strings.Contains(why, want) {
				t.Errorf("%s, by %s: %q", what, way, why)
			}
		}
	}
	first.talk(t)
	for claims, reads := range map[string][]string{"nothing": nil, "where a machine may be": {facts.Restricted}, "keys": {facts.Keys}} {
		peer, err := first.store.Peer(t.Context(), "auth2.example.com")
		if err != nil {
			t.Fatal(err)
		}
		peer.Says = facts.Says{Reads: reads}
		if err := first.store.Heard(t.Context(), peer, nil); err != nil {
			t.Fatal(err)
		}
		if got := ada.portal(); !slices.Equal(got.Lacking, []string{"auth2.example.com"}) {
			t.Errorf("claiming %s: the page can't say why: %q", claims, got.Lacking)
		}
		refused("a key, claiming "+claims, "Upgrade first: auth2.example.com.", signing(func(*accounts.Account) {}))
		refused("all that's new about secrets, claiming "+claims, "Upgrade first: auth2.example.com.", backup(func(*accounts.Account) {}))
		plain := testkit.Accounts()[2]
		plain.Name = "Claiming " + claims
		if why := ada.suggested(fields{"account": plain}); why != "" {
			t.Errorf("claiming %s: a machine with a secret: %q", claims, why)
		}
		// The approver would ask for what this server refuses, if it weren't told which others can't read it.
		world, change := ada.carried()
		held, err := approve.Server{Portal: testkit.Portal, Via: public.URL}.Fetch(t.Context(), testkit.LineKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, asked := approved(t, held); !strings.Contains(asked.Text, `before an upgrade of "auth2.example.com"`) || !strings.Contains(change.Text, `before an upgrade of "auth2.example.com"`) {
			t.Errorf("claiming %s: the approver doesn't say why: %s, and by a request: %s", claims, asked.Text, change.Text)
		}
		if text, err := world.Sign(testkit.LineKey(), change); err != nil || newBrowser(t, first.Server).paste(text) != http.StatusOK {
			t.Errorf("claiming %s: approved by hand: %v", claims, err)
		}
		_, tables, _, err := first.store.Facts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for i := range tables.Accounts {
			if tables.Accounts[i].Machine {
				tables.Accounts[i].Name = "Listed"
			}
		}
		list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: tables.Accounts, Passkeys: tables.Passkeys}}
		if status := newBrowser(t, first.Server).paste(testkit.Sign(t, list).Text); status != http.StatusOK {
			t.Errorf("claiming %s: a list with such a machine: %d", claims, status)
		}
	}

	first.talk(t)
	if got := ada.portal(); len(got.Lacking) > 0 {
		t.Errorf("still waits for %q", got.Lacking)
	}
	unsaid := backup(func(a *accounts.Account) { a.Name, a.LegacyWithoutDPoP = "Unsaid", false })
	refused("secrets without the word", "must say legacy_without_dpop", unsaid)
	both := *backup(func(*accounts.Account) {}).Account
	both.LegacyWithoutDPoP, both.Keys = false, []accounts.Key{accounts.NewKey(machineKey.Public().(ed25519.PublicKey))}
	if why := ada.suggested(fields{"account": both}); !strings.Contains(why, "keys or secrets, not both") {
		t.Errorf("a secret beside a key: %q", why)
	}
	if first.machine(t, "backup", testkit.Secret, "notes").Access == "" {
		t.Error("one that was signed before doesn't work any more")
	}
	for name, l := range map[string]facts.Line{"a key": signing(func(*accounts.Account) {}), "a secret": backup(func(*accounts.Account) {})} {
		if why := ada.suggested(fields{"account": l.Account}); why != "" || first.approve(t) != 1 {
			t.Errorf("%s: %q", name, why)
		}
	}
}
