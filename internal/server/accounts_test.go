package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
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
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &both})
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

// backup returns the machine of testkit's, changed.
func backup(change func(*accounts.Account)) facts.Line {
	a := testkit.Accounts()[2]
	change(&a)
	return facts.Line{Purpose: facts.SetAccount, Account: &a}
}

// A server that was taken over has the secret that a machine sent it. It works nowhere else, whatever that server says of the account.
func TestSecretWorksOnlyWhereItsFor(t *testing.T) {
	hostile, honest := pair(t)
	hostile.use(t, backup(func(a *accounts.Account) { a.Name = "Before" })) // which any server may use
	old, _, _, err := hostile.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	hostile.talk(t)
	hostile.talk(t)
	hostile.use(t, backup(func(a *accounts.Account) { a.Secrets[0].Servers = []string{"auth.example.com"} }))
	hostile.talk(t)
	theirs := func() string {
		return trade(t, honest.at(testkit.Other), testkit.Secret, "grant_type", "client_credentials", "client", "backup", "audience", "notes").Access
	}
	if hostile.machine(t, "backup", testkit.Secret, "notes").Access == "" {
		t.Error("the secret doesn't work where it's for")
	}
	out := logged(t)
	if theirs() != "" {
		t.Error("a secret for another server works")
	}
	if got := out.String(); !strings.Contains(got, `"reason":"for_another_server","secret":"`) {
		t.Errorf("nobody is told: %s", got)
	}

	// It rewrites the line, and brings back the old one. Neither counts at the other.
	now, _, _, err := hostile.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range now.Lines {
		if l.About() == "3" {
			l.Account.Secrets[0].Servers = append(l.Account.Secrets[0].Servers, "auth2.example.com")
			parts := strings.Split(l.Text, ".")
			raw, _ := json.Marshal(l)
			parts[1] = base64.RawURLEncoding.EncodeToString(raw)
			if _, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, strings.Join(parts, ".")); err == nil {
				t.Error("a rewritten line counts")
			}
		}
	}
	if err := honest.store.Learn(t.Context(), old.Lines, nil); err != nil || theirs() != "" {
		t.Errorf("an old line makes the secret work: %v", err)
	}
	hostile.use(t, backup(func(a *accounts.Account) { a.Secrets[0].Servers = []string{"auth.example.com", "auth2.example.com"} }))
	hostile.talk(t)
	if theirs() == "" {
		t.Error("the secret doesn't work at the second server that it's for")
	}
}

// at has requests for testkit's first server go to this one, by its own name.
func (s *site) at(issuer string) http.RoundTripper {
	return trip(func(r *http.Request) (*http.Response, error) {
		r.Host, r.URL.Host = strings.TrimPrefix(issuer, "https://"), strings.TrimPrefix(issuer, "https://")
		return s.RoundTrip(r)
	})
}

// trip is a function that's a transport.
type trip func(*http.Request) (*http.Response, error)

// RoundTrip calls it.
func (f trip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A stolen secret is worth nothing from elsewhere, also if the thief claims another address.
func TestMachineCallsFromItsAddress(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	s := &site{run(t, c), c}
	s.seed(t)
	gets := func(peer string, forwarded ...string) bool {
		t.Helper()
		return trade(t, trip(func(r *http.Request) (*http.Response, error) {
			r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(peer), 1234).String()
			for _, one := range forwarded {
				r.Header.Add("X-Forwarded-For", one)
			}
			return s.RoundTrip(r)
		}), testkit.Secret, "grant_type", "client_credentials", "client", "backup", "audience", "notes").Access != ""
	}
	if !gets("203.0.113.9") {
		t.Error("a machine from before is refused")
	}
	s.use(t, backup(func(a *accounts.Account) { a.From = []string{"192.0.2.0/24", "2001:db8::1"} }))
	out := logged(t)
	for name, tt := range map[string]struct {
		peer      string
		forwarded []string
		want      bool
	}{
		"its own":                      {"192.0.2.7", nil, true},
		"its own, newer":               {"2001:db8::1", nil, true},
		"its own, mapped":              {"::ffff:192.0.2.7", nil, true},
		"another":                      {"203.0.113.9", nil, false},
		"another that claims its own":  {"203.0.113.9", []string{"192.0.2.7"}, false},
		"its own, by the proxy":        {"10.0.0.1", []string{"192.0.2.7"}, true},
		"another, by the proxy":        {"10.0.0.1", []string{"203.0.113.9"}, false},
		"a claim, by the proxy":        {"10.0.0.1", []string{"192.0.2.7, 203.0.113.9"}, false},
		"a claim beside the proxy's":   {"10.0.0.1", []string{"192.0.2.7", "203.0.113.9"}, false},
		"the proxy itself":             {"10.0.0.1", nil, false},
		"nonsense, by the proxy":       {"10.0.0.1", []string{"192.0.2.7, x"}, false},
		"its own through another hop":  {"203.0.113.9", []string{"192.0.2.7, 10.0.0.1"}, false},
		"the next address to the last": {"2001:db8::2", nil, false},
	} {
		if got := gets(tt.peer, tt.forwarded...); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := out.String(); strings.Count(got, `"reason":"from_another_address"`) != 9 {
		t.Errorf("not each is told: %s", got)
	}
	s.use(t, backup(func(a *accounts.Account) { a.From = []string{accounts.Anywhere} }))
	if !gets("203.0.113.9") {
		t.Error("anywhere isn't everywhere")
	}
}

// Whoever tries a secret hears nothing of why it doesn't work, and the operator does.
func TestRefusedMachineSaysWhyInTheLogOnly(t *testing.T) {
	s := start(t)
	for why, change := range map[string]func(*accounts.Account){
		"ended":                func(a *accounts.Account) { a.Secrets[0].Expires = time.Now().Add(-time.Hour) },
		"unknown":              func(a *accounts.Account) { a.Secrets[0].Hash = strings.Repeat("a1", 32) },
		"for_another_server":   func(a *accounts.Account) { a.Secrets[0].Servers = []string{"auth2.example.com"} },
		"from_another_address": func(a *accounts.Account) { a.From = []string{"203.0.113.9"} },
	} {
		l := backup(change)
		s.use(t, l)
		out := logged(t)
		if got := s.machine(t, "backup", testkit.Secret, "notes"); got.Error != "invalid_client" || got.Why != "wrong client ID or secret" {
			t.Errorf("%s: got %+v", why, got)
		}
		name := l.Account.Secrets[0].Name()
		if why == "unknown" {
			name = ""
		}
		if got := out.String(); !strings.Contains(got, `"event":"machine_refused","person":"3","reason":"`+why+`","secret":"`+name+`"`) {
			t.Errorf("%s: got %s", why, got)
		}
	}
	s.use(t, backup(func(*accounts.Account) {}))
	out := logged(t)
	s.machine(t, "backup", testkit.Secret, "notes")
	if got := out.String(); !strings.Contains(got, `"event":"app_opened","person":"3","app":"notes","secret":"`+testkit.Accounts()[2].Secrets[0].Name()+`"`) {
		t.Errorf("which secret was used isn't told: %s", got)
	}
}

// Secrets are shown to nobody, even though an admin can edit the account.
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
