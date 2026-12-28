package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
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

func TestMachine(t *testing.T) {
	s := start(t)
	got := s.machine(t, "backup", testkit.Secret, "notes")
	if got.Access == "" || got.ID != "" || got.Refresh != "" {
		t.Fatalf("got %+v", got)
	}
	status, about := s.introspect(t, "notes", testkit.Secret, got.Access)
	for name, want := range (fields{"active": true, "aud": "notes", "iss": testkit.Issuer, "sub": "3", "username": "backup", "machine": true, "groups": []any{"reader"}}) {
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

	s.use(t, backup(func(a *accounts.Account) { a.Apps["short"] = nil }))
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

// backup returns the machine of testkit's, which says that it may be anywhere, changed.
func backup(change func(*accounts.Account)) facts.Line {
	a := testkit.Accounts()[2]
	a.From, a.LegacyWithoutDPoP = []string{accounts.Anywhere}, true
	a.Secrets[0].Servers = []string{"auth.example.com", "auth2.example.com"}
	change(&a)
	return facts.Line{Purpose: facts.SetAccount, Account: &a}
}

// A server that was taken over has the secret that a machine sent it. It works nowhere else, whatever that server says of the account.
func TestSecretWorksOnlyWhereItsFor(t *testing.T) {
	hostile, honest := pair(t)
	old, _, _, err := hostile.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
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

// Once every server can read it, a machine that says neither where it calls from nor where its secrets work can't be saved, in any way.
// Until then it's as before, and the page and the approver say why.
func TestNewMachineMustSayWhereItMayBe(t *testing.T) {
	first, second := pair(t)
	ada, _ := first.admin(t)
	plain, full := testkit.Accounts()[2], *backup(func(*accounts.Account) {}).Account
	plain.Name, full.Name = "Plain", "Full"
	public := httptest.NewServer(first.Public)
	defer public.Close()
	everyWay := func(a accounts.Account) map[string]string {
		text := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &a}).Text
		taken, err := approve.Server{Portal: testkit.Portal, Via: public.URL}.Send(t.Context(), testkit.LineKey(), []string{text})
		if err != nil {
			t.Fatal(err)
		}
		var line struct{ Detail string }
		newBrowser(t, first.Server).post(testkit.Portal+"/api/lines/use", fields{"line": text}, &line)
		return map[string]string{"the portal": ada.suggested(fields{"account": a}), "a line": line.Detail, "the approver": taken.Refused[0]}
	}
	refused := func(what, want string, a accounts.Account) {
		t.Helper()
		for way, why := range everyWay(a) {
			if !strings.Contains(why, want) {
				t.Errorf("%s, by %s: %q", what, way, why)
			}
		}
	}
	refused("both, before the other server can read it", "Upgrade first: auth2.example.com.", full)
	if got := ada.portal(); !slices.Equal(got.Lacking, []string{"auth2.example.com"}) || !slices.Equal(got.Servers, []string{"auth.example.com", "auth2.example.com"}) {
		t.Errorf("the page can't say why: %q of %q", got.Lacking, got.Servers)
	}
	if why := ada.suggested(fields{"account": plain}); why != "" {
		t.Errorf("neither, before the other server can read it: %s", why)
	}
	if _, change := ada.carried(); !strings.Contains(change.Text, `before an upgrade of "auth2.example.com"`) {
		t.Errorf("the approver doesn't say why: %s", change.Text)
	}
	if first.approve(t) != 1 {
		t.Error("it can't be approved")
	}

	first.talk(t)
	if got := ada.portal(); len(got.Lacking) > 0 {
		t.Errorf("still waits for %q", got.Lacking)
	}
	plain.Name = "Plain again"
	refused("neither", "must name the servers it works at", plain)
	half := full
	half.From = nil
	refused("only the servers", `or say "anywhere"`, half)
	half = full
	half.Secrets = []accounts.Secret{{Hash: strings.Repeat("a1", 32), Expires: time.Now().Add(401 * 24 * time.Hour), Servers: full.Secrets[0].Servers}}
	refused("a secret for too long", "must end within 400 days", half)
	if first.machine(t, "backup", testkit.Secret, "notes").Access == "" || trade(t, second.at(testkit.Other), testkit.Secret, "grant_type", "client_credentials", "client", "backup", "audience", "notes").Access == "" {
		t.Error("one that was signed before doesn't work any more")
	}

	if why := ada.suggested(fields{"account": full}); why != "" {
		t.Errorf("both: %s", why)
	}
	world, change := ada.carried()
	text, err := world.Sign(testkit.LineKey(), change)
	if err != nil || !strings.HasPrefix(text, facts.Restricted+".") || newBrowser(t, first.Server).paste(text) != http.StatusOK {
		t.Errorf("both, approved by hand: %.40s, %v", text, err)
	}
	if a, err := first.store.Account(t.Context(), "3"); err != nil || a.Name != "Full" {
		t.Errorf("got %+v, %v", a, err)
	}
}

// carried is what the approver makes of the change that waits, from a request.
func (b *browser) carried() (*approve.World, approve.Change) {
	b.t.Helper()
	var written web.Written
	b.post(testkit.Portal+"/api/changes/request", fields{"change": b.portal().Changes[0].ID}, &written)
	held, err := approve.ReadRequest(written.Text)
	if err != nil {
		b.t.Fatal(err)
	}
	return approved(b.t, held)
}

// approved is what the approver makes of the one change that a server holds.
func approved(t *testing.T, held *approve.Held) (*approve.World, approve.Change) {
	t.Helper()
	world, err := approve.Merge(testkit.LineKey().Public(), []*approve.Held{held}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	changes, problems := world.Changes()
	if len(changes) != 1 || len(problems) > 0 {
		t.Fatalf("got %+v, %q", changes, problems)
	}
	return world, changes[0]
}

// A list of everything is no way around what a machine's account must say. One that's as it was signed stays in it.
func TestBaselineHoldsMachinesToTheSame(t *testing.T) {
	first, _ := pair(t)
	first.talk(t)
	public := httptest.NewServer(first.Public)
	defer public.Close()
	send := func(change func([]accounts.Account) []accounts.Account) (pasted int, sent string) {
		t.Helper()
		_, tables, _, err := first.store.Facts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: change(tables.Accounts), Passkeys: tables.Passkeys}}
		text := testkit.Sign(t, list).Text
		pasted = newBrowser(t, first.Server).paste(text)
		taken, err := approve.Server{Portal: testkit.Portal, Via: public.URL}.Send(t.Context(), testkit.LineKey(), []string{testkit.Sign(t, list).Text})
		if err != nil {
			t.Fatal(err)
		}
		return pasted, taken.Refused[0]
	}
	forever := accounts.Secret{Hash: strings.Repeat("a1", 32), Expires: time.Now().AddDate(50, 0, 0)}
	for name, tt := range map[string]struct {
		change func([]accounts.Account) []accounts.Account
		want   string
	}{
		"another secret, for 50 years": {func(all []accounts.Account) []accounts.Account {
			all[2].Secrets = []accounts.Secret{forever}
			return all
		}, "must end within 400 days"},
		"a longer end": {func(all []accounts.Account) []accounts.Account {
			all[2].Secrets[0].Expires = forever.Expires
			return all
		}, "must end within 400 days"},
		"a new machine that says nothing": {func(all []accounts.Account) []accounts.Account {
			more := testkit.Accounts()[2]
			more.ID, more.Username = "4", "other"
			return append(all, more)
		}, `account "4": secret`},
		"a new machine with secrets that nobody chose": {func(all []accounts.Account) []accounts.Account {
			more := *backup(func(a *accounts.Account) { a.ID, a.Username, a.LegacyWithoutDPoP = "4", "other", false }).Account
			return append(all, more)
		}, "must say legacy_without_dpop"},
		"a changed one with secrets that nobody chose": {func(all []accounts.Account) []accounts.Account {
			all[2] = *backup(func(a *accounts.Account) { a.LegacyWithoutDPoP = false }).Account
			return all
		}, "must say legacy_without_dpop"},
		"a person as a machine": {func(all []accounts.Account) []accounts.Account {
			all[1].Email, all[1].Machine = "", true
			return all
		}, `or say "anywhere"`},
	} {
		if pasted, sent := send(tt.change); pasted != http.StatusBadRequest || !strings.Contains(sent, tt.want) {
			t.Errorf("%s: %d, %q", name, pasted, sent)
		}
	}
	if pasted, sent := send(func(all []accounts.Account) []accounts.Account {
		all[1].Name = "Benjamin"
		return all
	}); pasted != http.StatusOK || sent != "" {
		t.Errorf("a machine as it was: %d, %q", pasted, sent)
	}
}

// A server that has nothing signed, or waits, can't tell what's new from what it lost. A list must be able to help it, and the approver has checked it.
func TestBaselineReachesAServerThatLostEverything(t *testing.T) {
	list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts(), Passkeys: []facts.Passkey{}}}
	c := testkit.Servers(t, 1)[0]
	empty := &site{run(t, c), c}
	if status := newBrowser(t, empty.Server).paste(testkit.Sign(t, list).Text); status != http.StatusOK {
		t.Errorf("an empty one: %d", status)
	}
	waits := start(t)
	next := testkit.MadeUp("next")
	if err := waits.store.Trust(t.Context(), next, testkit.RPID); err != nil {
		t.Fatal(err)
	}
	if known, _, wait, err := waits.store.Facts(t.Context()); wait == "" || len(known.Lines) > 0 || err != nil {
		t.Fatalf("it doesn't wait: %v", err)
	}
	if status := newBrowser(t, waits.Server).paste(testkit.Sign(t, list).Text); status != http.StatusOK {
		t.Errorf("one with a new key: %d", status)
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

// Anyone can make up a name, and that must not raise the alarm that's for a machine's.
func TestMadeUpMachineRaisesNoAlarm(t *testing.T) {
	s := start(t)
	out := logged(t)
	for _, name := range []string{"nobody", "ada", "notes"} {
		if got := s.machine(t, name, "wrong", "notes"); got.Error != "invalid_client" || got.Why != "wrong client ID or secret" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	if got := out.String(); strings.Contains(got, `"event":"machine_refused"`) || strings.Count(got, `"event":"machine_unknown"`) != 3 {
		t.Errorf("got %s", got)
	}
}

// A machine ends its own token, and nobody else can. It leaves room for another.
func TestMachineRevokesItsToken(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	c.MachineTokens = 1
	s := &site{run(t, c), c}
	s.seed(t)
	other := testkit.Accounts()[2]
	other.ID, other.Username = "4", "other"
	s.learn(t, facts.Line{Purpose: facts.SetAccount, Account: &other})
	token := s.machine(t, "backup", testkit.Secret, "notes").Access
	works := func() bool {
		_, about := s.introspect(t, "notes", testkit.Secret, token)
		return about["active"] == true
	}
	out := logged(t)
	for name, tt := range map[string]struct {
		id, secret, token string
		want              int
	}{
		"another machine":       {"other", testkit.Secret, token, http.StatusOK}, // it isn't told whose it is
		"the app that it's for": {"notes", testkit.Secret, token, http.StatusOK},
		"a wrong secret":        {"backup", "wrong", token, http.StatusUnauthorized},
		"no secret":             {"backup", "", token, http.StatusUnauthorized},
		"a person":              {"ada", testkit.Secret, token, http.StatusUnauthorized},
		"nobody":                {"nobody", testkit.Secret, token, http.StatusUnauthorized},
		"what's no token":       {"backup", testkit.Secret, "nonsense", http.StatusOK},
	} {
		if status, _ := s.post(t, "/oauth/revoke", "client_id", tt.id, "client_secret", tt.secret, "token", tt.token); status != tt.want || !works() {
			t.Errorf("%s: %d, and it works: %v", name, status, works())
		}
	}
	if refused, unknown := strings.Count(out.String(), `"event":"machine_refused"`), strings.Count(out.String(), `"event":"machine_unknown"`); refused != 2 || unknown != 1 {
		t.Errorf("%d are told, of the 2 that name the machine, and %d, of the one that names a person", refused, unknown)
	}
	if status, _ := s.post(t, "/oauth/revoke", "client_id", "backup", "client_secret", testkit.Secret, "token", token); status != http.StatusOK || works() {
		t.Errorf("by itself: %d, and it works: %v", status, works())
	}
	if s.machine(t, "backup", testkit.Secret, "notes").Access == "" {
		t.Error("one that it ended still counts")
	}
}

// Whoever replaces a secret can see whether the old one is still in use, here and by its public name.
func TestSecretSaysWhenItWasUsed(t *testing.T) {
	s := start(t)
	ada, _ := s.admin(t)
	_, second := accounts.NewSecret(time.Now().Add(time.Hour))
	second.Servers = []string{"auth.example.com"}
	_, elsewhere := accounts.NewSecret(time.Now().Add(48 * time.Hour))
	elsewhere.Servers = []string{"auth2.example.com"}
	s.use(t, backup(func(a *accounts.Account) { a.Secrets = append(a.Secrets, second, elsewhere) }))
	first := testkit.Accounts()[2].Secrets[0]
	metric := func(name string) float64 {
		t.Helper()
		w := httptest.NewRecorder()
		s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		for line := range strings.Lines(w.Body.String()) {
			if text, found := strings.CutPrefix(line, name+" "); found {
				value, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
		}
		return -1
	}
	used := func(secret accounts.Secret) float64 {
		t.Helper()
		return metric(`symbolon_machine_secret_used_timestamp_seconds{account="3",secret="` + secret.Name() + `"}`)
	}
	if used(first) != 0 || used(second) != 0 || used(elsewhere) != -1 {
		t.Errorf("before: %v, %v, %v", used(first), used(second), used(elsewhere))
	}
	if got := metric(`symbolon_machine_secret_expires_timestamp_seconds{account="3"}`); got >= float64(elsewhere.Expires.Unix()) || got < 1 {
		t.Errorf("it ends here at %v", got)
	}
	before := time.Now().Add(-time.Second)
	s.machine(t, "backup", testkit.Secret, "notes")
	s.machine(t, "backup", "wrong", "notes")
	if used(first) < float64(before.Unix()) || used(second) != 0 {
		t.Errorf("after: %v, %v", used(first), used(second))
	}
	for _, one := range ada.portal().People {
		if one.Machine && (len(one.Secrets) != 3 || one.Secrets[0].Name != first.Name() || one.Secrets[0].Used < before.UnixMilli() || one.Secrets[1].Used != 0) {
			t.Errorf("the page shows %+v", one.Secrets)
		}
	}

	s.use(t, backup(func(a *accounts.Account) { a.Name = "Renamed" }))
	if used(first) < float64(before.Unix()) {
		t.Error("a change of the account forgets it")
	}
	s.use(t, backup(func(a *accounts.Account) { a.Secrets = []accounts.Secret{elsewhere} }))
	if uses, err := s.store.SecretUses(t.Context()); err != nil || len(uses) > 0 || metric(`symbolon_machine_secret_expires_timestamp_seconds{account="3"}`) != -1 {
		t.Errorf("kept %v of one that's gone, %v", uses, err)
	}
}

// Whoever starts a server hears of each machine from before that says less than a new one must.
func TestStartNamesWeakerMachines(t *testing.T) {
	s := start(t)
	out := logged(t)
	run(t, s.config)
	if got := out.String(); !strings.Contains(got, "weaker than the default") || !strings.Contains(got, "doesn't say where the machine calls from") || !strings.Contains(got, "names no servers") || strings.Contains(got, "backup") {
		t.Errorf("got %s", got)
	}
}

// A machine that asks without end, or whoever has its secret, gets no more tokens at once than the limit, and loses none that it has.
func TestTokensOfAMachineAreLimited(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	if c.MachineTokens != 100 {
		t.Errorf("it's %d without a setting", c.MachineTokens)
	}
	c.MachineTokens = 3
	s := &site{run(t, c), c}
	s.seed(t)
	other := testkit.Accounts()[2]
	other.ID, other.Username = "4", "other"
	s.learn(t, facts.Line{Purpose: facts.SetAccount, Account: &other})
	out := logged(t)
	var wait sync.WaitGroup
	given := make(chan tokens, 8)
	for range cap(given) {
		wait.Go(func() { given <- s.machine(t, "backup", testkit.Secret, "notes") })
	}
	wait.Wait()
	close(given)
	var kept []string
	for one := range given {
		if one.Access != "" {
			kept = append(kept, one.Access)
		} else if one.Error != "access_denied" {
			t.Errorf("got %+v", one)
		}
	}
	if len(kept) != 3 || strings.Count(out.String(), `"event":"machine_refused","person":"3","reason":"too_many_tokens"`) != 5 {
		t.Errorf("%d at once, and it says %s", len(kept), out)
	}
	for _, token := range kept {
		if _, about := s.introspect(t, "notes", testkit.Secret, token); about["active"] != true {
			t.Error("an older one ended early")
		}
	}
	if s.machine(t, "other", testkit.Secret, "notes").Access == "" {
		t.Error("another machine is held up")
	}
	s.write(t, "UPDATE machine_tokens SET expires = 1 WHERE account = '3' AND rowid = (SELECT min(rowid) FROM machine_tokens WHERE account = '3')")
	if s.machine(t, "backup", testkit.Secret, "notes").Access == "" || s.machine(t, "backup", testkit.Secret, "notes").Access != "" {
		t.Error("one that expired leaves room for one more")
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
