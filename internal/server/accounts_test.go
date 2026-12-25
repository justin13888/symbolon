package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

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
