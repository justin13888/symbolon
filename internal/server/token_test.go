package server

import (
	"encoding/base64"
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

// post sends a form as an app without a secret, and returns the status and answer.
func (s *Server) post(t *testing.T, path string, pairs ...string) (int, tokens) {
	t.Helper()
	form := url.Values{"client_id": {"phone"}}
	for i := 0; i < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	response, err := (&http.Client{Transport: s}).PostForm(testkit.Issuer+path, form)
	if err != nil {
		t.Fatal(err)
	}
	var out tokens
	_ = json.NewDecoder(response.Body).Decode(&out) // a revocation has no answer
	return response.StatusCode, out
}

// phone is how the app on a device starts a sign-in. It picks a free port each time.
var phone = []string{"client_id", "phone", "redirect_uri", "http://127.0.0.1:49152/"}

func TestAppWithoutASecret(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	code := func() string { return b.open(b.begin(phone...), session) }
	redeem := func(pairs ...string) (int, tokens) {
		return s.post(t, "/oauth/token", append([]string{
			"grant_type", "authorization_code", "redirect_uri", phone[3], "code_verifier", verifier,
		}, pairs...)...)
	}

	_, got := redeem("code", code())
	if got.Access == "" || got.Refresh == "" {
		t.Fatalf("got %+v", got)
	}
	claims := func(token string) (id fields) {
		raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		_ = json.Unmarshal(raw, &id)
		return id
	}
	id := claims(got.ID)
	if want := []any{"elsewhere", "ledger", "mail", "notes", "phone", "short", "tablet"}; !reflect.DeepEqual(id["apps"], want) || !reflect.DeepEqual(id["aud"], []any{"phone"}) {
		t.Errorf("wrong ID token: %v", id)
	}
	if _, info := s.userinfo(t, got.Access); info["sub"] != "1" || info["apps"] != nil {
		t.Errorf("whoever holds a token learns every app: %v", info)
	}
	notes := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	if told := claims(notes.ID)["apps"]; told != nil {
		t.Errorf("an app is told of the others unasked: %v", told)
	}

	// Another app's used refresh token ends that app's access only from that app, which has a secret.
	live := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", notes.Refresh)
	if status, _ := s.post(t, "/oauth/token", "grant_type", "refresh_token", "refresh_token", notes.Refresh); status != http.StatusBadRequest {
		t.Errorf("another app's used refresh token: %d", status)
	}
	for _, body := range []string{"client_id=notes&client_id=phone", "client_id=notes&CLIENT_ID=phone", "CLIENT_ID=phone&client_id=notes"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token",
			strings.NewReader(body+"&grant_type=refresh_token&refresh_token="+notes.Refresh))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if response, err := s.RoundTrip(r); err != nil || response.StatusCode == http.StatusOK {
			t.Errorf("%s: %v, %v", body, response, err)
		}
	}
	if status, _ := s.userinfo(t, live.Access); status != http.StatusOK {
		t.Error("anyone can end another app's access")
	}

	for name, pairs := range map[string][]string{
		"no verifier":           {"code", code(), "code_verifier", ""},
		"wrong verifier":        {"code", code(), "code_verifier", strings.Repeat("x", 43)},
		"another app's code":    {"code", b.open(b.begin(), session), "redirect_uri", callback},
		"another app's refresh": {"grant_type", "refresh_token", "refresh_token", s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).Refresh},
		"an app with a secret":  {"code", b.open(b.begin(), session), "redirect_uri", callback, "client_id", "notes"},
		"a machine's grant":     {"grant_type", "client_credentials", "audience", "notes"},
	} {
		if status, got := redeem(pairs...); status < http.StatusBadRequest || got.Access != "" {
			t.Errorf("%s: got %d %+v", name, status, got)
		}
	}
	for name, uri := range map[string]string{
		"another path": "http://127.0.0.1:49152/x", "another machine": "http://192.0.2.1/", "another scheme": "com.example.evil:/callback",
	} {
		if status, next, _ := b.get(authorize("client_id", "phone", "redirect_uri", uri)); status != http.StatusBadRequest || next != nil {
			t.Errorf("%s: got %d to %v", name, status, next)
		}
	}
	if status, _ := s.introspect(t, "phone", "", got.Access); status < http.StatusBadRequest {
		t.Errorf("it asked about a token without a secret: %d", status)
	}

	// It signed in before, but another program may be the one that asks now.
	_, next, _ := b.get(authorize(append(phone, "prompt", "none")...))
	if _, next, _ = b.get(testkit.Issuer + next.RequestURI()); next == nil || next.Query().Get("error") != "login_required" {
		t.Errorf("signed in without a person: %v", next)
	}

	_, again := s.post(t, "/oauth/token", "grant_type", "refresh_token", "refresh_token", got.Refresh)
	if again.Access == "" || again.Refresh == got.Refresh {
		t.Errorf("renewing: %+v", again)
	}
	if status, _ := s.post(t, "/oauth/token", "grant_type", "refresh_token", "refresh_token", got.Refresh); status != http.StatusBadRequest {
		t.Errorf("a used refresh token: %d", status)
	}
	if status, _ := s.userinfo(t, again.Access); status == http.StatusOK {
		t.Error("what a copied token gave out still works")
	}
}

// Whoever sees a code can send it as a public app, which proves nothing. The app it's for must not notice.
func TestCodeStaysWithItsApp(t *testing.T) {
	s, b, session := signedIn(t)
	code := b.open(b.begin(), session)
	others := func(when string) {
		t.Helper()
		if status, got := s.post(t, "/oauth/token", "grant_type", "authorization_code", "code", code, "redirect_uri", callback, "code_verifier", verifier); status != http.StatusBadRequest || got.Error != "invalid_grant" {
			t.Errorf("%s, a public app: %d %+v", when, status, got)
		}
		if got := s.token(t, testkit.Secret, "code", code, "client", "short"); got.Error != "invalid_grant" {
			t.Errorf("%s, an app with a secret: %+v", when, got)
		}
	}
	others("before")
	got := s.token(t, testkit.Secret, "code", code)
	if got.Access == "" {
		t.Fatalf("another app used up the code: %+v", got)
	}
	others("after")
	if status, _ := s.userinfo(t, got.Access); status != http.StatusOK {
		t.Errorf("another app ended the access token: %d", status)
	}
	if again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh); again.Access == "" {
		t.Errorf("another app ended the refresh token: %+v", again)
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="code_replayed"} 0`) {
		t.Errorf("another app raised the alarm: %v", w.Body)
	}
}

// An app on a device picks its port when it runs. Anything else about the address could lead to another program.
func TestOnlyThePortMayDiffer(t *testing.T) {
	s, b, session := signedIn(t)
	app := s.config.App("phone")
	app.PostLogoutRedirectURIs = []string{"http://127.0.0.1/", "http://[::1]:8000/bye?x=1"}
	app.RedirectURIs = append(app.RedirectURIs, app.PostLogoutRedirectURIs[1])
	hint := s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).ID
	leave := func(uri string, pairs ...string) string {
		q := url.Values{"client_id": {"phone"}, "post_logout_redirect_uri": {uri}}
		for i := 0; i < len(pairs); i += 2 {
			q.Set(pairs[i], pairs[i+1])
		}
		return testkit.Issuer + "/end_session?" + q.Encode()
	}
	for _, uri := range []string{
		"https://127.0.0.1:49152/", "http://localhost:49152/", "http://127.0.0.2:49152/", "http://[::1]:49152/", "http://[::1]/",
		"http://someone@127.0.0.1:49152/", "http://127.0.0.1@localhost:49152/", "http://127.0.0.1:49152/#x", "http://127.0.0.1:49152/?x=1",
		"http://127.0.0.1:49152/bye?x=1", "https://[::1]:8000/bye?x=1", "http://a:b@[::1]:8000/bye?x=1",
	} {
		// Not even to say that something else is wrong.
		for _, more := range [][]string{nil, {"prompt", "none"}, {"scope", ""}, {"response_type", "x"}} {
			for _, name := range []string{"redirect_uri", "REDIRECT_URI"} {
				address := authorize(append([]string{"client_id", "phone", "redirect_uri", "", name, uri}, more...)...)
				if status, next, _ := b.get(address); status != http.StatusBadRequest || next != nil {
					t.Errorf("%s as %s with %v: got %d to %v", uri, name, more, status, next)
				}
			}
		}
		if status, next, _ := b.get(leave(uri)); status != http.StatusBadRequest || next != nil {
			t.Errorf("signing out to %s: got %d to %v", uri, status, next)
		}
	}
	if _, _, body := b.get(testkit.Issuer + "/api/accounts"); !strings.Contains(body, "ada@example.com") {
		t.Error("a refused address signed someone out")
	}
	for _, uri := range []string{"http://127.0.0.1/", "http://127.0.0.1:1/", "http://127.0.0.1:65535/", "http://[::1]/bye?x=1", "http://[::1]:49152/bye?x=1"} {
		request := b.begin("client_id", "phone", "redirect_uri", uri)
		path, _, _ := strings.Cut(uri, "?")
		var out struct{ Next string }
		if status := b.post(testkit.Issuer+"/api/requests/"+request+"/cancel", fields{}, &out); status != http.StatusOK || !strings.HasPrefix(out.Next, path+"?") {
			t.Errorf("%s: cancelling: %d to %s", uri, status, out.Next)
		}
		b.open(b.begin("client_id", "phone", "redirect_uri", uri), session)
	}
	// The configuration may change while someone decides.
	request := b.begin("client_id", "phone", "redirect_uri", "http://127.0.0.1:49152/")
	app.RedirectURIs = []string{"http://localhost/"}
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/cancel", fields{}, nil); status != http.StatusNotFound {
		t.Errorf("cancelling to an address that's gone: %d", status)
	}
	if _, next, _ := b.get(leave("https://notes.example.com/", "client_id", "notes", "id_token_hint", hint)); next == nil || next.Host != "notes.example.com" {
		t.Errorf("signing out went to %v", next)
	}
	if _, next, _ := b.get(leave("http://[::1]:49152/bye?x=1", "state", "s")); next == nil || next.String() != "http://[::1]:49152/bye?state=s&x=1" {
		t.Errorf("signing out went to %v", next)
	}
}

// A token from one app works at another only if the configuration and the account both say so.
func TestAudience(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	_, got := s.post(t, "/oauth/token", "grant_type", "authorization_code", "redirect_uri", phone[3], "code_verifier", verifier,
		"code", b.open(b.begin(append(phone, "scope", "openid email")...), session))
	other := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	active := func(app, token string) bool {
		t.Helper()
		status, about := s.introspect(t, app, testkit.Secret, token)
		if about["active"] != true && !reflect.DeepEqual(about, fields{"active": false}) {
			t.Errorf("an inactive token says more: %v", about)
		}
		return status == http.StatusOK && about["active"] == true
	}

	_, about := s.introspect(t, "mail", testkit.Secret, got.Access)
	expires, _ := about["exp"].(float64)
	delete(about, "exp")
	want := fields{
		"active": true, "aud": "mail", "client_id": "phone", "iss": testkit.Issuer, "sub": "1", "username": "ada",
		"email": "ada@example.com", "groups": []any{"owner"}, "scope": "openid email",
	}
	if !reflect.DeepEqual(about, want) || expires == 0 {
		t.Errorf("got %v until %v, want %v", about, expires, want)
	}
	if active("notes", got.Access) {
		t.Error("an app that isn't an audience takes the token")
	}
	if active("mail", other.Access) {
		t.Error("a token from an app without that audience works")
	}
	if active("mail", got.Refresh) || active("mail", got.ID) || active("mail", got.Access+"x") {
		t.Error("something that's no access token works")
	}

	// Access to the phone app isn't access to mail.
	ada := testkit.Accounts()[0]
	delete(ada.Apps, "mail")
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
	if active("mail", got.Access) {
		t.Error("the token works without access to mail")
	}
	ada.Apps["mail"] = nil
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
	if !active("mail", got.Access) {
		t.Error("the token doesn't work with access to mail")
	}
	if err := s.store.EndSession(t.Context(), "1", session); err != nil {
		t.Fatal(err)
	}
	if active("mail", got.Access) {
		t.Error("the token outlives its session")
	}
}

func TestRevoking(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	revoke := func(want int, pairs ...string) {
		t.Helper()
		if got, _ := s.post(t, "/oauth/revoke", pairs...); got != want {
			t.Errorf("%v: got %d, want %d", pairs, got, want)
		}
	}
	works := func(token string) bool {
		status, _ := s.userinfo(t, token)
		return status == http.StatusOK
	}
	for _, by := range []string{"refresh", "access"} {
		got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
		token := map[string]string{"refresh": got.Refresh, "access": got.Access}[by]
		revoke(http.StatusOK, "token", token) // as the app without a secret, whose it isn't
		revoke(http.StatusOK, "token", "nonsense", "client_id", "notes", "client_secret", testkit.Secret)
		revoke(http.StatusUnauthorized, "token", token, "client_id", "notes")
		revoke(http.StatusUnauthorized, "token", token, "client_id", "notes", "client_secret", "wrong")
		revoke(http.StatusUnauthorized, "token", token, "client_id", "nobody")
		if !works(got.Access) {
			t.Fatalf("%s: ended by someone else", by)
		}
		wrong := map[string]string{"refresh": "access_token", "access": "refresh_token"}[by]
		revoke(http.StatusOK, "token", token, "token_type_hint", wrong, "client_id", "notes", "client_secret", testkit.Secret)
		if again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh); works(got.Access) || again.Access != "" {
			t.Errorf("%s: something still works", by)
		}
	}
	if _, _, body := b.get(testkit.Issuer + "/api/accounts"); !strings.Contains(body, "ada@example.com") {
		t.Error("the sign-in ended too")
	}
}
