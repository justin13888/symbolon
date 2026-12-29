package server

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

func TestSignInToAnApp(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	request := b.begin()
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(request, session))
	if got.Access == "" || got.Refresh == "" {
		t.Fatalf("got %+v", got)
	}

	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(got.ID, ".")[1])
	var id fields
	if err := json.Unmarshal(raw, &id); err != nil {
		t.Fatal(err)
	}
	_, info := s.userinfo(t, got.Access)
	for name, want := range (fields{
		"sub": "1", "name": "Ada", "preferred_username": "ada", "email": "ada@example.com", "email_verified": true, "groups": []any{"editor"}, "attributes": fields{"team": "engines"},
	}) {
		if !reflect.DeepEqual(id[name], want) || !reflect.DeepEqual(info[name], want) {
			t.Errorf("%s: ID token has %v, userinfo has %v, want %v", name, id[name], info[name], want)
		}
	}
	if id["iss"] != testkit.Issuer || id["nonce"] != "nonce" || !reflect.DeepEqual(id["aud"], []any{"notes"}) {
		t.Errorf("wrong ID token: %v", id)
	}

	again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh)
	if status, _ := s.userinfo(t, again.Access); status != http.StatusOK {
		t.Errorf("refreshed token: %d", status)
	}

	// A second app visit needs no passkey, but still a choice of account.
	request = b.begin()
	if _, _, body := b.get(testkit.Issuer + "/api/requests/" + request); !strings.Contains(body, "ada@example.com") {
		t.Error("the signed-in account isn't offered")
	}
	b.open(request, session)
}

func TestTokenEndpointRefuses(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	code := func() string { return b.open(b.begin(), session) }
	good := s.token(t, testkit.Secret, "code", code())
	s.config.App("notes").LegacyWithoutPKCE = true

	for name, tt := range map[string]struct {
		secret string
		pairs  []string
	}{
		"wrong secret":           {"wrong", []string{"code", code()}},
		"wrong verifier":         {testkit.Secret, []string{"code", code(), "code_verifier", strings.Repeat("x", 43)}},
		"wrong redirect URI":     {testkit.Secret, []string{"code", code(), "redirect_uri", "https://notes.example.com/other"}},
		"another app's code":     {testkit.Secret, []string{"code", code(), "client", "short"}},
		"verifier, no challenge": {testkit.Secret, []string{"code", b.open(b.begin("code_challenge", "", "code_challenge_method", ""), session)}},
		"a secret in two places": {testkit.Secret, []string{"code", code(), "client_secret", testkit.Secret}},
		"made-up code":           {testkit.Secret, []string{"code", "x"}},
		"refresh, wrong secret":  {"wrong", []string{"grant_type", "refresh_token", "refresh_token", good.Refresh}},
		"refresh, another app":   {testkit.Secret, []string{"grant_type", "refresh_token", "refresh_token", good.Refresh, "client", "short"}},
		"refresh, access token":  {testkit.Secret, []string{"grant_type", "refresh_token", "refresh_token", good.Access}},
		"refresh, more scopes":   {testkit.Secret, []string{"grant_type", "refresh_token", "refresh_token", good.Refresh, "scope", "openid admin"}},
		"password":               {testkit.Secret, []string{"grant_type", "password", "username", "ada", "password", "x"}},
		"client credentials":     {testkit.Secret, []string{"grant_type", "client_credentials"}},
		"token exchange":         {testkit.Secret, []string{"grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token", good.Access}},
		"JWT bearer":             {testkit.Secret, []string{"grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion", good.ID}},
		"a client assertion":     {testkit.Secret, []string{"code", code(), "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", good.ID}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := s.token(t, tt.secret, tt.pairs...); got.Error == "" || got.Access != "" || got.ID != "" {
				t.Errorf("got %+v", got)
			}
		})
	}
	if got := s.token(t, testkit.Secret, "code", code(), "code_verifier", ""); got.Error != "invalid_grant" {
		t.Errorf("no verifier: got %+v", got)
	}
	if status, _ := s.userinfo(t, good.Access); status != http.StatusOK {
		t.Errorf("the good token stopped working: %d", status)
	}
}

func TestReplayedCodeEndsItsTokens(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	code := b.open(b.begin(), session)
	got := s.token(t, testkit.Secret, "code", code)
	if again := s.token(t, testkit.Secret, "code", code); again.Error != "invalid_grant" {
		t.Errorf("got %+v", again)
	}
	if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
		t.Error("the first tokens still work")
	}
}

// Both the app and a thief hold a used token's successor, or could, so neither keeps access.
func TestRefreshTokenWorksOnce(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	refresh := func(secret, token string, pairs ...string) tokens {
		return s.token(t, secret, append([]string{"grant_type", "refresh_token", "refresh_token", token}, pairs...)...)
	}
	first := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	other := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	second := refresh(testkit.Secret, first.Refresh)
	// The answer says what the token really carries, whatever the app asks for.
	third := refresh(testkit.Secret, second.Refresh, "scope", "openid")
	if !strings.Contains(third.Scope, "email") {
		t.Errorf("claims to carry only %q", third.Scope)
	}
	if third.Refresh == "" || second.Refresh == first.Refresh || third.Refresh == second.Refresh {
		t.Fatalf("not replaced: %+v", third)
	}
	if got := refresh("wrong", first.Refresh); got.Error != "invalid_client" {
		t.Errorf("without the app's secret: %+v", got)
	}
	if status, _ := s.userinfo(t, third.Access); status != http.StatusOK {
		t.Errorf("someone without the app's secret ended its access: %d", status)
	}
	if got := refresh(testkit.Secret, first.Refresh); got.Error != "invalid_grant" {
		t.Errorf("a used token: %+v", got)
	}
	if got := refresh(testkit.Secret, third.Refresh); got.Error != "invalid_grant" {
		t.Errorf("the latest token still works: %+v", got)
	}
	if status, _ := s.userinfo(t, third.Access); status == http.StatusOK {
		t.Error("the access token still works")
	}
	if got := refresh(testkit.Secret, other.Refresh); got.Access == "" {
		t.Errorf("another sign-in ended too: %+v", got)
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="refresh_reused"} 1`) {
		t.Errorf("not counted: %v", w.Body)
	}
}

func TestAuthorizeRefuses(t *testing.T) {
	s := start(t)
	for name, tt := range map[string]struct {
		pairs []string
		error string // sent back to the app, or empty if the app can't be trusted with an answer
	}{
		"unknown app":                    {[]string{"client_id", "nope"}, ""},
		"another redirect URI":           {[]string{"redirect_uri", "https://evil.example.com/"}, ""},
		"redirect URI on another port":   {[]string{"redirect_uri", "https://notes.example.com:8443/callback"}, ""},
		"redirect URI suffix":            {[]string{"redirect_uri", callback + "/../x"}, ""},
		"no PKCE":                        {[]string{"code_challenge", "", "code_challenge_method", ""}, "invalid_request"},
		"plain PKCE":                     {[]string{"code_challenge_method", "plain"}, "invalid_request"},
		"plain PKCE where none is asked": {[]string{"code_challenge_method", "plain", "client_id", "short", "redirect_uri", "https://short.example.com/callback"}, "invalid_request"},
		"implicit flow":                  {[]string{"response_type", "id_token"}, "unauthorized_client"},
		"hybrid flow":                    {[]string{"response_type", "code id_token"}, "unauthorized_client"},
		"no response type":               {[]string{"response_type", ""}, "invalid_request"},
		"an unknown response type":       {[]string{"response_type", "x"}, "unauthorized_client"},
		"no scope":                       {[]string{"scope", ""}, "invalid_request"},
		"no openid scope":                {[]string{"scope", "email"}, "invalid_scope"},
		"form_post":                      {[]string{"response_mode", "form_post"}, "invalid_request"},
		"request object":                 {[]string{"request", "eyJhbGciOiJub25lIn0.e30."}, "request_not_supported"},
		"silent, nobody signed":          {[]string{"prompt", "none"}, "login_required"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrowser(t, s.Server)
			status, next, _ := b.get(authorize(tt.pairs...))
			if next != nil && next.Path == "/login" {
				status, next, _ = b.get(next.String())
			}
			if tt.error == "" {
				if status != http.StatusBadRequest || next != nil {
					t.Errorf("got %d to %v", status, next)
				}
				return
			}
			if next == nil || !strings.HasSuffix(next.Path, "/callback") {
				t.Fatalf("got %d to %v, want %s", status, next, tt.error)
			}
			// Flows that answer in the fragment get their errors there too.
			fragment, _ := url.ParseQuery(next.Fragment)
			if fragment.Get("error") == "" && (next.Query().Get("iss") != testkit.Issuer || next.Query().Get("state") != "state") {
				t.Errorf("the error doesn't say whose it is: %v", next)
			}
			if got := next.Query().Get("error") + fragment.Get("error"); got != tt.error {
				t.Errorf("got %q, want %q", got, tt.error)
			}
		})
	}
}

func TestCancel(t *testing.T) {
	s, b, session := signedIn(t)
	cancel := func(b *browser, request string) (int, *url.URL) {
		var out struct{ Next string }
		status := b.post(testkit.Issuer+"/api/requests/"+request+"/cancel", nil, &out)
		next, _ := url.Parse(out.Next)
		return status, next
	}
	for app, address := range map[string]string{"notes": authorize(), "ledger": s.push(t, nil)} {
		request := b.enter(address)
		if status, next := cancel(newBrowser(t, s.Server), request); status == http.StatusOK || next.Host != "" {
			t.Errorf("%s: another browser: %d to %v", app, status, next)
		}
		status, next := cancel(b, request)
		if q := next.Query(); status != http.StatusOK || next.Host != app+".example.com" || q.Get("error") != "access_denied" ||
			q.Get("state") != "state" || q.Get("iss") != testkit.Issuer || q.Has("code") {
			t.Errorf("%s: %d to %v", app, status, next)
		}
		if status, _ := cancel(b, request); status == http.StatusOK {
			t.Errorf("%s: cancelled twice", app)
		}
		if status := b.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status == http.StatusOK {
			t.Errorf("%s: continued after all", app)
		}
		if app == "ledger" {
			if status, next, _ := b.get(address); status != http.StatusBadRequest {
				t.Errorf("the pushed request opens again: %d to %v", status, next)
			}
		}
	}
	request := b.begin()
	b.open(request, session)
	if status, _ := cancel(b, request); status == http.StatusOK {
		t.Error("cancelled after signing in")
	}
	request = b.begin()
	s.config.App("notes").RedirectURIs = []string{"https://new.example.com/"}
	if status, next := cancel(b, request); status == http.StatusOK || next.Host != "" {
		t.Errorf("an address that's no longer the app's: %d to %v", status, next)
	}
}

func TestRequestStaysInItsBrowser(t *testing.T) {
	s := start(t)
	victim, key := s.member(t, "ada@example.com")
	_, session := victim.signIn(testkit.Issuer, key)
	attacker := newBrowser(t, s.Server)
	request := attacker.begin()

	if status, _, _ := victim.get(testkit.Issuer + "/api/requests/" + request); status != http.StatusBadRequest {
		t.Errorf("the victim's browser opened the attacker's request: %d", status)
	}
	if status := victim.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status == http.StatusOK {
		t.Error("the victim could finish the attacker's request")
	}
	mine := victim.begin()
	if status := attacker.post(testkit.Issuer+"/api/requests/"+mine+"/continue", fields{"session": session}, nil); status == http.StatusOK {
		t.Error("the attacker could use the victim's session")
	}
	victim.post(testkit.Issuer+"/api/requests/"+mine+"/continue", fields{"session": session}, nil)
	if status, next, _ := attacker.get(testkit.Issuer + "/authorize/callback?id=" + mine); status != http.StatusBadRequest || next != nil {
		t.Errorf("the attacker collected the victim's code: %d %v", status, next)
	}
}

func TestAccessAndAge(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	_, session := ada.signIn(testkit.Issuer, key)
	ben, benKey := s.member(t, "ben@example.com")
	_, benSession := ben.signIn(testkit.Issuer, benKey)

	refused := func(t *testing.T, b *browser, session string, want int, pairs ...string) {
		t.Helper()
		status := b.post(testkit.Issuer+"/api/requests/"+b.begin(pairs...)+"/continue", fields{"session": session}, nil)
		if status != want {
			t.Errorf("got %d, want %d", status, want)
		}
	}
	t.Run("no access to the app", func(t *testing.T) { refused(t, ben, benSession, http.StatusForbidden) })
	time.Sleep(5 * time.Millisecond)
	t.Run("prompt=login", func(t *testing.T) { refused(t, ada, session, http.StatusConflict, "prompt", "login") })
	t.Run("max_age=0", func(t *testing.T) { refused(t, ada, session, http.StatusConflict, "max_age", "0") })
	t.Run("the app's own shorter session", func(t *testing.T) {
		refused(t, ada, session, http.StatusConflict, "client_id", "short", "redirect_uri", "https://short.example.com/callback")
	})
	t.Run("silent before it was ever opened", func(t *testing.T) {
		_, next, _ := ada.get(testkit.Issuer + "/login?request=" + ada.begin("prompt", "none"))
		if next == nil || next.Query().Get("error") != "login_required" {
			t.Errorf("got %v", next)
		}
	})
	t.Run("silent afterwards", func(t *testing.T) {
		ada.open(ada.begin(), session)
		_, next, _ := ada.get(testkit.Issuer + "/login?request=" + ada.begin("prompt", "none"))
		if next == nil || next.Path != "/authorize/callback" {
			t.Errorf("got %v", next)
		}
	})
	t.Run("silent for more than was shown", func(t *testing.T) {
		b, session := newBrowser(t, s.Server), ""
		if _, session = b.signIn(testkit.Issuer, key); session == "" {
			t.Fatal("no session")
		}
		silent := func(scope string) string {
			_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none", "scope", scope))
			if next.Path == "/authorize/callback" {
				_, next, _ = b.get(testkit.Issuer + next.RequestURI())
			}
			if next.Query().Has("code") {
				return "a code"
			}
			return next.Query().Get("error")
		}
		for _, step := range []struct{ shown, asked, want string }{
			{"openid", "openid", "a code"},
			{"", "openid phone address anything", "a code"}, // which tell nothing
			{"", "openid email", "login_required"},
			{"", "openid profile", "login_required"},
			{"", "openid offline_access", "login_required"},
			{"openid email", "email openid", "a code"},
			{"", "openid profile email", "login_required"},
			{"openid profile", "openid profile email", "a code"}, // one page showed the one, and another the other
			{"", "openid profile email offline_access", "login_required"},
			{"openid profile email offline_access", "openid profile email offline_access", "a code"},
		} {
			if step.shown != "" {
				b.open(b.begin("scope", step.shown), session)
			}
			if got := silent(step.asked); got != step.want {
				t.Errorf("%q: got %q, want %q", step.asked, got, step.want)
			}
		}
	})
	t.Run("silent for what another app's page showed", func(t *testing.T) {
		b := newBrowser(t, s.Server)
		_, session := b.signIn(testkit.Issuer, key)
		b.open(b.begin("scope", "openid"), session)
		b.open(b.begin(phone...), session) // which shows the email
		_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none", "scope", "openid email"))
		if next.Query().Get("error") != "login_required" {
			t.Errorf("the app got the email without a page that showed it: %v", next)
		}
	})
	t.Run("silent for more, with someone else signed in", func(t *testing.T) {
		account := testkit.Accounts()[1]
		account.Apps = map[string][]string{"notes": nil}
		s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &account})
		b := newBrowser(t, s.Server)
		_, other := b.signIn(testkit.Issuer, benKey)
		b.open(b.begin(), other)
		time.Sleep(2 * time.Millisecond)
		_, session := b.signIn(testkit.Issuer, key)
		b.open(b.begin("scope", "openid"), session)
		_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none"))
		if next.Query().Get("error") != "login_required" {
			t.Errorf("the app got another person without a page: %v", next)
		}
	})
	t.Run("a huge max_age", func(t *testing.T) { ada.open(ada.begin("max_age", "18446744073709551615"), session) })
}

// opening is a sign-in, and the scopes that notes then asked for with a page. Without any, it opened phone instead.
type opening struct {
	key    *testkit.Passkey
	scopes string
}

// silent makes the sign-ins in a new browser, oldest first, and returns whom notes then hears of without a page, or its error. before gets
// each one's session and code first.
func (s *site) silent(t *testing.T, signIns []opening, asked string, before func(sessions, codes []string)) string {
	t.Helper()
	b := newBrowser(t, s.Server)
	var sessions, codes []string
	for _, in := range signIns {
		status, session := b.signIn(testkit.Issuer, in.key)
		if status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		asks := phone
		if in.scopes != "" {
			asks = []string{"scope", in.scopes}
		}
		sessions, codes = append(sessions, session), append(codes, b.open(b.begin(asks...), session))
	}
	before(sessions, codes)
	_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none", "scope", asked))
	if next.Path == "/authorize/callback" {
		_, next, _ = b.get(testkit.Issuer + next.RequestURI())
	}
	if !next.Query().Has("code") {
		return next.Query().Get("error")
	}
	_, _, claims := s.tell(t, next.Query().Get("code"))
	return claims["sub"].(string)
}

// adaAndBen starts a server where both may use notes and phone.
func adaAndBen(t *testing.T) (s *site, ada, ben *testkit.Passkey) {
	t.Helper()
	s = start(t)
	_, ada = s.member(t, "ada@example.com")
	_, ben = s.member(t, "ben@example.com")
	account := testkit.Accounts()[1]
	account.Apps = map[string][]string{"notes": nil, "phone": nil}
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &account})
	return s, ada, ben
}

// The newest sign-in that opened the app says whom it may hear of without a page. That person's older ones may answer too, but nobody else's.
func TestSilentGoesBackForOnePerson(t *testing.T) {
	s, adaKey, benKey := adaAndBen(t)
	const page = "login_required"
	// older is one sign-in that was shown the email, and then n that weren't.
	older := func(n int) []opening {
		return append([]opening{{adaKey, "openid email"}}, slices.Repeat([]opening{{adaKey, "openid"}}, n)...)
	}
	for name, tt := range map[string]struct {
		signIns []opening
		want    string
	}{
		"an older one covers it":          {older(1), "1"},
		"one between opened another app":  {[]opening{{adaKey, "openid email"}, {adaKey, ""}, {adaKey, "openid"}}, "1"},
		"someone else opened another app": {[]opening{{adaKey, "openid email"}, {benKey, ""}}, "1"},
		"someone else's is between":       {[]opening{{adaKey, "openid email"}, {benKey, "openid email"}, {adaKey, "openid"}}, "1"},
		"only someone else's covers it":   {[]opening{{benKey, "openid email"}, {adaKey, "openid"}}, page},
		"someone else's, behind two":      {[]opening{{benKey, "openid email"}, {adaKey, "openid"}, {adaKey, "openid"}}, page},
		"the last that's looked at":       {older(4), "1"},
		"too many before it":              {older(5), page},
		"many that opened another app":    {append(older(0), slices.Repeat([]opening{{adaKey, ""}}, 6)...), "1"},
		"many of someone else's":          {append(append(older(0), slices.Repeat([]opening{{benKey, "openid email"}}, 6)...), opening{adaKey, "openid"}), "1"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := s.silent(t, tt.signIns, "openid email", func(_, _ []string) {}); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("two cover it only together", func(t *testing.T) {
		if got := s.silent(t, []opening{{adaKey, "openid email"}, {adaKey, "openid profile"}}, "openid profile email", func(_, _ []string) {}); got != page {
			t.Errorf("got %q, want %q", got, page)
		}
	})
	t.Run("the newest one's person lost the app", func(t *testing.T) {
		ada := testkit.Accounts()[0]
		ada.Apps = map[string][]string{"short": nil}
		lose := func(_, _ []string) { s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada}) }
		if got := s.silent(t, []opening{{benKey, "openid email"}, {adaKey, "openid email"}, {adaKey, "openid email"}}, "openid email", lose); got != page {
			t.Errorf("got %q, want %q", got, page)
		}
		w := httptest.NewRecorder()
		if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="app_refused"} 1`+"\n") {
			t.Errorf("one request must count as one refusal: %s", w.Body)
		}
	})
}

// Many apps revoke their token when someone signs out of them. That mustn't make the app the next person's.
func TestSilentAfterTheAppLostItsToken(t *testing.T) {
	s, adaKey, benKey := adaAndBen(t)
	revoke := func(token func(tokens) string) func(*testing.T, string) {
		return func(t *testing.T, code string) {
			got := s.token(t, testkit.Secret, "code", code)
			if status, _ := s.post(t, "/oauth/revoke", "client_id", "notes", "client_secret", testkit.Secret, "token", token(got)); status != http.StatusOK {
				t.Fatalf("revoking: %d", status)
			}
			if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
				t.Fatal("the token still works")
			}
		}
	}
	for how, lose := range map[string]func(*testing.T, string){
		"its access token is revoked":  revoke(func(got tokens) string { return got.Access }),
		"its refresh token is revoked": revoke(func(got tokens) string { return got.Refresh }),
		"its code is replayed": func(t *testing.T, code string) {
			got := s.token(t, testkit.Secret, "code", code)
			if again := s.token(t, testkit.Secret, "code", code); again.Error != "invalid_grant" {
				t.Fatalf("the code again: %+v", again)
			}
			if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
				t.Fatal("the token still works")
			}
		},
		"its refresh token is used twice": func(t *testing.T, code string) {
			first := s.token(t, testkit.Secret, "code", code)
			refresh := func() tokens {
				return s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
			}
			second := refresh()
			if status, _ := s.userinfo(t, second.Access); status != http.StatusOK {
				t.Fatalf("the new token: %d", status)
			}
			if again := refresh(); again.Error != "invalid_grant" {
				t.Fatalf("the refresh token again: %+v", again)
			}
			if status, _ := s.userinfo(t, second.Access); status == http.StatusOK {
				t.Fatal("the new token still works")
			}
		},
	} {
		for name, tt := range map[string]struct {
			older []opening
			want  string
		}{
			"someone else is next":           {[]opening{{benKey, "openid offline_access"}}, "login_required"},
			"the same person's is behind it": {[]opening{{adaKey, "openid offline_access"}, {benKey, "openid offline_access"}}, "1"},
		} {
			t.Run(how+", "+name, func(t *testing.T) {
				got := s.silent(t, append(tt.older, opening{adaKey, "openid offline_access"}), "openid", func(_, codes []string) { lose(t, codes[len(codes)-1]) })
				if got != tt.want {
					t.Errorf("got %q, want %q", got, tt.want)
				}
			})
		}
	}
}

// Openings whose code the app never exchanges can't end the access that it uses. Those that it does exchange can, a hundred later, and it's told
// so as of any other end.
func TestOpenedTooOften(t *testing.T) {
	s, adaKey, benKey := adaAndBen(t)
	b := newBrowser(t, s.Server)
	_, session := b.signIn(testkit.Issuer, benKey)
	b.open(b.begin(), session)
	time.Sleep(2 * time.Millisecond)
	_, session = b.signIn(testkit.Issuer, adaKey)
	// A scope counts once, however often the app names it.
	answer, _, _ := s.tell(t, b.open(b.begin("scope", strings.Repeat("openid email offline_access ", 100)), session))
	if answer["scope"] != "openid email offline_access" {
		t.Errorf("the scopes are %q", answer["scope"])
	}
	silent := func(scope string) url.Values {
		_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none", "scope", scope))
		if next.Path == "/authorize/callback" {
			_, next, _ = b.get(testkit.Issuer + next.RequestURI())
		}
		return next.Query()
	}
	refresh := answer["refresh_token"].(string)
	renew := func() tokens {
		return s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", refresh)
	}
	for range 101 { // as when another site keeps sending the browser here
		silent("openid")
	}
	oldest := renew()
	if refresh = oldest.Refresh; refresh == "" {
		t.Fatalf("openings that the app never used ended its access: %+v", oldest)
	}
	for range 100 {
		if got := s.token(t, testkit.Secret, "code", silent("openid").Get("code")); got.Access == "" {
			t.Fatalf("a new code gets %+v", got)
		}
	}
	last := silent("openid").Get("code")
	if status, _ := s.userinfo(t, oldest.Access); status != http.StatusUnauthorized {
		t.Errorf("the oldest access token gets %d", status)
	}
	if got := renew(); got.Error != "invalid_grant" {
		t.Errorf("the oldest refresh token gets %+v", got)
	}
	if got := s.token(t, testkit.Secret, "code", last); got.Access == "" {
		t.Errorf("the newest code gets %+v", got)
	}
	if got := silent("openid email").Get("error"); got != "login_required" { // and not Ben, whose page showed it
		t.Errorf("for what only the oldest was shown: %q", got)
	}
}

// A fault mustn't let someone else answer, nor pass for a missing sign-in in the log.
func TestSilentWhenTheDatabaseFails(t *testing.T) {
	for name, tt := range map[string]struct {
		breaks string // for the session %[1]s
		older  bool   // whether Ada has an older sign-in, behind Ben's
		want   string
		logged bool
	}{
		"looking at the newest": {
			"ALTER TABLE visits RENAME TO away; CREATE VIEW visits AS SELECT * FROM away WHERE CASE WHEN session = '%[1]s' THEN json(session) ELSE 1 END",
			false, "login_required", true,
		},
		"answering with the newest": {"CREATE TRIGGER no BEFORE INSERT ON grants WHEN NEW.session = '%[1]s' BEGIN SELECT raise(ABORT, 'no'); END", false, "login_required", true},
		// As if the session ended between the look and the answer: nothing is there to update.
		"the newest ends meanwhile":               {"CREATE TRIGGER no BEFORE UPDATE ON sessions WHEN OLD.id = '%[1]s' BEGIN SELECT raise(IGNORE); END", false, "login_required", false},
		"the newest ends meanwhile, with another": {"CREATE TRIGGER no BEFORE UPDATE ON sessions WHEN OLD.id = '%[1]s' BEGIN SELECT raise(IGNORE); END", true, "1", false},
	} {
		t.Run(name, func(t *testing.T) {
			s, adaKey, benKey := adaAndBen(t)
			out := logged(t)
			signIns := []opening{{benKey, "openid"}, {adaKey, "openid"}}
			if tt.older {
				signIns = append([]opening{{adaKey, "openid"}}, signIns...)
			}
			got := s.silent(t, signIns, "openid", func(sessions, _ []string) { s.write(t, fmt.Sprintf(tt.breaks, sessions[len(sessions)-1])) })
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if strings.Contains(out.String(), `"msg":"silent sign-in"`) != tt.logged {
				t.Errorf("logged: %s", out)
			}
		})
	}
}

// A sign-in may get too old after it was chosen and before it answers. That's no fault, but it mustn't answer.
func TestSilentWhenTheSignInGetsTooOld(t *testing.T) {
	// SQLite calls this whenever one of two tables is read. Silent looks at the age, reads visits, reads accounts, and looks again. If time
	// passes any earlier, the first look turns the sign-in down, and accounts isn't read. A name works once per process.
	var s *site
	passed, chosen, reads := false, false, "reads_"+rand.Text()
	sqlite.MustRegisterScalarFunction(reads, 1, func(_ *sqlite.FunctionContext, table []driver.Value) (driver.Value, error) {
		if table[0] == "visits" {
			s.config.App("notes").Session, passed = 1, true // as if time had passed
		} else {
			chosen = passed
		}
		return int64(1), nil
	})
	s = start(t)
	ada, key := s.member(t, "ada@example.com")
	_, session := ada.signIn(testkit.Issuer, key)
	ada.open(ada.begin(), session)
	for _, table := range []string{"visits", "accounts"} {
		s.write(t, fmt.Sprintf("ALTER TABLE %[1]s RENAME TO real_%[1]s; CREATE VIEW %[1]s AS SELECT * FROM real_%[1]s WHERE %[2]s('%[1]s')", table, reads))
	}
	out := logged(t)
	_, next, _ := ada.get(testkit.Issuer + "/login?request=" + ada.begin("prompt", "none"))
	if !chosen {
		t.Error("no time passed between the two looks, so this tested nothing")
	}
	if next.Query().Get("error") != "login_required" {
		t.Errorf("it answered: %v", next)
	}
	if strings.Contains(out.String(), `"msg":"silent sign-in"`) {
		t.Errorf("logged: %s", out)
	}
}

func TestAgeIsCheckedWhenAnswered(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	_, old := ada.signIn(testkit.Issuer, key)
	request := ada.begin("max_age", "1")
	time.Sleep(1100 * time.Millisecond)
	if status := ada.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": old}, nil); status != http.StatusConflict {
		t.Errorf("a sign-in that got too old: %d", status)
	}
	// Its own prompt counts for longer, so that the person has time to continue. Another's counts for as long as the app allows.
	_, other := ada.signIn(testkit.Issuer, key)
	ada.open(ada.begin("max_age", "60"), other)
	fresh := ada.signInFor(request, key)
	time.Sleep(1100 * time.Millisecond)
	if status := ada.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": other}, nil); status != http.StatusConflict {
		t.Errorf("a sign-in since the request began that got too old: %d", status)
	}
	ada.open(request, fresh)
}

// Someone leaves a request waiting in an admin's open browser, and the admin then uses a passkey for something else. That
// mustn't answer an app that wants a fresh one.
func TestAnotherSignInIsNotFresh(t *testing.T) {
	for _, wants := range [][]string{{"max_age", "0"}, {"prompt", "login"}, {"prompt", "login", "max_age", "3600"}} {
		t.Run(strings.Join(wants, " "), func(t *testing.T) {
			s := start(t)
			ada, key := s.member(t, "ada@example.com")
			waiting := ada.begin(wants...)
			time.Sleep(5 * time.Millisecond)
			_, session := ada.signIn(testkit.Issuer, key)
			ada.open(ada.begin(), session)
			ada.signIn(testkit.Portal, key)
			if _, _, body := ada.get(testkit.Issuer + "/api/requests/" + waiting); strings.Contains(body, "ada@example.com") {
				t.Error("the waiting page offers the account")
			}
			if status := ada.post(testkit.Issuer+"/api/requests/"+waiting+"/continue", fields{"session": session}, nil); status != http.StatusConflict {
				t.Errorf("the waiting request was answered without a passkey: %d", status)
			}
		})
	}
}

// Whoever answers a prompt and leaves without pressing Continue mustn't leave that to the next person at the browser.
func TestOwnPromptGoesStale(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	for _, tt := range []struct {
		age    time.Duration
		maxAge string
		want   int
	}{
		{110 * time.Second, "0", http.StatusOK},
		{2 * time.Minute, "0", http.StatusConflict},
		{2 * time.Minute, "3600", http.StatusOK}, // any sign-in this young will do
		{-time.Minute, "0", http.StatusConflict}, // the clock was wrong, so its age is unknown
	} {
		request := ada.begin("max_age", tt.maxAge)
		session := ada.signInFor(request, key)
		if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET created = ? WHERE id = ?", time.Now().Add(-tt.age).UnixMilli(), session); err != nil {
			t.Fatal(err)
		}
		if status := ada.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status != tt.want {
			t.Errorf("%s old with max_age=%s: got %d, want %d", tt.age, tt.maxAge, status, tt.want)
		}
		if tt.want != http.StatusOK { // another prompt helps
			ada.open(request, ada.signInFor(request, key))
		}
	}
}

// Only the answer to a request's own prompt is fresh for it, once, in its own browser.
func TestFreshSignInIsForOneRequest(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	first, second := ada.begin("max_age", "0"), ada.begin("prompt", "login")
	proceed := func(request, session string) int {
		return ada.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil)
	}
	ask := func() fields {
		var p prompt
		if status := ada.post(testkit.Issuer+"/api/requests/"+first+"/ask", nil, &p); status != http.StatusOK {
			t.Fatalf("asking: %d", status)
		}
		return fields{"id": p.ID, "answer": json.RawMessage(key.Answer(t, testkit.Issuer, p.Options))}
	}
	// An answer can't be passed off as one to another prompt.
	for name, request := range map[string]string{"another request's": second, "no request's": ""} {
		answer := ask()
		answer["request"] = request
		if status := ada.post(testkit.Issuer+"/api/sign-in", answer, nil); status != http.StatusForbidden {
			t.Errorf("as %s: %d", name, status)
		}
	}
	plain := ada.prove(testkit.Issuer, "", "", key)
	plain["request"] = first
	if status := ada.post(testkit.Issuer+"/api/sign-in", plain, nil); status != http.StatusForbidden {
		t.Errorf("a prompt for no request: %d", status)
	}
	if status := newBrowser(t, s.Server).post(testkit.Issuer+"/api/requests/"+first+"/ask", nil, nil); status != http.StatusBadRequest {
		t.Errorf("a prompt in another browser: %d", status)
	}

	ask() // a prompt that's cancelled keeps nobody from the next
	session := ada.signInFor(first, key)
	if status := proceed(second, session); status != http.StatusConflict {
		t.Errorf("the other waiting request: %d", status)
	}
	// Signing in to the other one in between renews the browser's cookie, and a reload still finds the account.
	other := ada.signInFor(second, key)
	if _, _, body := ada.get(testkit.Issuer + "/api/requests/" + first); strings.Count(body, `"session"`) != 1 || !strings.Contains(body, session) {
		t.Errorf("after a reload: %s", body)
	}
	ada.open(first, session)
	ada.open(second, other)
	if status := proceed(first, session); status != http.StatusConflict {
		t.Errorf("the same request again: %d", status)
	}
	if status := ada.post(testkit.Issuer+"/api/requests/"+first+"/ask", nil, nil); status != http.StatusConflict {
		t.Errorf("a prompt for a finished request: %d", status)
	}
	if status := proceed(ada.begin("max_age", "0"), session); status != http.StatusConflict {
		t.Errorf("a later request: %d", status)
	}
	ada.open(ada.begin(), session) // an app that asks for nothing fresh takes it
}

func TestFinishedRequest(t *testing.T) {
	s := start(t)
	ada, key := s.member(t, "ada@example.com")
	_, session := ada.signIn(testkit.Issuer, key)
	request := ada.begin()
	ada.open(request, session)
	if status, next, _ := ada.get(testkit.Issuer + "/api/requests/" + request); status != http.StatusConflict || next != nil {
		t.Errorf("going back: %d %v", status, next)
	}
}

func TestOversizedRequestIsRefused(t *testing.T) {
	b := newBrowser(t, start(t).Server)
	_, next, _ := b.get(authorize("state", strings.Repeat("<", 8<<10)))
	if next == nil || next.Query().Get("error") != "invalid_request" {
		t.Errorf("got %.200v", next)
	}
}

// A visit sets the cookie once. Each sign-in replaces it, so it outlasts the session.
func TestBrowserCookie(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.client.Jar, _ = cookiejar.New(nil)
	address, _ := url.Parse(testkit.Issuer)
	current := func() string { return b.client.Jar.Cookies(address)[0].Value }
	b.visit(testkit.Issuer + "/")
	first := current()
	response, err := b.client.Get(testkit.Issuer + "/")
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Cookies()) != 0 || current() != first {
		t.Error("a second visit set the cookie again")
	}
	if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusOK || current() == first {
		t.Errorf("a sign-in (%d) kept the cookie", status)
	}
}

// An app drops its session on invalid_grant, so a fault here must not look like one. Nor is the app told what broke.
func TestFaultIsNotAnEndedSession(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	code, waiting := b.open(b.begin(), session), b.begin()
	_ = s.store.Close()
	if again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh); again.Error != "server_error" {
		t.Errorf("renewing: %+v", again)
	}
	if status, told := s.post(t, "/oauth/revoke", "client_id", "backup", "client_secret", testkit.Secret, "token", "x"); status < http.StatusInternalServerError || told.Error != "server_error" {
		t.Errorf("a machine revoking: %d %+v", status, told)
	}
	if again := s.token(t, testkit.Secret, "code", code); again.Error != "server_error" {
		t.Errorf("using a code: %+v", again)
	}
	if status, claims := s.userinfo(t, got.Access); status != http.StatusInternalServerError || claims["error"] != "server_error" {
		t.Errorf("userinfo: %d %v", status, claims)
	}
	for path, want := range map[string]int{
		strings.TrimPrefix(authorize(), testkit.Issuer): http.StatusSeeOther, "/authorize/callback?id=" + waiting: http.StatusInternalServerError,
		"/api/requests/" + waiting: http.StatusInternalServerError,
	} {
		status, next, body := b.get(testkit.Issuer + path)
		if status != want || strings.Contains(body, "sql") || strings.Contains(body, "database") || (next != nil && (next.Query().Get("error") != "server_error" || next.Query().Has("error_description"))) {
			t.Errorf("%s: %d to %v: %s", path, status, next, body)
		}
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="internal_error"} 7`) {
		t.Errorf("not counted: %v", w.Body)
	}
}

// A renewal that fails halfway changes nothing, so the app's next try isn't taken for a thief's.
func TestFailedRenewalCanBeRepeated(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	renew := func() tokens {
		return s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh)
	}
	for _, step := range []struct{ breaks, mends string }{
		{"ALTER TABLE tokens RENAME TO away", "ALTER TABLE away RENAME TO tokens"},
		{"CREATE TRIGGER no BEFORE UPDATE ON grants BEGIN SELECT raise(ABORT, 'no'); END", "DROP TRIGGER no"},
	} {
		if _, err := db.ExecContext(t.Context(), step.breaks); err != nil {
			t.Fatal(err)
		}
		if again := renew(); again.Error != "server_error" {
			t.Errorf("after %q: %+v", step.breaks, again)
		}
		if _, err := db.ExecContext(t.Context(), step.mends); err != nil {
			t.Fatal(err)
		}
	}
	if again := renew(); again.Access == "" || again.Refresh == "" || again.ID == "" {
		t.Errorf("got %+v", again)
	}
}

// Many renewals at once are a reuse, not a fault.
func TestRenewingAtOnce(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	for range 10 {
		got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
		var wait sync.WaitGroup
		var renewed atomic.Int32
		for range 8 {
			wait.Go(func() {
				again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh)
				if again.Access != "" {
					renewed.Add(1)
				} else if again.Error != "invalid_grant" {
					t.Errorf("got %+v", again)
				}
			})
		}
		wait.Wait()
		if renewed.Load() > 1 {
			t.Errorf("%d got new tokens", renewed.Load())
		}
	}
}

// A copy of the database must let nobody in. IDs of sessions and requests are in it, but work only with the browser's
// cookie, as TestRequestStaysInItsBrowser tries.
func TestDatabaseHoldsNoSecret(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	issuer, _ := url.Parse(testkit.Issuer)
	portal, _ := url.Parse(testkit.Portal)
	secrets := map[string]string{"the app's and machine's secret": testkit.Secret}
	cookies := func(when string) {
		for _, at := range []*url.URL{issuer, portal} {
			for _, c := range b.client.Jar.Cookies(at) {
				secrets["cookie "+when+" at "+at.Host] = c.Value
			}
		}
	}
	b.visit(testkit.Issuer + "/")
	cookies("before")
	_, session := b.signIn(testkit.Issuer, key)
	b.signIn(testkit.Portal, key)
	cookies("after")
	secrets["unused code"] = b.open(b.begin(), session)
	secrets["used code"] = b.open(b.begin(), session)
	first := s.token(t, testkit.Secret, "code", secrets["used code"])
	second := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
	secrets["access token"], secrets["used refresh token"], secrets["ID token"] = first.Access, first.Refresh, first.ID
	secrets["second access token"], secrets["refresh token"] = second.Access, second.Refresh
	secrets["machine token"] = s.machine(t, "backup", testkit.Secret, "notes").Access

	address, _ := url.Parse(s.push(t, nil))
	secrets["pushed request"] = strings.TrimPrefix(address.Query().Get("request_uri"), "urn:ietf:params:oauth:request_uri:")
	code := s.ledger(t, b, session)
	_, bound := s.redeem(t, []string{prove(t, testkit.AppKey, "POST", "/oauth/token")}, code)
	secrets["bound access token"], secrets["bound refresh token"] = bound["access_token"].(string), bound["refresh_token"].(string)

	if len(secrets) != 16 {
		t.Errorf("only %d secrets", len(secrets))
	}
	for _, file := range []string{s.config.Database, s.config.Database + "-wal"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for name, secret := range secrets {
			if len(secret) < 20 || bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s holds the %s", filepath.Base(file), name)
			}
		}
		if file == s.config.Database+"-wal" && !bytes.Contains(raw, []byte(session)) {
			t.Error("the search finds nothing")
		}
	}
}

func TestEventsNameTheClient(t *testing.T) {
	s := start(t)
	out := logged(t)
	s.machine(t, "backup", "wrong", "notes")
	if got := out.String(); !strings.Contains(got, `"event":"machine_refused"`) || !strings.Contains(got, `"client":"192.0.2.1"`) { // httptest's peer
		t.Errorf("got %s", got)
	}
}

func TestSignOutFromAnApp(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	for _, wrong := range []string{"https://evil.example.com/", "https://notes.example.com:8443/"} {
		if _, next, _ := b.get(testkit.Issuer + "/end_session?id_token_hint=" + got.ID + "&post_logout_redirect_uri=" + wrong); next != nil {
			t.Errorf("redirected to %v", next)
		}
	}
	_, next, _ := b.get(testkit.Issuer + "/end_session?id_token_hint=" + got.ID + "&post_logout_redirect_uri=https://notes.example.com/")
	if next == nil || next.Host != "notes.example.com" {
		t.Errorf("redirected to %v", next)
	}
	if status, _ := s.userinfo(t, got.Access); status == http.StatusOK {
		t.Error("the access token still works")
	}
	// Without proof of who it's about, they choose: sending them on would look as if they were signed out.
	silent := testkit.Issuer + "/end_session?client_id=notes&post_logout_redirect_uri=https://notes.example.com/"
	if _, next, _ := b.get(silent); next == nil || next.Host != "notes.example.com" {
		t.Errorf("nobody is signed in, but went to %v", next)
	}
	b.signIn(testkit.Issuer, key)
	if _, next, _ := b.get(silent); next == nil || next.String() != testkit.Issuer+"/" {
		t.Errorf("went to %v", next)
	}
}

// What anyone can send mustn't count as this server's fault, or it would hide real ones.
func TestNonsenseIsNotAFault(t *testing.T) {
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	b.get(testkit.Issuer + "/end_session?%zz")
	s.token(t, "x", "grant_type", "refresh_token", "refresh_token", "x", "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	_, session := b.signIn(testkit.Issuer, key)
	code := b.open(b.begin(), session)
	form := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code_verifier": {verifier}, "code": {code}, "client_id": {"notes"}, "client_secret": {testkit.Secret}}
	if status := b.post(testkit.Issuer+"/oauth/token?"+form.Encode(), nil, nil); status != http.StatusBadRequest {
		t.Errorf("everything in the address: %d", status)
	}
	secret := form.Get("client_secret")
	form.Del("client_secret")
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token?client_secret="+secret, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response, _ := s.RoundTrip(r); response.StatusCode != http.StatusBadRequest {
		t.Errorf("a secret in the address: %d", response.StatusCode)
	}
	got := s.token(t, testkit.Secret, "code", code)
	if status, _, _ := b.get(testkit.Issuer + "/userinfo?access_token=" + got.Access); status != http.StatusBadRequest {
		t.Errorf("a token in the address: %d", status)
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="internal_error"} 0`) {
		t.Errorf("counted: %v", w.Body)
	}
}

func TestOnlyWhatIsNeededIsServed(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	_, _, body := b.get(testkit.Issuer + "/.well-known/openid-configuration")
	var discovery fields
	if err := json.Unmarshal([]byte(body), &discovery); err != nil {
		t.Fatal(err)
	}
	for name, want := range (fields{
		"issuer": testkit.Issuer, "response_types_supported": []any{"code"}, "grant_types_supported": []any{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported": []any{"S256"}, "token_endpoint_auth_methods_supported": []any{"private_key_jwt", "client_secret_basic", "client_secret_post", "none"}, "id_token_signing_alg_values_supported": []any{"EdDSA", "RS256"},
		"pushed_authorization_request_endpoint": testkit.Issuer + "/oauth/par", "require_pushed_authorization_requests": false, "request_uri_parameter_supported": false,
		"dpop_signing_alg_values_supported": []any{"EdDSA"}, "token_endpoint_auth_signing_alg_values_supported": []any{"EdDSA"}, "authorization_response_iss_parameter_supported": true,
		"authorization_endpoint": testkit.Issuer + "/authorize", "token_endpoint": testkit.Issuer + "/oauth/token", "jwks_uri": testkit.Issuer + "/keys", "userinfo_endpoint": testkit.Issuer + "/userinfo",
		"subject_types_supported": []any{"public"}, "introspection_endpoint": testkit.Issuer + "/oauth/introspect", "revocation_endpoint": testkit.Issuer + "/oauth/revoke", "device_authorization_endpoint": nil, "registration_endpoint": nil,
		"backchannel_logout_supported": true, "backchannel_logout_session_supported": true,
	}) {
		if !reflect.DeepEqual(discovery[name], want) {
			t.Errorf("%s: got %v, want %v", name, discovery[name], want)
		}
	}
	for _, name := range []string{"scopes_supported", "claims_supported"} {
		if list, _ := discovery[name].([]any); !slices.Contains(list, any(map[string]string{"scopes_supported": "openid", "claims_supported": "sub"}[name])) {
			t.Errorf("%s: %v", name, list)
		}
	}
	for name, value := range discovery {
		if list, ok := value.([]any); ok && len(list) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	if _, _, same := b.get(testkit.Issuer + "/.well-known/oauth-authorization-server"); same != body {
		t.Errorf("RFC 8414's address says something else: %s", same)
	}
	for _, path := range []string{"/revoke", "/device_authorization", "/metrics", "/snapshot", "/healthz", "/recover"} {
		if status, _, _ := b.get(testkit.Issuer + path); status != http.StatusNotFound {
			t.Errorf("%s: got %d", path, status)
		}
	}
	if status, _, _ := b.get("https://other.example.com/"); status != http.StatusMisdirectedRequest {
		t.Errorf("unknown host: got %d", status)
	}
}
