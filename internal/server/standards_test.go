package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/testkit"
)

// What the standards say about headers is easy to lose, since apps rarely notice.
func TestAnswersSayHow(t *testing.T) {
	s, b, session := signedIn(t)
	post := func(user, code string) *http.Response {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}, "client_id": {user}}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(user, testkit.Secret)
		response, _ := s.RoundTrip(r)
		return response
	}
	good := post("notes", b.open(b.begin(), session))
	if h := good.Header; good.StatusCode != http.StatusOK || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Errorf("tokens came with %d %v", good.StatusCode, h)
	}
	if bad := post("nobody", "x"); bad.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(bad.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Errorf("a wrong app got %d %v", bad.StatusCode, bad.Header)
	}

	ask := func(method, header, body string) *http.Response {
		r := httptest.NewRequestWithContext(t.Context(), method, testkit.Issuer+"/userinfo", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		response, _ := s.RoundTrip(r)
		return response
	}
	if none := ask(http.MethodGet, "", ""); none.StatusCode != http.StatusUnauthorized || len(none.Header.Values("WWW-Authenticate")) != 2 || strings.Contains(strings.Join(none.Header.Values("WWW-Authenticate"), ""), "error") {
		t.Errorf("without a token: %d %v", none.StatusCode, none.Header)
	}
	if ended := ask(http.MethodGet, "Bearer x", ""); ended.StatusCode != http.StatusUnauthorized || !strings.Contains(ended.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Errorf("with a wrong token: %d %v", ended.StatusCode, ended.Header)
	}
	if status, _ := s.introspect(t, "mail", "wrong", "x"); status != http.StatusUnauthorized {
		t.Errorf("introspection with a wrong secret: %d", status)
	}
	// Other sites' scripts get to read nothing.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authorize(), nil)
	r.Header.Set("Origin", "https://evil.example.com")
	if response, _ := s.RoundTrip(r); response.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("CORS at the authorization endpoint")
	}
	access := s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).Access
	if form := ask(http.MethodPost, "", "access_token="+access); form.StatusCode != http.StatusOK {
		t.Errorf("a token in the form: %d", form.StatusCode)
	}
	if posted := ask(http.MethodPost, "Bearer "+access, ""); posted.StatusCode != http.StatusOK {
		t.Errorf("POST with a header: %d", posted.StatusCode)
	}
}

// An app may ask for things this server doesn't do, and gets on without them.
func TestHintsDontFail(t *testing.T) {
	s, b, session := signedIn(t)
	code := b.open(b.begin("display", "popup", "ui_locales", "fr-CA fr", "claims_locales", "fr", "acr_values", "gold", "login_hint", "ada@example.com",
		"claims", `{"id_token":{"acr":{"essential":true}}}`, "scope", "openid offline_access made_up", "made_up", "x", "prompt", ""), session)
	if got := s.token(t, testkit.Secret, "code", code); got.ID == "" {
		t.Errorf("got %+v", got)
	}
	// A form post from the app's page does the same as a link.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/authorize", strings.NewReader(strings.SplitN(authorize(), "?", 2)[1]))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response, _ := s.RoundTrip(r); response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") == "" {
		t.Errorf("POST: %d %v", response.StatusCode, response.Header)
	}
}

func TestRenewedIDToken(t *testing.T) {
	s, b, session := signedIn(t)
	read := func(token string) fields {
		raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		var id fields
		if err := json.Unmarshal(raw, &id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	time.Sleep(1100 * time.Millisecond)
	first, second := read(got.ID), read(s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", got.Refresh).ID)
	for _, name := range []string{"iss", "sub", "aud", "azp", "auth_time", "amr"} {
		if first[name] == nil || !reflect.DeepEqual(first[name], second[name]) {
			t.Errorf("%s: %v, then %v", name, first[name], second[name])
		}
	}
	if online := s.token(t, testkit.Secret, "code", b.open(b.begin("scope", "openid"), session)); online.Refresh != "" {
		t.Error("a refresh token without offline_access")
	}
	if second["iat"].(float64) <= first["iat"].(float64) || !slices.Contains([]any{nil, first["nonce"]}, second["nonce"]) {
		t.Errorf("renewed at %v with nonce %v", second["iat"], second["nonce"])
	}
}

// A parameter that's there twice could mean one thing here and another to a proxy or the app. An empty one is no parameter.
func TestParametersCount(t *testing.T) {
	s, b, session := signedIn(t)
	got := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	send := func(method, path, query, form string) int {
		r := httptest.NewRequestWithContext(t.Context(), method, testkit.Issuer+path+"?"+query, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, _ := s.RoundTrip(r)
		return response.StatusCode
	}
	asMail := "client_id=mail&client_secret=" + testkit.Secret
	for path, good := range map[string]string{
		"/oauth/token":      asMail + "&grant_type=refresh_token&refresh_token=x",
		"/oauth/par":        asMail,
		"/oauth/introspect": asMail + "&token=x",
		"/oauth/revoke":     asMail + "&token=x",
		"/userinfo":         "access_token=" + got.Access,
	} {
		name, _, _ := strings.Cut(good[strings.LastIndex(good, "&")+1:], "=")
		for _, again := range []string{name, strings.ToUpper(name)} {
			if status := send("POST", path, "", good+"&"+again+"=y"); status != http.StatusBadRequest {
				t.Errorf("%s with %s twice: %d", path, again, status)
			}
		}
	}
	for _, path := range []string{"/oauth/introspect", "/oauth/revoke"} {
		if status := send("POST", path, "", asMail+"&token=x"); status != http.StatusOK {
			t.Errorf("%s: %d", path, status)
		}
	}
	query := strings.TrimPrefix(authorize(), testkit.Issuer+"/authorize?")
	for _, again := range []string{"&state=again", "&STATE=again"} {
		if status := send("GET", "/authorize", query+again, ""); status != http.StatusBadRequest {
			t.Errorf("authorize with %s: %d", again, status)
		}
		if status := send("GET", "/end_session", "client_id=notes&state=x"+again, ""); status != http.StatusBadRequest {
			t.Errorf("end_session with %s: %d", again, status)
		}
	}
	if status := send("GET", "/authorize", query+"&request_uri=&request=", ""); status != http.StatusFound {
		t.Errorf("an empty request_uri at authorize: %d", status)
	}
	pairs := append(append(request(), asLedger(t)...), "x", "y")
	form := url.Values{"request_uri": {""}, "request": {""}}
	for i := 0; i < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	if status := send("POST", "/oauth/par", "", form.Encode()); status != http.StatusCreated {
		t.Errorf("an empty request_uri at par: %d", status)
	}
}
