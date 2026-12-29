package server

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/facts"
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
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Issuer+"/.well-known/openid-configuration", nil)
	if metadata, _ := s.RoundTrip(r); metadata.StatusCode != http.StatusOK || !strings.HasPrefix(metadata.Header.Get("Content-Type"), "application/json") {
		t.Errorf("metadata: %d %v", metadata.StatusCode, metadata.Header)
	}
	// Other sites' scripts get to read nothing.
	r = httptest.NewRequestWithContext(t.Context(), http.MethodGet, authorize(), nil)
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

// A short verifier could be guessed from the challenge, which the browser sees.
func TestVerifierHasItsForm(t *testing.T) {
	s, b, session := signedIn(t)
	for verifier, good := range map[string]bool{
		strings.Repeat("x", 43):          true,
		strings.Repeat("azAZ09-._~", 12): true,
		strings.Repeat("x", 128):         true,
		strings.Repeat("x", 42):          false,
		strings.Repeat("x", 129):         false,
		strings.Repeat("x", 43) + "+":    false,
		strings.Repeat("x", 43) + "\n":   false,
		strings.Repeat("x", 42) + "é":    false,
		"x":                              false,
		strings.Repeat("x", 43) + " ":    false,
		strings.Repeat("x", 43) + "\x00": false,
	} {
		sum := sha256.Sum256([]byte(verifier))
		code := b.open(b.begin("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:])), session)
		got := s.token(t, testkit.Secret, "code", code, "code_verifier", verifier)
		if good && got.Access == "" || !good && got.Error != "invalid_grant" {
			t.Errorf("%q: %+v", verifier, got)
		}
	}
}

// An app that names a person gets an answer only for them, whoever else is signed in.
func TestHintNamesThePerson(t *testing.T) {
	s, b, session := signedIn(t)
	hint := func(who string) string {
		return sign(t, jose.EdDSA, s.config.SigningKey(jose.EdDSA).Signer, nil, fields{"iss": testkit.Issuer, "sub": who, "aud": "notes", "exp": 1})
	}
	silent := func(who string) *url.URL {
		_, next, _ := b.get(authorize("id_token_hint", hint(who), "prompt", "none"))
		_, next, _ = b.get(testkit.Issuer + next.RequestURI())
		if next != nil && next.Path == "/authorize/callback" {
			_, next, _ = b.get(testkit.Issuer + next.RequestURI())
		}
		return next
	}
	b.open(b.begin("id_token_hint", hint("1")), session)
	if next := silent("1"); next == nil || !next.Query().Has("code") {
		t.Errorf("the person it names: %v", next)
	}
	if next := silent("2"); next == nil || next.Query().Get("error") != "login_required" || next.Query().Has("code") {
		t.Errorf("without a page, someone else: %v", next)
	}
	request := b.begin("id_token_hint", hint("2"))
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, nil); status == http.StatusOK {
		t.Error("someone else continued")
	}
	if _, next, _ := b.get(testkit.Issuer + "/authorize/callback?id=" + request); next != nil && next.Query().Has("code") {
		t.Errorf("someone else got a code: %v", next)
	}
	// Whoever makes up a hint chooses nobody.
	_, next, _ := b.get(authorize("id_token_hint", sign(t, jose.EdDSA, key(), nil, fields{"iss": testkit.Issuer, "sub": "1", "aud": "notes", "exp": 1})))
	if next == nil || next.Path == "/login" || next.Query().Get("error") == "" {
		t.Errorf("a made-up hint: %v", next)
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
		for _, again := range []string{name, strings.ToUpper(name), strings.Replace(name, "s", "ſ", 1)} {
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
	for _, again := range []string{"&state=again", "&STATE=again", "&ſtate=again"} {
		if status := send("GET", "/authorize", query+again, ""); status != http.StatusBadRequest {
			t.Errorf("authorize with %s: %d", again, status)
		}
		if status := send("GET", "/end_session", "client_id=notes&state=x"+again, ""); status != http.StatusBadRequest {
			t.Errorf("end_session with %s: %d", again, status)
		}
	}
	if status := send("GET", "/authorize", query+"&request_uri=&request=", ""); status != http.StatusSeeOther {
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

// tell trades one of notes' codes, and returns the whole answer, and the ID token's header and claims.
func (s *Server) tell(t *testing.T, code string) (answer, header, claims fields) {
	t.Helper()
	status, answer := s.call(t, "/oauth/token", nil, "client_id", "notes", "client_secret", testkit.Secret,
		"grant_type", "authorization_code", "code", code, "redirect_uri", callback, "code_verifier", verifier)
	if status != http.StatusOK {
		t.Fatalf("got %d %v", status, answer)
	}
	parts := strings.Split(answer["id_token"].(string), ".")
	for i, into := range []*fields{&header, &claims} {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[i])
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	return answer, header, claims
}

func TestWhatTokensSay(t *testing.T) {
	s, b, session := signedIn(t)
	answer, header, id := s.tell(t, b.open(b.begin("scope", "openid email", "max_age", "3600"), session))
	access := answer["access_token"].(string)
	if lasts, _ := answer["expires_in"].(float64); lasts < 540 || lasts > 600 || answer["token_type"] != "Bearer" || answer["scope"] != "openid email" {
		t.Errorf("the answer: %v", answer)
	}
	// Nothing in the header leads to a key but its name.
	if kid, _ := header["kid"].(string); len(header) != 3 || header["alg"] != "RS256" || header["typ"] != "JWT" || kid == "" {
		t.Errorf("the ID token's header: %v", header)
	}
	issued, _ := id["iat"].(float64)
	signedIn, _ := id["auth_time"].(float64)
	now := float64(time.Now().Unix())
	if issued < now-60 || issued > now || id["exp"] != issued+600 || signedIn < now-60 || signedIn > issued {
		t.Errorf("the ID token's times: %v", id)
	}
	half := sha256.Sum256([]byte(access))
	if id["at_hash"] != base64.RawURLEncoding.EncodeToString(half[:16]) {
		t.Errorf("at_hash: %v", id["at_hash"])
	}

	// An app learns only what its scopes are for, and nothing about what isn't there.
	_, info := s.userinfo(t, access)
	for _, claims := range []fields{id, info} {
		if claims["email"] != "ada@example.com" || claims["email_verified"] != true {
			t.Errorf("without the email: %v", claims)
		}
		for _, name := range []string{"name", "preferred_username", "attributes", "phone_number"} {
			if _, there := claims[name]; there {
				t.Errorf("%s is there: %v", name, claims)
			}
		}
	}
	answer, _, id = s.tell(t, b.open(b.begin("scope", "openid profile"), session))
	_, info = s.userinfo(t, answer["access_token"].(string))
	for _, claims := range []fields{id, info} {
		if _, there := claims["email"]; there || claims["name"] != "Ada" || claims["preferred_username"] != "ada" {
			t.Errorf("for profile: %v", claims)
		}
	}
	ada := testkit.Accounts()[0]
	ada.Apps["notes"], ada.Attributes = nil, nil
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
	answer, _, id = s.tell(t, b.open(b.begin("scope", "openid profile"), session))
	_, info = s.userinfo(t, answer["access_token"].(string))
	for _, claims := range []fields{id, info} {
		for _, name := range []string{"groups", "attributes"} {
			if value, there := claims[name]; there || claims["name"] != "Ada" {
				t.Errorf("without any, %s is %v: %v", name, value, claims)
			}
		}
	}
}

// Someone who is signed in still decides about each app, whatever it asks for.
func TestNothingWithoutADecision(t *testing.T) {
	_, b, session := signedIn(t)
	b.open(b.begin(), session)
	for _, prompt := range []string{"", "consent", "select_account"} {
		request := b.begin("prompt", prompt)
		if _, next, body := b.get(testkit.Issuer + "/authorize/callback?id=" + request); next != nil && next.Query().Has("code") {
			t.Errorf("prompt=%s: %v %s", prompt, next, body)
		}
		if _, _, body := b.get(testkit.Issuer + "/api/requests/" + request); !strings.Contains(body, "ada@example.com") {
			t.Errorf("prompt=%s: no choice of account: %s", prompt, body)
		}
		if status, next, _ := b.get(testkit.Issuer + "/login?request=" + request); status != http.StatusOK || next != nil {
			t.Errorf("prompt=%s: the page answers by itself: %d %v", prompt, status, next)
		}
		// Nor can another site's page decide.
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/api/requests/"+request+"/continue", strings.NewReader(`{"session":"`+session+`"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://evil.example.com")
		if response, err := b.client.Do(r); err != nil || response.StatusCode != http.StatusForbidden {
			t.Errorf("prompt=%s: from another site: %v %v", prompt, response, err)
		}
		b.open(request, session)
	}
}

// protection is what every answer of both hosts has, whatever it is. A change here weakens or strengthens every page.
var protection = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy": "camera=(), display-capture=(), geolocation=(), hid=(), microphone=(), midi=(), payment=(), serial=(), usb=(), " +
		"publickey-credentials-create=(self), publickey-credentials-get=(self)",
	"Referrer-Policy":           "no-referrer",
	"Strict-Transport-Security": "max-age=63072000",
	"X-Content-Type-Options":    "nosniff",
	"Cache-Control":             "no-store",
}

func TestPagesKeepToThemselves(t *testing.T) {
	s := start(t)
	b := newBrowser(t, s.Server)
	for address, want := range map[string]int{
		testkit.Issuer + "/":                           http.StatusOK,
		testkit.Issuer + "/login?request=" + b.begin(): http.StatusOK,
		testkit.Issuer + "/api/accounts":               http.StatusOK,
		testkit.Issuer + "/brand.css":                  http.StatusOK,
		testkit.Issuer + "/oauth/token":                http.StatusMethodNotAllowed,
		testkit.Issuer + "/nothing":                    http.StatusNotFound,
		testkit.Issuer + "/?%":                         http.StatusBadRequest,
		testkit.Portal + "/":                           http.StatusOK,
		testkit.Portal + "/line":                       http.StatusOK,
		testkit.Portal + "/join":                       http.StatusOK,
		testkit.Portal + "/api/status":                 http.StatusUnauthorized,
	} {
		response, err := b.client.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Errorf("%s: %d", address, response.StatusCode)
		}
		for name, value := range protection {
			if got := response.Header.Values(name); !slices.Equal(got, []string{value}) {
				t.Errorf("%s: %s is %q", address, name, got)
			}
		}
	}
}

// cookies passes on what a server answers, and keeps every cookie it sets.
type cookies struct {
	http.RoundTripper
	set []*http.Cookie
}

func (c *cookies) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := c.RoundTripper.RoundTrip(r)
	if err == nil {
		c.set = append(c.set, response.Cookies()...)
	}
	return response, err
}

// Without the __Host- name another subdomain could set the cookie, and without the rest a script or another site could use it.
func TestCookiesStayInTheBrowser(t *testing.T) {
	s := start(t)
	b, key := s.admin(t)
	seen := &cookies{RoundTripper: s.Server}
	b.client.Transport = seen
	for _, origin := range []string{testkit.Issuer, testkit.Portal} {
		b.client.Jar, _ = cookiejar.New(nil)
		before := len(seen.set)
		if status, _ := b.signIn(origin, key); status != http.StatusOK || len(seen.set) != before+2 {
			t.Errorf("%s: signing in got %d, and %d cookies", origin, status, len(seen.set)-before) // one at first, and one that replaces it
		}
	}
	for _, c := range seen.set {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Errorf("a weak cookie: %s", c)
		}
	}
}

// Whoever could make up a request to sign out could end anyone's sign-in from any page.
func TestSignOutRequests(t *testing.T) {
	s, b, session := signedIn(t)
	hint := func(by crypto.Signer) string {
		return sign(t, jose.EdDSA, by, nil, fields{"iss": testkit.Issuer, "sub": "1", "aud": "notes", "azp": "notes", "exp": 1})
	}
	good := hint(s.config.SigningKey(jose.EdDSA).Signer) // expired, as after a night with the app open
	leave := func(method string, pairs ...string) (int, *url.URL) {
		q := url.Values{"id_token_hint": {good}, "post_logout_redirect_uri": {"https://notes.example.com/"}, "state": {"mine"}, "ui_locales": {"fr xx"}, "logout_hint": {"ben"}}
		for i := 0; i < len(pairs); i += 2 {
			q.Set(pairs[i], pairs[i+1])
		}
		r, _ := http.NewRequestWithContext(t.Context(), method, testkit.Issuer+"/end_session?"+q.Encode(), nil)
		if method == http.MethodPost {
			r, _ = http.NewRequestWithContext(t.Context(), method, testkit.Issuer+"/end_session", strings.NewReader(q.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response, err := b.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		next, _ := response.Location()
		return response.StatusCode, next
	}
	for name, pairs := range map[string][]string{
		"a made-up hint":     {"id_token_hint", hint(key())},
		"a hint of nonsense": {"id_token_hint", "x"},
		"another app":        {"client_id", "mail"},
		"another address":    {"post_logout_redirect_uri", "https://evil.example.com/"},
	} {
		if status, next := leave(http.MethodGet, pairs...); status != http.StatusBadRequest || next != nil {
			t.Errorf("%s: %d to %v", name, status, next)
		}
	}
	b.open(b.begin(), session) // still signed in
	status, next := leave(http.MethodPost)
	if status != http.StatusSeeOther || next == nil {
		t.Fatalf("a form: %d to %v", status, next)
	}
	if _, next, _ = b.get(next.String()); next == nil || next.String() != "https://notes.example.com/?state=mine" {
		t.Errorf("went to %v", next)
	}
	if _, next = leave(http.MethodGet, "id_token_hint", ""); next == nil || !strings.HasPrefix(next.String(), testkit.Issuer) {
		t.Errorf("an address that no app is named for: %v", next)
	}
	if out := b.post(testkit.Issuer+"/api/requests/"+b.begin()+"/continue", fields{"session": session}, nil); out == http.StatusOK {
		t.Error("still signed in")
	}
	var metadata fields
	_, _, body := b.get(testkit.Issuer + "/.well-known/openid-configuration")
	if err := json.Unmarshal([]byte(body), &metadata); err != nil || metadata["end_session_endpoint"] != testkit.Issuer+"/end_session" {
		t.Errorf("published %v, %v", metadata["end_session_endpoint"], err)
	}
}

// The page shows someone all that apps then learn, in any way there is, and nothing that the app or a link says of itself.
func TestPageShowsWhatTheAppLearns(t *testing.T) {
	s, b, session := signedIn(t)
	s.config.App("notes").Audience = []string{"mail", "notes", "short"} // and itself, which was never refused
	type shown struct {
		Learns  fields
		Through []struct {
			App    string
			Learns fields
		}
	}
	show := func(request string, stays bool) (one shown, body string) {
		t.Helper()
		var answer struct {
			Stays    bool
			Accounts []struct {
				Session string
				shown
			}
		}
		_, _, body = b.get(testkit.Issuer + "/api/requests/" + request)
		if err := json.Unmarshal([]byte(body), &answer); err != nil || len(answer.Accounts) != 1 || answer.Accounts[0].Session != session || answer.Stays != stays {
			t.Fatalf("%v: %s", err, body)
		}
		return answer.Accounts[0].shown, body
	}
	// only fails unless something tells just what the page showed, but for what's about the sign-in and not the person.
	only := func(what string, told, learns fields) {
		t.Helper()
		for _, name := range []string{"iss", "aud", "azp", "client_id", "amr", "iat", "exp", "auth_time", "at_hash", "c_hash", "nonce", "sid", "active", "scope"} {
			delete(told, name)
		}
		if !reflect.DeepEqual(told, learns) {
			t.Errorf("the page shows %v, and %s tells %v", learns, what, told)
		}
	}
	read := func(token any) (told fields) {
		raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(token.(string), ".")[1])
		_ = json.Unmarshal(raw, &told)
		return told
	}
	for scope, want := range map[string][]string{
		"openid":                      {"groups", "sub"},
		"openid email":                {"email", "email_verified", "groups", "sub"},
		"openid profile <b>Anything":  {"attributes", "groups", "name", "preferred_username", "sub"},
		"openid offline_access":       {"groups", "sub"},
		"openid profile email groups": {"attributes", "email", "email_verified", "groups", "name", "preferred_username", "sub"},
	} {
		request := b.begin("scope", scope, "claims", "Anything", "login_hint", "Anything", "ui_locales", "Anything")
		stays := strings.Contains(scope, "offline_access")
		page, body := show(request, stays)
		if got := slices.Sorted(maps.Keys(page.Learns)); !slices.Equal(got, want) {
			t.Errorf("%s: shows %v", scope, got)
		}
		if strings.Contains(body, "Anything") || strings.Contains(body, callback) {
			t.Errorf("%s: the app's own words: %s", scope, body)
		}
		answer, _, told := s.tell(t, b.open(request, session))
		only("the ID token for "+scope, told, page.Learns)
		access := answer["access_token"].(string)
		_, told = s.userinfo(t, access)
		only("/userinfo for "+scope, told, page.Learns)
		if len(page.Through) != 3 {
			t.Fatalf("%s: shows %v", scope, page.Through)
		}
		for i, app := range []string{"mail", "notes", "short"} {
			_, told := s.introspect(t, app, testkit.Secret, access)
			if told["username"] != "ada" || page.Through[i].App != s.config.App(app).Name {
				t.Errorf("%s: %s is told %v, and the page shows %v", scope, app, told, page.Through[i])
			}
			only("introspection by "+app+" for "+scope, told, page.Through[i].Learns)
		}
		_, next, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("scope", scope, "prompt", "none"))
		_, next, _ = b.get(testkit.Issuer + next.RequestURI())
		_, _, told = s.tell(t, next.Query().Get("code"))
		only("a silent sign-in for "+scope, told, page.Learns)
		if refresh, there := answer["refresh_token"]; there != stays {
			t.Errorf("%s: shows %v, and the app can renew: %v", scope, stays, there)
		} else if stays {
			only("a renewal", read(s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", refresh.(string)).ID), page.Learns)
		}
	}

	request := b.begin(append(phone, "scope", "openid")...)
	page, _ := show(request, false)
	_, got := s.post(t, "/oauth/token", "grant_type", "authorization_code", "redirect_uri", phone[3], "code_verifier", verifier, "code", b.open(request, session))
	only("an app that's told of the others", read(got.ID), page.Learns)
	if page.Learns["apps"] == nil {
		t.Errorf("shows no apps: %v", page.Learns)
	}

	// With a renewed token, those that learn through the app hear of changes too, as the page says.
	const all = "openid profile email offline_access"
	answer, _, _ := s.tell(t, b.open(b.begin("scope", all), session))
	ada := testkit.Accounts()[0]
	for _, app := range []string{"mail", "notes", "short"} { // so that a first answer that's kept would show below
		if _, told := s.introspect(t, app, testkit.Secret, answer["access_token"].(string)); told["email"] != ada.Email {
			t.Errorf("%s is told %v before a change", app, told)
		}
	}
	ada.Email = "lovelace@example.com"
	for _, app := range []string{"mail", "notes", "short"} {
		ada.Apps[app] = []string{"new"}
	}
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
	renewed := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", answer["refresh_token"].(string)).Access
	page, _ = show(b.begin("scope", all), true)
	for i, app := range []string{"mail", "notes", "short"} {
		_, told := s.introspect(t, app, testkit.Secret, renewed)
		if told["email"] != ada.Email || !reflect.DeepEqual(told["groups"], []any{"new"}) {
			t.Errorf("%s is told %v after a change", app, told)
		}
		only("introspection by "+app+" after a change", told, page.Through[i].Learns)
	}

	// Without access to an app, nothing is told, and nothing shown.
	for _, tt := range []struct {
		gone    string
		through int
	}{{"mail", 2}, {"notes", 0}} {
		delete(ada.Apps, tt.gone)
		s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
		page, _ := show(b.begin(), true)
		if len(page.Through) != tt.through || (page.Learns == nil) != (tt.gone == "notes") {
			t.Errorf("without access to %s: shows %v", tt.gone, page)
		}
	}
}

// 307 and 308 would have a browser send what it posted, such as a secret, to the next address too. Only 303 rules that out for every browser.
func TestRedirectsDropWhatWasPosted(t *testing.T) {
	s, b, session := signedIn(t)
	request := b.begin()
	b.open(request, session)
	ledger := s.push(t, nil)
	for _, tt := range [][2]string{
		{"GET", authorize()},
		{"POST", authorize()},
		{"GET", authorize("prompt", "none")},
		{"GET", authorize("scope", "email")},
		{"GET", ledger},
		{"POST", ledger},
		{"GET", testkit.Issuer + "/authorize/callback?id=" + request},
		{"GET", testkit.Issuer + "/login?request=" + b.begin("prompt", "none")},
		{"GET", testkit.Issuer + "/end_session"},
		{"GET", testkit.Issuer + "//authorize"},
		{"GET", testkit.Issuer + "/oauth/../login"},
		{"GET", testkit.Issuer + "/assets"},
		{"GET", testkit.Issuer + "/assets/index.html"},
		{"GET", testkit.Portal + "//api/portal"},
		{"POST", testkit.Issuer + "/end_session"},
		{"POST", testkit.Issuer + "//oauth/token"},
		{"POST", testkit.Issuer + "/oauth/./token"},
		{"POST", testkit.Issuer + "/oauth/token/"},
		{"POST", testkit.Issuer + "/assets"},
		{"POST", testkit.Portal + "//api/sign-in"},
		{"POST", testkit.Issuer + "/authorize/"},
	} {
		r, _ := http.NewRequestWithContext(t.Context(), tt[0], tt[1], strings.NewReader("client_secret=x"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := b.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if status := response.StatusCode; status != http.StatusSeeOther && (tt[0] == "GET" || status/100 == 3) {
			t.Errorf("%v: %d to %s", tt, response.StatusCode, response.Header.Get("Location"))
		}
	}
	if status, _, _ := b.get(testkit.Issuer + "/oauth/token"); status != http.StatusMethodNotAllowed {
		t.Errorf("GET at the token endpoint: %d", status)
	}
}
