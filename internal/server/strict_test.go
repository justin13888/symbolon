package server

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/testkit"
)

const (
	ledgerCallback = "https://ledger.example.com/callback"
	assertionType  = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// key returns a new key for proofs.
func key() ed25519.PrivateKey {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	return private
}

// sign returns a JWT.
func sign(t *testing.T, algorithm jose.SignatureAlgorithm, key any, headers, claims fields) string {
	t.Helper()
	options := &jose.SignerOptions{}
	for name, value := range headers {
		options.WithHeader(jose.HeaderKey(name), value)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(claims)
	signed, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := signed.CompactSerialize()
	return text
}

// change returns the claims with some replaced, or removed if nil.
func change(claims fields, changes ...any) fields {
	for i := 0; i < len(changes); i += 2 {
		claims[changes[i].(string)] = changes[i+1]
		if changes[i+1] == nil {
			delete(claims, changes[i].(string))
		}
	}
	return claims
}

// ledgerClaims is what the app "ledger" signs to prove itself.
func ledgerClaims(changes ...any) fields {
	return change(fields{
		"iss": "ledger", "sub": "ledger", "aud": testkit.Issuer, "jti": rand.Text(),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}, changes...)
}

// asLedger returns the parameters that prove the app.
func asLedger(t *testing.T, changes ...any) []string {
	t.Helper()
	return []string{"client_id", "ledger", "client_assertion_type", assertionType, "client_assertion", sign(t, jose.EdDSA, testkit.AppKey, nil, ledgerClaims(changes...))}
}

// thumbprint names a proof's key.
func thumbprint(key ed25519.PrivateKey) string {
	sum, _ := (&jose.JSONWebKey{Key: key.Public()}).Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(sum)
}

// prove returns a DPoP proof.
func prove(t *testing.T, key ed25519.PrivateKey, method, path string, changes ...any) string {
	t.Helper()
	return sign(t, jose.EdDSA, key, fields{"typ": "dpop+jwt", "jwk": jose.JSONWebKey{Key: key.Public()}},
		change(fields{"jti": rand.Text(), "htm": method, "htu": testkit.Issuer + path, "iat": time.Now().Unix()}, changes...))
}

// ath is the claim that names an access token.
func ath(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// call posts a form with DPoP proofs, and returns the status and answer. Later pairs replace earlier ones; an empty value removes one.
func (s *Server) call(t *testing.T, path string, proofs []string, pairs ...string) (int, fields) {
	t.Helper()
	return postForm(t, s, path, proofs, pairs...)
}

// postForm is the same at whatever runs there.
func postForm(t *testing.T, at http.RoundTripper, path string, proofs []string, pairs ...string) (int, fields) {
	t.Helper()
	form := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
		if pairs[i+1] == "" {
			form.Del(pairs[i])
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, proof := range proofs {
		r.Header.Add("DPoP", proof)
	}
	response, err := at.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	var out fields
	_ = json.NewDecoder(response.Body).Decode(&out)
	return response.StatusCode, out
}

// request is the sign-in request that ledger pushes.
func request(pairs ...string) []string {
	u, _ := url.Parse(authorize())
	all := []string{}
	for name, values := range u.Query() {
		all = append(all, name, values[0])
	}
	return append(append(all, "client_id", "ledger", "redirect_uri", ledgerCallback), pairs...)
}

// push pushes a request and returns the address to open.
func (s *Server) push(t *testing.T, proofs []string, pairs ...string) string {
	t.Helper()
	status, got := s.call(t, "/oauth/par", proofs, append(request(pairs...), asLedger(t)...)...)
	uri, _ := got["request_uri"].(string)
	if status != http.StatusCreated || uri == "" || got["expires_in"] != 300.0 {
		t.Fatalf("pushing: %d %v", status, got)
	}
	return testkit.Issuer + "/authorize?" + url.Values{"client_id": {"ledger"}, "request_uri": {uri}}.Encode()
}

// enter opens an address and returns the sign-in request it leads to.
func (b *browser) enter(address string) string {
	b.t.Helper()
	status, next, body := b.get(address)
	if status != http.StatusSeeOther || next.Path != "/login" {
		b.t.Fatalf("authorize: %d to %v: %s", status, next, body)
	}
	return next.Query().Get("request")
}

// ledger signs in to ledger with a pushed request, and returns the code.
func (s *Server) ledger(t *testing.T, b *browser, session string) string {
	t.Helper()
	return b.open(b.enter(s.push(t, nil)), session)
}

// redeem trades ledger's code.
func (s *Server) redeem(t *testing.T, proofs []string, code string, pairs ...string) (int, fields) {
	t.Helper()
	return s.call(t, "/oauth/token", proofs, append(append([]string{
		"grant_type", "authorization_code", "code", code, "redirect_uri", ledgerCallback, "code_verifier", verifier,
	}, asLedger(t)...), pairs...)...)
}

// person asks for userinfo, and returns the status, the claims and the challenges.
func (s *Server) person(t *testing.T, scheme, token string, proofs ...string) (int, fields, string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Issuer+"/userinfo", nil)
	r.Header.Set("Authorization", scheme+" "+token)
	for _, proof := range proofs {
		r.Header.Add("DPoP", proof)
	}
	response, _ := s.RoundTrip(r)
	var claims fields
	_ = json.NewDecoder(response.Body).Decode(&claims)
	return response.StatusCode, claims, strings.Join(response.Header.Values("WWW-Authenticate"), "\n")
}

// signedIn returns a server, and a browser where Ada is signed in.
func signedIn(t *testing.T) (*site, *browser, string) {
	t.Helper()
	s := start(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	return s, b, session
}

func TestStrictApp(t *testing.T) {
	s, b, session := signedIn(t)
	mine := key()
	nonce := strings.Repeat("n", 64)
	address, _ := url.Parse(s.push(t, nil, "nonce", nonce))
	code := b.open(b.enter(address.String()), session)
	status, got := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, code)
	access, _ := got["access_token"].(string)
	refresh, _ := got["refresh_token"].(string)
	if status != http.StatusOK || access == "" || refresh == "" || got["token_type"] != "DPoP" {
		t.Fatalf("got %d %v", status, got)
	}
	// Nobody can guess what lets its holder in: 52 letters of 5 bits.
	for name, secret := range map[string]string{
		"code": code, "access token": access, "refresh token": refresh,
		"pushed request": strings.TrimPrefix(address.Query().Get("request_uri"), "urn:ietf:params:oauth:request_uri:"),
	} {
		if len(secret) != 52 {
			t.Errorf("the %s is %q", name, secret)
		}
	}

	_, _, published := b.get(testkit.Issuer + "/keys")
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(published), &keys); err != nil {
		t.Fatal(err)
	}
	id, err := jose.ParseSignedCompact(got["id_token"].(string), []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	if claims, err := id.Verify(keys.Key(id.Signatures[0].Header.KeyID)[0]); err != nil || !strings.Contains(string(claims), nonce) {
		t.Errorf("the ID token doesn't match the published key, or the request: %v", err)
	}
	for _, key := range keys.Keys {
		if !key.IsPublic() {
			t.Fatal("published a private key")
		}
	}
	notes := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	if _, err := jose.ParseSignedCompact(notes.ID, []jose.SignatureAlgorithm{jose.RS256}); err != nil {
		t.Errorf("the app that needs RS256: %v", err)
	}

	if status, info, _ := s.person(t, "DPoP", access, prove(t, mine, "GET", "/userinfo", "ath", ath(access))); status != http.StatusOK || info["sub"] != "1" {
		t.Errorf("userinfo: %d %v", status, info)
	}
	_, about := s.introspect(t, "mail", testkit.Secret, access)
	if bound, _ := about["cnf"].(fields); about["active"] != true || about["token_type"] != "DPoP" || bound["jkt"] != thumbprint(mine) {
		t.Errorf("the app that takes the token can't check it: %v", about)
	}

	// The refresh token stays, so that an app that misses an answer can ask again. It needs ledger's key, not the proof's.
	for range 2 {
		status, again := s.call(t, "/oauth/token", []string{prove(t, key(), "POST", "/oauth/token")}, append(asLedger(t), "grant_type", "refresh_token", "refresh_token", refresh)...)
		if status != http.StatusOK || again["access_token"] == nil || again["refresh_token"] != nil || again["id_token"] == nil {
			t.Errorf("renewing: %d %v", status, again)
		}
	}
	// So does that of an app with a secret and a proof.
	bound := func(pairs ...string) fields {
		_, got := s.call(t, "/oauth/token", []string{prove(t, mine, "POST", "/oauth/token")}, append(pairs, "client_id", "notes", "client_secret", testkit.Secret)...)
		return got
	}
	if got := bound("grant_type", "refresh_token", "refresh_token", notes.Refresh); got["token_type"] != "DPoP" || got["refresh_token"] == nil {
		t.Errorf("an app that needn't prove a key, but does: %v", got)
	}
}

func TestStolenTokens(t *testing.T) {
	s, b, session := signedIn(t)
	mine := key()
	_, got := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, s.ledger(t, b, session))
	access, refresh := got["access_token"].(string), got["refresh_token"].(string)
	info := func(key ed25519.PrivateKey, changes ...any) string {
		return prove(t, key, "GET", "/userinfo", append([]any{"ath", ath(access)}, changes...)...)
	}
	used := info(mine)
	if status, _, _ := s.person(t, "DPoP", access, used); status != http.StatusOK {
		t.Fatal(status)
	}
	bearer := s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).Access
	for name, tt := range map[string]struct {
		scheme, token string
		proofs        []string
	}{
		"as a bearer token":            {"Bearer", access, nil},
		"as a bearer token, proven":    {"Bearer", access, []string{info(mine)}},
		"without a proof":              {"DPoP", access, nil},
		"with another key":             {"DPoP", access, []string{info(key())}},
		"with a used proof":            {"DPoP", access, []string{used}},
		"with another token's proof":   {"DPoP", access, []string{info(mine, "ath", ath("x"))}},
		"with a proof for no token":    {"DPoP", access, []string{info(mine, "ath", nil)}},
		"with another endpoint's":      {"DPoP", access, []string{info(mine, "htu", testkit.Issuer+"/oauth/token")}},
		"with another method's":        {"DPoP", access, []string{info(mine, "htm", "POST")}},
		"with two proofs":              {"DPoP", access, []string{info(mine), info(mine)}},
		"a bearer token as if bound":   {"DPoP", bearer, []string{prove(t, mine, "GET", "/userinfo", "ath", ath(bearer))}},
		"a refresh token as an access": {"DPoP", refresh, []string{prove(t, mine, "GET", "/userinfo", "ath", ath(refresh))}},
	} {
		if status, claims, challenge := s.person(t, tt.scheme, tt.token, tt.proofs...); status != http.StatusUnauthorized || claims != nil || !strings.Contains(challenge, "DPoP algs=") || !strings.Contains(challenge, "error=") {
			t.Errorf("%s: %d %v, %s", name, status, claims, challenge)
		}
	}
	proof := func() []string { return []string{prove(t, mine, "POST", "/oauth/token")} }
	for name, pairs := range map[string][]string{
		"no proof of the app": {"client_id", "ledger"},
		"a secret instead":    {"client_id", "ledger", "client_secret", testkit.Secret},
		"another app":         {"client_id", "notes", "client_secret", testkit.Secret},
		"a public app":        {"client_id", "tablet"},
	} {
		if status, got := s.call(t, "/oauth/token", proof(), append(pairs, "grant_type", "refresh_token", "refresh_token", refresh)...); status < 400 || got["access_token"] != nil {
			t.Errorf("a stolen refresh token, %s: %d %v", name, status, got)
		}
	}
	if status, got := s.call(t, "/oauth/token", nil, append(asLedger(t), "grant_type", "refresh_token", "refresh_token", refresh)...); got["error"] != "invalid_dpop_proof" {
		t.Errorf("renewed as a bearer token: %d %v", status, got)
	}
	if status, _ := s.redeem(t, nil, s.ledger(t, b, session)); status != http.StatusBadRequest {
		t.Errorf("a code for a bearer token: %d", status)
	}
}

func TestProofsAreChecked(t *testing.T) {
	s, b, session := signedIn(t)
	mine := key()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	claims := func() fields {
		return fields{"jti": rand.Text(), "htm": "POST", "htu": testkit.Issuer + "/oauth/token", "iat": time.Now().Unix()}
	}
	proof := func(changes ...any) string { return prove(t, mine, "POST", "/oauth/token", changes...) }
	at := func(offset time.Duration) int64 { return time.Now().Add(offset).Unix() }
	jwk := jose.JSONWebKey{Key: mine.Public()}
	used := proof()
	if status, got := s.redeem(t, []string{used}, s.ledger(t, b, session)); status != http.StatusOK {
		t.Fatal(got)
	}
	for name, tt := range map[string]struct {
		proof string
		ok    bool
	}{
		"plain":                      {proof(), true},
		"a clock that's a bit fast":  {proof("iat", at(12*time.Second)), true},
		"a nonce nobody asked for":   {proof("nonce", "x"), true},
		"an address that's the same": {proof("htu", "HTTPS://AUTH.example.com:443/oauth/token?x=1#y"), true},
		"used before":                {used, false},
		"stale":                      {proof("iat", at(-61*time.Second)), false},
		"from the future":            {proof("iat", at(62*time.Second)), false},
		"no iat":                     {proof("iat", nil), false},
		"no jti":                     {proof("jti", nil), false},
		"another method":             {proof("htm", "GET"), false},
		"another address":            {proof("htu", testkit.Issuer+"/userinfo"), false},
		"another server":             {proof("htu", testkit.Other+"/oauth/token"), false},
		"an address with a name":     {proof("htu", "https://x@auth.example.com/oauth/token"), false},
		"no address":                 {proof("htu", nil), false},
		"another type":               {sign(t, jose.EdDSA, mine, fields{"typ": "JWT", "jwk": jwk}, claims()), false},
		"no key":                     {sign(t, jose.EdDSA, mine, fields{"typ": "dpop+jwt"}, claims()), false},
		"another key than it's from": {sign(t, jose.EdDSA, key(), fields{"typ": "dpop+jwt", "jwk": jwk}, claims()), false},
		"the private key in it":      {sign(t, jose.EdDSA, mine, fields{"typ": "dpop+jwt", "jwk": jose.JSONWebKey{Key: mine}}, claims()), false},
		"an older algorithm":         {sign(t, jose.RS256, rsaKey, fields{"typ": "dpop+jwt", "jwk": jose.JSONWebKey{Key: rsaKey.Public()}}, claims()), false},
		"a shared key":               {sign(t, jose.HS256, []byte(strings.Repeat("k", 32)), fields{"typ": "dpop+jwt", "jwk": jwk}, claims()), false},
		"no signature":               {"eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6Im5vbmUifQ.e30.", false},
		"nonsense":                   {"x", false},
		"empty":                      {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			status, got := s.redeem(t, []string{tt.proof}, s.ledger(t, b, session))
			if ok := status == http.StatusOK; ok != tt.ok || !ok && (got["error"] != "invalid_dpop_proof" || got["access_token"] != nil) {
				t.Errorf("got %d %v", status, got)
			}
		})
	}
	if status, _ := s.redeem(t, []string{proof(), proof()}, s.ledger(t, b, session)); status != http.StatusBadRequest {
		t.Errorf("two proofs: %d", status)
	}
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil || !strings.Contains(w.Body.String(), `{event="proof_replayed"} 1`) {
		t.Errorf("not counted: %v", w.Body)
	}
}

func TestAssertionsAreChecked(t *testing.T) {
	s, b, session := signedIn(t)
	at := func(offset time.Duration) int64 { return time.Now().Add(offset).Unix() }
	signed := func(changes ...any) string { return asLedger(t, changes...)[5] }
	used := signed()
	redeem := func(t *testing.T, assertion string, pairs ...string) (int, fields) {
		return s.redeem(t, []string{prove(t, key(), "POST", "/oauth/token")}, s.ledger(t, b, session), append([]string{"client_assertion", assertion}, pairs...)...)
	}
	if status, got := redeem(t, used); status != http.StatusOK {
		t.Fatal(got)
	}
	public := testkit.AppKey.Public().(ed25519.PublicKey)
	for name, tt := range map[string]struct {
		assertion string
		ok        bool
	}{
		"plain":                      {signed(), true},
		"a clock that's a bit fast":  {signed("iat", at(12*time.Second), "nbf", at(12*time.Second)), true},
		"used before":                {used, false},
		"expired":                    {signed("exp", at(-time.Second)), false},
		"no end":                     {signed("exp", nil), false},
		"a far end":                  {signed("exp", at(time.Hour)), false},
		"from the future":            {signed("iat", at(62*time.Second)), false},
		"not valid yet":              {signed("nbf", at(62*time.Second)), false},
		"no jti":                     {signed("jti", nil), false},
		"with its type":              {sign(t, jose.EdDSA, testkit.AppKey, fields{"typ": "client-authentication+jwt"}, ledgerClaims()), true},
		"for the token endpoint":     {signed("aud", testkit.Issuer+"/oauth/token"), false},
		"for the PAR endpoint":       {signed("aud", testkit.Issuer+"/oauth/par"), false},
		"for a list":                 {signed("aud", []string{testkit.Issuer}), false},
		"for the other server":       {signed("aud", testkit.Other), false},
		"for nobody":                 {signed("aud", nil), false},
		"from another app":           {signed("iss", "notes"), false},
		"about another app":          {signed("sub", "notes"), false},
		"about an app without keys":  {signed("iss", "notes", "sub", "notes"), false},
		"another key":                {sign(t, jose.EdDSA, key(), nil, ledgerClaims()), false},
		"the public key as a secret": {sign(t, jose.HS256, []byte(public), nil, ledgerClaims()), false},
		"no signature":               {"eyJhbGciOiJub25lIn0.e30.", false},
	} {
		t.Run(name, func(t *testing.T) {
			status, got := redeem(t, tt.assertion)
			if ok := status == http.StatusOK; ok != tt.ok || !ok && (status != http.StatusUnauthorized || got["error"] != "invalid_client") {
				t.Errorf("got %d %v", status, got)
			}
		})
	}
	for name, pairs := range map[string][]string{
		"another client_id": {"client_id", "notes"},
		"another type":      {"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"},
		"a secret as well":  {"client_secret", testkit.Secret},
		"only a secret":     {"client_assertion", "", "client_assertion_type", "", "client_secret", testkit.Secret},
		"nothing":           {"client_assertion", "", "client_assertion_type", ""},
	} {
		if status, got := redeem(t, signed(), pairs...); status < 400 || got["access_token"] != nil {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
	// Two keys at once let an app change over. It also asks about tokens and ends them with its key.
	second := key()
	app := s.config.App("ledger")
	app.Keys = append(app.Keys, second.Public().(ed25519.PublicKey))
	if status, got := redeem(t, sign(t, jose.EdDSA, second, nil, ledgerClaims())); status != http.StatusOK {
		t.Errorf("a second key: %v", got)
	}
	if status, got := s.call(t, "/oauth/introspect", nil, append(asLedger(t), "token", "x")...); status != http.StatusOK || got["active"] != false {
		t.Errorf("introspection: %d %v", status, got)
	}
	if status, _ := s.call(t, "/oauth/revoke", nil, append(asLedger(t), "token", "x")...); status != http.StatusOK {
		t.Errorf("revocation: %d", status)
	}
}

func TestPushRefuses(t *testing.T) {
	s := start(t)
	status, got := s.call(t, "/oauth/par", nil, request("client_id", "tablet", "redirect_uri", "http://127.0.0.1/")...)
	if status != http.StatusUnauthorized {
		t.Errorf("a public app: %d %v", status, got)
	}
	for name, tt := range map[string]struct {
		pairs []string
		error string
	}{
		"a wrong secret": {[]string{
			"client_id", "notes", "redirect_uri", callback, "client_assertion", "", "client_assertion_type", "", "client_secret", "wrong",
		}, "invalid_client"},
		"without proof of the app":  {[]string{"client_assertion", "", "client_assertion_type", ""}, "invalid_client"},
		"proof for this endpoint":   {[]string{"client_assertion", asLedger(t, "aud", testkit.Issuer+"/oauth/par")[5]}, "invalid_client"},
		"another redirect URI":      {[]string{"redirect_uri", "https://evil.example.com/"}, "invalid_request"},
		"no redirect URI":           {[]string{"redirect_uri", ""}, "invalid_request"},
		"no PKCE":                   {[]string{"code_challenge", "", "code_challenge_method", ""}, "invalid_request"},
		"plain PKCE":                {[]string{"code_challenge_method", "plain"}, "invalid_request"},
		"another flow":              {[]string{"response_type", "code id_token"}, "unauthorized_client"},
		"no openid":                 {[]string{"scope", "email"}, "invalid_scope"},
		"a pushed request in one":   {[]string{"request_uri", "urn:ietf:params:oauth:request_uri:x"}, "invalid_request"},
		"a request object":          {[]string{"request", "eyJhbGciOiJub25lIn0.e30."}, "invalid_request"},
		"two names for one setting": {[]string{"REDIRECT_URI", "https://evil.example.com/", "redirect_uri", ""}, "invalid_request"},
	} {
		if status, got := s.call(t, "/oauth/par", nil, append(append(request(), asLedger(t)...), tt.pairs...)...); status < 400 || got["error"] != tt.error {
			t.Errorf("%s: %d %v, want %s", name, status, got, tt.error)
		}
	}
	mine := key()
	for _, name := range []string{"dpop_jkt", "DPOP_JKT"} {
		if _, got := s.call(t, "/oauth/par", []string{prove(t, mine, "POST", "/oauth/par")}, append(request(name, thumbprint(key())), asLedger(t)...)...); got["error"] != "invalid_dpop_proof" {
			t.Errorf("a proof of another key than %s names: %v", name, got)
		}
	}
	if status, _ := s.call(t, "/oauth/par", nil, append(request("state", strings.Repeat("x", 9<<10)), asLedger(t)...)...); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a huge one: %d", status)
	}
	twice := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/par", strings.NewReader("client_id=ledger&client_id=notes"))
	twice.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response, _ := s.RoundTrip(twice); response.StatusCode != http.StatusBadRequest {
		t.Errorf("a parameter twice: %d", response.StatusCode)
	}
	if status, _, _ := newBrowser(t, s.Server).get(testkit.Issuer + "/oauth/par"); status != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", status)
	}
}

func TestPushedRequestIsAnsweredOnce(t *testing.T) {
	s, b, session := signedIn(t)
	address := s.push(t, nil)
	// A browser may load the page twice. The first answer counts.
	first, second := b.enter(address), b.enter(address)
	b.open(second, session)
	if status := b.post(testkit.Issuer+"/api/requests/"+first+"/continue", fields{"session": session}, nil); status != http.StatusNotFound {
		t.Errorf("answered twice: %d", status)
	}
	refused := func(name, address string) {
		t.Helper()
		if status, next, _ := b.get(address); status != http.StatusBadRequest || next != nil {
			t.Errorf("%s: %d to %v", name, status, next)
		}
	}
	refused("used", address)
	refused("another app's", strings.Replace(s.push(t, nil), "client_id=ledger", "client_id=notes", 1))
	refused("no app's", strings.Replace(s.push(t, nil), "client_id=ledger", "x=y", 1))
	refused("made up", testkit.Issuer+"/authorize?client_id=ledger&request_uri=urn:ietf:params:oauth:request_uri:x")
	refused("any that's there twice", authorize()+"&state=again")
	refused("on a web server", testkit.Issuer+"/authorize?client_id=ledger&request_uri=https://ledger.example.com/request")

	// What the browser adds changes nothing.
	request := b.enter(s.push(t, nil) + "&scope=openid&state=evil&redirect_uri=https://evil.example.com/&max_age=0")
	time.Sleep(5 * time.Millisecond)
	b.open(request, session)

	// Without a push, the app is told.
	_, next, _ := b.get(authorize("client_id", "ledger", "redirect_uri", ledgerCallback))
	if next == nil || next.Host != "ledger.example.com" || next.Query().Get("error") != "invalid_request" {
		t.Errorf("a request that wasn't pushed: %v", next)
	}

	// A pushed request is checked again when it's opened.
	waiting := s.push(t, nil)
	s.config.App("ledger").RedirectURIs = []string{"https://new.example.com/"}
	refused("to an address that's no longer the app's", waiting)
}

func TestCodeIsBoundToItsKey(t *testing.T) {
	s, b, session := signedIn(t)
	mine := key()
	for name, address := range map[string]func() string{
		"by name":     func() string { return s.push(t, nil, "dpop_jkt", thumbprint(mine)) },
		"in capitals": func() string { return s.push(t, nil, "DPOP_JKT", thumbprint(mine)) },
		"by proof":    func() string { return s.push(t, []string{prove(t, mine, "POST", "/oauth/par")}) },
	} {
		if status, got := s.redeem(t, []string{prove(t, key(), "POST", "/oauth/token")}, b.open(b.enter(address()), session)); got["error"] != "invalid_grant" {
			t.Errorf("%s: another key: %d %v", name, status, got)
		}
		if status, got := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, b.open(b.enter(address()), session)); status != http.StatusOK {
			t.Errorf("%s: its key: %d %v", name, status, got)
		}
	}
	// A request that wasn't pushed can name a key too, and then a missing proof won't do either.
	for _, name := range []string{"dpop_jkt", "DPOP_JKT", "Dpop_Jkt"} {
		code := b.open(b.begin(name, thumbprint(mine)), session)
		if got := s.token(t, testkit.Secret, "code", code); got.Error != "invalid_grant" {
			t.Errorf("%s, without a proof: %+v", name, got)
		}
	}
}

// A public app has nothing but the key of its proofs, so its refresh token needs that one.
func TestPublicAppIsBoundToItsKey(t *testing.T) {
	s, b, session := signedIn(t)
	for _, app := range []string{"tablet", "phone"} { // phone needn't prove a key, but may
		mine := key()
		code := b.open(b.begin("client_id", app, "redirect_uri", phone[3]), session)
		_, got := s.call(t, "/oauth/token", []string{prove(t, mine, "POST", "/oauth/token")},
			"client_id", app, "grant_type", "authorization_code", "code", code, "redirect_uri", phone[3], "code_verifier", verifier)
		refresh, _ := got["refresh_token"].(string)
		if refresh == "" || got["token_type"] != "DPoP" {
			t.Fatalf("%s: %v", app, got)
		}
		renew := func(proofs ...string) fields {
			_, got := s.call(t, "/oauth/token", proofs, "client_id", app, "grant_type", "refresh_token", "refresh_token", refresh)
			return got
		}
		if got := renew(prove(t, key(), "POST", "/oauth/token")); got["error"] != "invalid_grant" {
			t.Errorf("%s: another key: %v", app, got)
		}
		if got := renew(); got["access_token"] != nil {
			t.Errorf("%s: no key: %v", app, got)
		}
		again := renew(prove(t, mine, "POST", "/oauth/token"))
		if again["access_token"] == nil {
			t.Errorf("%s: its key: %v", app, again)
		}
		// Only an app that may go without a proof gets a new refresh token each time, and using the old one ends its access.
		if replaced := again["refresh_token"] != nil; replaced != (app == "phone") {
			t.Errorf("%s: %v", app, again)
		}
		if got := renew(prove(t, mine, "POST", "/oauth/token")); (got["error"] == "invalid_grant") != (app == "phone") {
			t.Errorf("%s: the same refresh token again: %v", app, got)
		}
	}
}

// Proofs that were used are on disk, so neither a restart nor the other version during a swap takes one again.
func TestUsedProofsOutliveTheProcess(t *testing.T) {
	s, b, session := signedIn(t)
	code, spare := s.ledger(t, b, session), s.ledger(t, b, session)
	proof, app := prove(t, key(), "POST", "/oauth/token"), asLedger(t)
	if status, got := s.redeem(t, []string{proof}, code, app...); status != http.StatusOK {
		t.Fatal(got)
	}
	other := run(t, s.config)
	if _, got := other.redeem(t, []string{proof}, spare); got["error"] != "invalid_dpop_proof" {
		t.Errorf("the proof: %v", got)
	}
	if _, got := other.redeem(t, []string{prove(t, key(), "POST", "/oauth/token")}, spare, app...); got["error"] != "invalid_client" {
		t.Errorf("the assertion: %v", got)
	}
}

// Two servers each have a store of their own, so nothing begun at one can end at the other.
func TestServersShareNoSignIn(t *testing.T) {
	s, b, session := signedIn(t)
	_, c := testkit.Configs(t)
	second := run(t, c)
	at := func(address string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, strings.Replace(address, testkit.Issuer, testkit.Other, 1), nil)
		r.RequestURI = ""
		return r
	}
	if response, _ := second.RoundTrip(at(s.push(t, nil))); response.StatusCode != http.StatusBadRequest {
		t.Errorf("a pushed request opened at the other: %d", response.StatusCode)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {s.ledger(t, b, session)}, "redirect_uri": {ledgerCallback}, "code_verifier": {verifier}, "client_id": {"ledger"}, "client_assertion_type": {assertionType}}
	redeem := func(audience string) (int, string) {
		form.Set("client_assertion", asLedger(t, "aud", audience)[5])
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Other+"/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("DPoP", prove(t, key(), "POST", "", "htu", testkit.Other+"/oauth/token"))
		response, _ := second.RoundTrip(r)
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	if status, body := redeem(testkit.Issuer); !strings.Contains(body, "invalid_client") {
		t.Errorf("this one's assertion at the other: %d %s", status, body)
	}
	if status, body := redeem(testkit.Other); !strings.Contains(body, "invalid_grant") {
		t.Errorf("this one's code at the other: %d %s", status, body)
	}
}

// Changing the signing keys ends nothing but the ID tokens that a removed key signed.
func TestRotatingSigningKeys(t *testing.T) {
	s, b, session := signedIn(t)
	mine := key()
	_, strict := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token")}, s.ledger(t, b, session))
	legacy := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	kid := func(token string) string {
		parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256, jose.EdDSA})
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Signatures[0].Header.KeyID
	}
	// First the new keys sign, while apps can still check what the old ones signed.
	_, other := testkit.Configs(t)
	second, _ := rsa.GenerateKey(rand.Reader, 3072)
	keys := []*config.SigningKey{other.SigningKeys[0], {Signer: second, ID: "second", Algorithm: jose.RS256}}
	added := *s.config
	added.SigningKeys = append(slices.Clone(keys), s.config.SigningKeys...)
	during := run(t, &added)
	b.client.Transport = during
	between := during.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	if _, _, published := b.get(testkit.Issuer + "/keys"); kid(between.ID) == kid(legacy.ID) || !strings.Contains(published, kid(legacy.ID)) || !strings.Contains(published, kid(between.ID)) {
		t.Errorf("signed with %s, published %s", kid(between.ID), published)
	}

	// Then the old ones go.
	replaced := *s.config
	replaced.SigningKeys = keys
	after := run(t, &replaced)
	b.client.Transport = after

	if status, _ := after.userinfo(t, legacy.Access); status != http.StatusOK {
		t.Errorf("a bearer token from before: %d", status)
	}
	access := strict["access_token"].(string)
	if status, _, _ := after.person(t, "DPoP", access, prove(t, mine, "GET", "/userinfo", "ath", ath(access))); status != http.StatusOK {
		t.Errorf("a bound token from before: %d", status)
	}
	renewed := after.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", legacy.Refresh)
	if renewed.Access == "" || renewed.ID == "" {
		t.Errorf("renewing: %+v", renewed)
	}
	if _, got := after.call(t, "/oauth/token", []string{prove(t, mine, "POST", "/oauth/token")}, append(asLedger(t), "grant_type", "refresh_token", "refresh_token", strict["refresh_token"].(string))...); got["access_token"] == nil {
		t.Errorf("renewing with a key: %v", got)
	}
	b.open(b.begin(), session) // the sign-in in the browser

	if _, _, published := b.get(testkit.Issuer + "/keys"); kid(renewed.ID) == kid(legacy.ID) || !strings.Contains(published, kid(renewed.ID)) || strings.Contains(published, kid(legacy.ID)) {
		t.Errorf("the keys weren't replaced: %s", published)
	}
}
