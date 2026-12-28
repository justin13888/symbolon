package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/testkit"
)

// recording has what this server answered to a set of requests before zitadel/oidc made way for its own code, and has to go on answering.
const recording = "testdata/recorded.txt"

// tape sends requests and writes the answers down, without what differs each time.
type tape struct {
	*site
	t       *testing.T
	browser *browser
	kept    *sql.DB
	out     strings.Builder
}

var (
	anyJWT  = regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`)
	anyName = regexp.MustCompile(`[A-Z2-7]{26,}`)
	anyLong = regexp.MustCompile(`x{100,}`)
	anyHash = regexp.MustCompile(`[0-9a-f]{64}`)
	anySID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// plain replaces what's random by what it is.
func plain(text string) string {
	text = anyName.ReplaceAllStringFunc(text, func(name string) string { return fmt.Sprintf("<%d random letters>", len(name)) })
	text = anyHash.ReplaceAllString(text, "<hash>")
	return anyLong.ReplaceAllString(anyJWT.ReplaceAllString(text, "<JWT>"), "<many x>")
}

// sorted writes JSON with its names in order, which mean the same in any, and numbers as they came.
func (p *tape) sorted(text string) string {
	p.t.Helper()
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		p.t.Fatalf("%v: %s", err, text)
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	return strings.TrimSpace(out.String())
}

// idToken checks what's random or a time in an ID token, and writes down the rest.
func (p *tape) idToken(token, access, code string) {
	p.t.Helper()
	parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256, jose.EdDSA})
	if err != nil {
		p.t.Fatal(err)
	}
	algorithm := jose.SignatureAlgorithm(parsed.Signatures[0].Header.Algorithm)
	key := p.config.SigningKey(algorithm)
	payload, err := parsed.Verify(key.Public())
	if err != nil || parsed.Signatures[0].Header.KeyID != key.ID {
		p.t.Fatalf("signed by another key: %v", err)
	}
	var claims fields
	if err := json.Unmarshal(payload, &claims); err != nil {
		p.t.Fatal(err)
	}
	half := func(of string) string {
		if algorithm == jose.EdDSA {
			sum := sha512.Sum512([]byte(of))
			return base64.RawURLEncoding.EncodeToString(sum[:32])
		}
		sum := sha256.Sum256([]byte(of))
		return base64.RawURLEncoding.EncodeToString(sum[:16])
	}
	for name, want := range map[string]string{"at_hash": access, "c_hash": code} {
		if got, there := claims[name]; there && got == half(want) {
			claims[name] = "<half the hash>"
		}
	}
	now, issued, used := float64(time.Now().Unix()), claims["iat"].(float64), claims["auth_time"].(float64)
	if issued <= now && now-issued < 60 && used <= issued && now-used < 60 {
		claims["exp"], claims["iat"], claims["auth_time"] = claims["exp"].(float64)-issued, "<now>", "<now>"
	}
	if sid, _ := claims["sid"].(string); anySID.MatchString(sid) {
		claims["sid"] = "<its sid>"
	}
	header, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	text, _ := json.Marshal(claims)
	fmt.Fprintf(&p.out, "  ID token: %s %s\n", strings.Replace(p.sorted(string(header)), key.ID, "<its key>", 1), p.sorted(string(text)))
}

// send makes a request, and writes the answer down. It returns the answer's fields, and where it redirects to.
func (p *tape) send(title string, r *http.Request) (fields, *url.URL) {
	p.t.Helper()
	response, err := p.browser.client.Do(r)
	if err != nil {
		p.t.Fatal(err)
	}
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(response.Body)
	next, _ := response.Location()
	fmt.Fprintf(&p.out, "\n%s\n  %d", plain(title), response.StatusCode)
	for _, name := range []string{"Content-Type", "Cache-Control", "Pragma", "Retry-After", "WWW-Authenticate", "Location"} {
		for _, value := range response.Header.Values(name) {
			if value != map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache"}[name] {
				fmt.Fprintf(&p.out, "\n  %s: %s", name, plain(value))
			}
		}
	}
	p.out.WriteString("\n")
	body, answer := raw.String(), fields{}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(raw.Bytes(), &answer)
		body = p.sorted(body)
		if lasts, _ := answer["expires_in"].(float64); lasts > 580 && lasts < 600 {
			body = strings.Replace(body, fmt.Sprintf(`"expires_in":%v`, lasts), `"expires_in":"<almost 600>"`, 1)
		}
		if ends, there := answer["exp"].(float64); there {
			body = strings.Replace(body, fmt.Sprintf(`"exp":%.0f`, ends), `"exp":"<a time>"`, 1)
		}
		for _, key := range p.config.SigningKeys {
			public, _ := jose.JSONWebKey{Key: key.Public()}.MarshalJSON()
			var parts map[string]string
			_ = json.Unmarshal(public, &parts)
			body = strings.ReplaceAll(body, key.ID, fmt.Sprintf("<the %s key>", key.Algorithm))
			for _, part := range []string{"x", "n"} {
				if parts[part] != "" {
					body = strings.ReplaceAll(body, parts[part], "<its "+part+">")
				}
			}
		}
	}
	if body = strings.TrimSpace(body); body != "" && !strings.HasPrefix(body, "<") {
		fmt.Fprintf(&p.out, "  %s\n", plain(body))
	}
	if next != nil && next.Path == "/login" { // the last release may be who answers it
		var data string
		if err := p.kept.QueryRowContext(p.t.Context(), "SELECT data FROM requests WHERE id = ?", next.Query().Get("request")).Scan(&data); err != nil {
			p.t.Fatal(err)
		}
		fmt.Fprintf(&p.out, "  stored: %s\n", plain(p.sorted(data)))
	}
	return answer, next
}

// with returns the values with some changed, and a title that says so. "-name" removes one, and "#" is only for the title.
func with(values url.Values, changes ...string) (url.Values, string) {
	all, title := url.Values{}, ""
	for name, value := range values {
		all[name] = value
	}
	for _, change := range changes {
		title += " " + change
		if strings.HasPrefix(change, "#") {
			continue
		}
		name, value, _ := strings.Cut(change, "=")
		if removed, ok := strings.CutPrefix(name, "-"); ok {
			all.Del(removed)
			continue
		}
		all[name] = []string{value}
	}
	return all, title
}

// get opens a page of the issuer's in the browser.
func (p *tape) get(path string, values url.Values, changes ...string) *url.URL {
	p.t.Helper()
	all, title := with(values, changes...)
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodGet, testkit.Issuer+path+"?"+all.Encode(), nil)
	r.RequestURI = ""
	_, next := p.send("GET "+path+title, r)
	return next
}

// post sends an app's form. Changes may set the headers DPoP and Authorization.
func (p *tape) post(path string, values url.Values, changes ...string) fields {
	p.t.Helper()
	all, title := with(values, changes...)
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodPost, testkit.Issuer+path, nil)
	r.RequestURI = ""
	for _, header := range []string{"DPoP", "Authorization"} {
		if all.Has(header) {
			r.Header.Set(header, all.Get(header))
			all.Del(header)
		}
	}
	r.Body = http.NoBody
	if text := all.Encode(); text != "" {
		body, _ := http.NewRequestWithContext(p.t.Context(), http.MethodPost, testkit.Issuer, strings.NewReader(text))
		r.Body, r.ContentLength = body.Body, body.ContentLength
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	answer, _ := p.send("POST "+path+title, r)
	if id, _ := answer["id_token"].(string); id != "" {
		p.idToken(id, answer["access_token"].(string), all.Get("code"))
	}
	return answer
}

// values reads a query.
func values(query string) url.Values {
	all, _ := url.ParseQuery(query)
	return all
}

// TestRecordedRequests fails on any answer that's no longer the same. UPDATE_RECORDED=1 writes them down anew, for a change that's meant.
func TestRecordedRequests(t *testing.T) {
	s, b, session := signedIn(t)
	db, err := sql.Open("sqlite", s.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	p := &tape{site: s, t: t, browser: b, kept: db}
	p.metadata()
	p.asking()
	p.pushing()
	p.answering(session)
	p.trading(session)
	p.leaving(session)
	p.failing()

	got := p.out.String()
	if os.Getenv("UPDATE_RECORDED") != "" {
		if err := os.WriteFile(recording, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(recording)
	if err != nil {
		t.Fatal(err)
	}
	before, now := strings.Split(string(want), "\n\n"), strings.Split(got, "\n\n")
	for i := range max(len(before), len(now)) {
		if i >= len(before) || i >= len(now) || before[i] != now[i] {
			t.Fatalf("answer %d was\n%s\nand is\n%s", i, strings.Join(before[min(i, len(before)):min(i+1, len(before))], ""), strings.Join(now[min(i, len(now)):min(i+1, len(now))], ""))
		}
	}
}

// metadata asks what this server can do.
func (p *tape) metadata() {
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/keys"} {
		p.get(path, nil)
	}
}

// oddities are changes to a good sign-in request, which an app sends by way of the browser or pushes.
func (p *tape) oddities() [][]string {
	hint := func(what string, key any, changes ...any) []string {
		return []string{"id_token_hint=" + sign(p.t, jose.EdDSA, key, nil, change(fields{"iss": testkit.Issuer, "sub": "1", "aud": "notes", "exp": 1}, changes...)), "#" + what}
	}
	own := p.config.SigningKey(jose.EdDSA).Signer
	return [][]string{
		{},
		{"-response_type"},
		{"response_type="},
		{"response_type=token"},
		{"response_type=id_token"},
		{"response_type=code id_token"},
		{"response_type=id_token token"},
		{"response_type=id_token", "response_mode=query"},
		{"response_type=id_token", "response_mode=form_post"},
		{"response_type=code id_token", "response_mode=fragment"},
		{"-scope"},
		{"scope="},
		{"scope=email"},
		{"scope=openid"},
		{"scope=openid  email made_up"},
		{"scope=openid phone address openid"},
		{"scope=OPENID"},
		{"prompt="},
		{"prompt=none"},
		{"prompt=none login"},
		{"prompt=none "},
		{"prompt=login"},
		{"prompt=consent select_account"},
		{"prompt=login consent", "max_age=60"},
		{"max_age="},
		{"max_age=0"},
		{"max_age=3600"},
		{"max_age=-1"},
		{"max_age=x"},
		{"max_age=99999999999999999999"},
		{"max_age=x", "scope="},
		{"response_mode="},
		{"response_mode=query"},
		{"response_mode=fragment"},
		{"response_mode=form_post"},
		{"-code_challenge"},
		{"-code_challenge", "-code_challenge_method"},
		{"-code_challenge_method"},
		{"code_challenge_method=plain"},
		{"code_challenge_method=S512"},
		{"request=x"},
		{"request=x", "scope=email"},
		{"request="},
		{"request_uri="},
		{"request_uri=https://notes.example.com/request"},
		{"-state"},
		{"-nonce"},
		{"state=a b&c=d<é\"/+%"},
		{"state=a b&c=d<é\"/+%", "scope=email"},
		hint("expired", own), hint("someone else", own, "sub", "2"), hint("nobody", own, "sub", nil), hint("without exp", own, "exp", nil),
		hint("another issuer", own, "iss", "https://evil.example.com"), hint("no issuer", own, "iss", nil), hint("a number as issuer", own, "iss", 1), hint("another key", key()),
		{"id_token_hint=x"},
		{"id_token_hint="},
		{"id_token_hint=" + sign(p.t, jose.HS256, []byte(strings.Repeat("k", 32)), nil, fields{"iss": testkit.Issuer, "sub": "1"}), "#HS256"},
		{"id_token_hint=" + sign(p.t, jose.RS256, p.config.SigningKey(jose.RS256).Signer, fields{"kid": p.config.SigningKey(jose.RS256).ID}, fields{"iss": testkit.Issuer, "sub": "1"}), "#RS256"},
		{"display=popup", "ui_locales=fr xx", "acr_values=gold", "login_hint=ben", "claims={}", "made_up=x"},
		{"-scope", "SCOPE=openid"},
		{"redirect_uri=https://evil.example.com/"},
		{"redirect_uri=https://evil.example.com/", "max_age=x"},
		{"-redirect_uri"},
		{"redirect_uri="},
		{"response_type=x", "scope=", "prompt=none login", "id_token_hint=x"},
		{"response_type=x", "scope=email", "id_token_hint=x"},
		{"code_challenge_method=S512", "id_token_hint=x"},
		{"state=" + strings.Repeat("x", 40000)},
	}
}

// asking opens sign-in requests, good and bad.
func (p *tape) asking() {
	base := values(strings.TrimPrefix(authorize(), testkit.Issuer+"/authorize?"))
	odd := "https://notes.example.com/callback?b=2&a=1&iss=x&%69ss=y&state=mine&e=%7E+~"
	p.config.App("notes").RedirectURIs = append(p.config.App("notes").RedirectURIs, odd)
	for _, changes := range p.oddities() {
		p.get("/authorize", base, changes...)
	}
	p.config.App("phone").RedirectURIs = append(p.config.App("phone").RedirectURIs, "http://phone.localhost:8000/")
	phone := func(uri string, more ...string) []string {
		return append([]string{"client_id=phone", "redirect_uri=" + uri}, more...)
	}
	for _, changes := range [][]string{
		{"client_id=nobody"},
		{"-client_id"},
		{"-client_id", "-redirect_uri"},
		{"client_id=nobody", "-redirect_uri"},
		{"redirect_uri=https://notes.example.com:8443/callback"},
		{"redirect_uri=" + odd},
		{"redirect_uri=" + odd, "scope=email"},
		{"redirect_uri=" + odd, "response_mode=fragment"},
		{"client_id=short", "redirect_uri=https://short.example.com/callback", "-code_challenge", "-code_challenge_method"},
		{"client_id=short", "redirect_uri=https://short.example.com/callback", "-code_challenge"},
		{"client_id=ledger", "redirect_uri=" + ledgerCallback},
		{"client_id=mail", "redirect_uri=https://mail.example.com/callback"},
		phone("http://127.0.0.1:49152/"), phone("http://127.0.0.1:49152/", "scope=email"), phone("http://127.0.0.1/"), phone("http://127.0.0.1:49152/?x=1"),
		phone("http://localhost:49152/"), phone("com.example.phone:/callback"), phone("com.example.phone:/callback", "scope=email"), phone("com.example.phone:/callback", "response_mode=fragment"), phone("com.example.phone:/other"),
		phone("http://127.0.0.1:49152/", "-code_challenge", "-code_challenge_method"),
		phone("http://phone.localhost:8000/"), phone("http://phone.localhost:8001/"),
		{"dpop_jkt=some-key"},
		{"dpop_jkt="},
		{"state=1", "STATE=2"},
		{"request_uri=urn:ietf:params:oauth:request_uri:x"},
	} {
		p.get("/authorize", base, changes...)
	}
	p.post("/authorize", base)
}

// asMail is how the app "mail" proves itself.
var asMail = url.Values{"client_id": {"mail"}, "client_secret": {testkit.Secret}}

// pushing pushes the same requests, whose errors come as JSON.
func (p *tape) pushing() {
	base := values(strings.TrimPrefix(authorize(), testkit.Issuer+"/authorize?"))
	base.Set("redirect_uri", "https://mail.example.com/callback")
	base.Set("client_id", "mail")
	base.Set("client_secret", testkit.Secret)
	for _, changes := range p.oddities() {
		answer := p.post("/oauth/par", base, changes...)
		if uri, _ := answer["request_uri"].(string); uri != "" {
			p.get("/authorize", url.Values{"client_id": {"mail"}, "request_uri": {uri}})
		}
	}
	proof := func(changes ...any) string {
		return "DPoP=" + prove(p.t, testkit.AppKey, "POST", "/oauth/par", changes...)
	}
	for _, changes := range [][]string{
		{"client_secret=wrong"},
		{"client_id=nobody"},
		{"client_id=phone", "-client_secret"},
		{"Authorization=Basic eDp5"},
		{proof()},
		{proof(), "dpop_jkt=another"},
		{proof(), "dpop_jkt=" + thumbprint(testkit.AppKey)},
		{proof("htm", "GET"), "#another method"},
		{"DPoP=x"},
		{"dpop_jkt=some-key"},
	} {
		p.post("/oauth/par", base, changes...)
	}
}

// answering has people continue, or not.
func (p *tape) answering(session string) {
	begin := func(changes ...string) string {
		all, _ := with(values(strings.TrimPrefix(authorize(), testkit.Issuer+"/authorize?")), changes...)
		_, next, body := p.browser.get(testkit.Issuer + "/authorize?" + all.Encode())
		if next == nil || next.Path != "/login" {
			p.t.Fatalf("got %v: %s", next, body)
		}
		return next.Query().Get("request")
	}
	callback := func(id string) { p.get("/authorize/callback", url.Values{"id": {id}}) }
	login := func(id string) { p.get("/login", url.Values{"request": {id}}) }
	api := func(what, id string, in fields) string {
		body, _ := json.Marshal(in)
		r, _ := http.NewRequestWithContext(p.t.Context(), http.MethodPost, testkit.Issuer+"/api/requests/"+id+"/"+what, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		answer, _ := p.send("POST /api/requests/ID/"+what, r)
		next, _ := answer["next"].(string)
		return next
	}
	p.get("/authorize/callback", nil)
	callback("x")
	login(begin("prompt=none")) // before the app was ever opened
	id := begin("state=a b&c")
	callback(id)
	api("continue", id, fields{"session": session})
	callback(id)
	callback(id)
	id = begin("prompt=none")
	login(id)
	callback(id)
	login(begin("prompt=none", "id_token_hint="+sign(p.t, jose.EdDSA, p.config.SigningKey(jose.EdDSA).Signer, nil, fields{"iss": testkit.Issuer, "sub": "2"})))
	id = begin("client_id=phone", "redirect_uri=http://127.0.0.1:1/", "prompt=none")
	login(id)
	for _, changes := range [][]string{{}, {"-state"}, {"client_id=phone", "redirect_uri=com.example.phone:/callback"}, {"redirect_uri=" + p.config.App("notes").RedirectURIs[1]}} {
		id = begin(changes...)
		api("cancel", id, nil)
		id = begin(changes...)
		api("continue", id, fields{"session": session})
		callback(id)
	}
	id = begin("client_id=phone", "redirect_uri=com.example.phone:/callback")
	api("continue", id, fields{"session": session})
	apps := p.config.Apps
	p.config.Apps = slices.DeleteFunc(slices.Clone(apps), func(app *config.App) bool { return app.ID == "phone" })
	callback(id)
	p.config.Apps = apps
}

// trading takes codes and tokens to every endpoint that knows them.
func (p *tape) trading(session string) {
	form := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code_verifier": {verifier}, "client_id": {"notes"}, "client_secret": {testkit.Secret}}
	code := func(pairs ...string) string { return "code=" + p.browser.open(p.browser.begin(pairs...), session) }
	good := p.post("/oauth/token", form, code())
	for _, scope := range []string{"openid", "openid profile", "openid email", "openid offline_access phone"} {
		answer := p.post("/oauth/token", form, code("scope", scope, "nonce", ""))
		p.post("/userinfo", nil, "access_token="+answer["access_token"].(string))
	}
	p.config.App("notes").LegacyWithoutPKCE = true
	for _, changes := range [][]string{
		{"-code"},
		{"code=x"},
		{code(), "redirect_uri=https://notes.example.com/other"},
		{code(), "-redirect_uri"},
		{code(), "code_verifier=" + strings.Repeat("y", 43)},
		{code(), "code_verifier=x"},
		{code(), "-code_verifier"},
		{code("code_challenge", "", "code_challenge_method", "")},
		{code("code_challenge", "", "code_challenge_method", ""), "-code_verifier"},
		{code(), "client_secret=wrong"},
		{code(), "client_id=nobody"},
		{code(), "client_id=short"},
		{code(), "Authorization=Basic eDp5"},
		{code(), "-client_secret", "Authorization=Basic eDp5"},
		{code("dpop_jkt", "another")},
		{code(), "DPoP=x"},
		{"-grant_type"},
		{"grant_type=password"},
		{"grant_type=a\"b"},
	} {
		p.post("/oauth/token", form, changes...)
	}
	p.config.App("notes").LegacyWithoutPKCE = false

	renew := func(token any, changes ...string) fields {
		return p.post("/oauth/token", form, append([]string{"grant_type=refresh_token", "-code_verifier", "-redirect_uri", "refresh_token=" + token.(string)}, changes...)...)
	}
	next := renew(good["refresh_token"])
	renew(next["refresh_token"], "scope=openid admin")
	renew(next["refresh_token"], "client_id=short")
	next = renew(next["refresh_token"], "scope=openid  email")
	renew(good["refresh_token"], "client_id=short")
	renew("x")
	renew("", "-refresh_token")
	for _, app := range []string{"mail", "notes", "phone"} {
		changes := []string{"client_id=" + app, "token=" + next["access_token"].(string)}
		if app == "phone" {
			changes = append(changes, "-client_secret")
		}
		p.post("/oauth/introspect", asMail, changes...)
	}
	ask := func(scheme, token string) { p.post("/userinfo", nil, "Authorization="+scheme+" "+token) }
	ask("Bearer", next["access_token"].(string))
	ask("DPoP", next["access_token"].(string))
	ask("Bearer", "x")
	p.post("/userinfo", nil)
	p.get("/userinfo", nil, "access_token=x")

	renew(good["refresh_token"]) // used, so it ends the next one too
	renew(next["refresh_token"])

	// A public app, whose tokens another app may ask about.
	bare := func(app, code string) []string {
		return []string{"client_id=" + app, "-client_secret", "redirect_uri=http://127.0.0.1:1/", code}
	}
	device := []string{"client_id", "phone", "redirect_uri", "http://127.0.0.1:1/"}
	answer := p.post("/oauth/token", form, bare("phone", code(device...))...)
	p.post("/oauth/introspect", asMail, "token="+answer["access_token"].(string))
	p.post("/oauth/revoke", asMail, "token="+answer["access_token"].(string))
	p.post("/oauth/revoke", nil, "client_id=phone", "token="+answer["access_token"].(string))
	p.post("/oauth/introspect", asMail, "token="+answer["access_token"].(string))
	p.post("/oauth/revoke", asMail, "client_secret=wrong")

	// The strict form: tokens bound to a key.
	device[1] = "tablet"
	mine := key()
	proof := func(path string, changes ...any) string {
		return "DPoP=" + prove(p.t, mine, "POST", path, changes...)
	}
	p.post("/oauth/token", form, bare("tablet", code(device...))...)
	answer = p.post("/oauth/token", form, append(bare("tablet", code(device...)), proof("/oauth/token"))...)
	access := answer["access_token"].(string)
	p.post("/userinfo", nil, "Authorization=DPoP "+access, proof("/userinfo", "ath", ath(access)))
	p.post("/userinfo", nil, "Authorization=DPoP "+access, proof("/userinfo"))
	ask("DPoP", access)
	ask("Bearer", access)
	renew(answer["refresh_token"], "client_id=tablet", "-client_secret")
	renew(answer["refresh_token"], "client_id=tablet", "-client_secret", "DPoP="+prove(p.t, key(), "POST", "/oauth/token"))
	renew(answer["refresh_token"], "client_id=tablet", "-client_secret", proof("/oauth/token"))

	machine := url.Values{"grant_type": {"client_credentials"}, "client_id": {"backup"}, "client_secret": {testkit.Secret}, "audience": {"notes"}}
	p.post("/oauth/introspect", asMail, "client_id=notes", "token="+p.post("/oauth/token", machine)["access_token"].(string))
	p.post("/oauth/token", machine, "client_secret=wrong")
	p.post("/oauth/token", machine, "audience=mail")
}

// leaving signs people out.
func (p *tape) leaving(session string) {
	id := p.token(p.t, testkit.Secret, "code", p.browser.open(p.browser.begin(), session)).ID
	home := "post_logout_redirect_uri=https://notes.example.com/"
	p.config.App("phone").PostLogoutRedirectURIs = []string{"http://127.0.0.1/bye?x=1"}
	hint := func(changes ...any) string {
		return "id_token_hint=" + sign(p.t, jose.EdDSA, p.config.SigningKey(jose.EdDSA).Signer, nil, change(fields{"iss": testkit.Issuer, "sub": "1", "aud": "notes", "azp": "notes", "exp": 1}, changes...))
	}
	for _, changes := range [][]string{
		{},
		{"state=mine"},
		{"client_id=nobody"},
		{"client_id=notes", home},
		{"client_id=notes", "post_logout_redirect_uri=https://evil.example.com/"},
		{home},
		{"id_token_hint=x"},
		{"id_token_hint=" + id, "client_id=mail"},
		{"id_token_hint=" + id, "post_logout_redirect_uri=https://evil.example.com/"},
		{hint("azp", nil), "client_id=notes", "#no azp"},
		{hint("azp", "nobody"), "#azp nobody"},
		{hint("iss", "https://evil.example.com"), "#another issuer"},
		{"id_token_hint=" + sign(p.t, jose.EdDSA, key(), nil, fields{"iss": testkit.Issuer, "sub": "1", "azp": "notes"}), "#another key"},
		{"client_id=phone", "post_logout_redirect_uri=http://127.0.0.1:1/bye?x=1"},
		{"client_id=phone", "post_logout_redirect_uri=http://127.0.0.1:1/other"},
		{hint("sub", "2"), home, "#someone else"},
		{hint("sub", nil), home, "#nobody"},
		{"id_token_hint=" + id, home, "state=a b&c", "ui_locales=fr xx", "logout_hint=ben"},
		{hint(), home},
		{hint("azp", nil), home, "#no azp"},
		{"client_id=notes", home},
		{"client_id=notes", home, "state=mine"},
		{home, "state=mine"},
		{"client_id=phone", "post_logout_redirect_uri=http://127.0.0.1:1/bye?x=1", "state=s"},
		{"client_id=phone", "post_logout_redirect_uri=http://127.0.0.1:1/bye?x=1"},
	} {
		p.get("/end_session", nil, changes...)
	}
	p.post("/end_session", nil, home)
}

// failing asks for what needs the database when it's gone.
func (p *tape) failing() {
	base := values(strings.TrimPrefix(authorize(), testkit.Issuer+"/authorize?"))
	hint := "id_token_hint=" + sign(p.t, jose.EdDSA, p.config.SigningKey(jose.EdDSA).Signer, nil, fields{"iss": testkit.Issuer, "sub": "1"})
	_ = p.store.Close()
	p.get("/authorize", base)
	p.get("/authorize", base, "request_uri=urn:ietf:params:oauth:request_uri:x")
	p.get("/authorize/callback", nil, "id=x")
	p.get("/end_session", nil, "client_id=notes")
	p.get("/end_session", nil, hint)
	p.post("/oauth/token", asMail, "client_id=notes", "grant_type=authorization_code", "code=x")
	p.post("/oauth/token", asMail, "client_id=notes", "grant_type=refresh_token", "refresh_token=x")
	p.post("/oauth/token", asMail, "client_id=backup", "grant_type=client_credentials", "audience=notes")
	p.post("/oauth/introspect", asMail, "token=x")
	p.post("/oauth/revoke", asMail, "token=x")
	p.post("/userinfo", nil, "access_token=x")
	base.Set("redirect_uri", "https://mail.example.com/callback")
	p.post("/oauth/par", base, "client_id=mail", "client_secret="+testkit.Secret)
}
