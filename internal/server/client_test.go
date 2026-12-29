package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

const (
	callback = "https://notes.example.com/callback"
	verifier = "a-code-verifier-of-at-least-forty-three-characters"
)

// site is a running portal.
type site struct {
	*Server
	config *config.Config
}

func start(t *testing.T) *site {
	t.Helper()
	c := testkit.Servers(t, 1)[0]
	s := &site{run(t, c), c}
	s.seed(t)
	return s
}

func run(t *testing.T, c *config.Config) *Server {
	t.Helper()
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.causes(t)
		_ = s.store.Close()
	})
	return s
}

// logged returns what's logged from now on.
func logged(t *testing.T) *bytes.Buffer {
	t.Helper()
	out, before := &bytes.Buffer{}, slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	return out
}

// seed saves testkit's accounts.
func (s *site) seed(t *testing.T) {
	t.Helper()
	if err := s.store.Learn(t.Context(), testkit.Seed(t), nil); err != nil {
		t.Fatal(err)
	}
}

// use signs a line now, and pastes it.
func (s *site) use(t *testing.T, l facts.Line) {
	t.Helper()
	if status := newBrowser(t, s.Server).paste(testkit.Sign(t, l).Text); status != http.StatusOK {
		t.Fatalf("%s: %d", l.Purpose, status)
	}
}

// learn has the server learn a line that was signed elsewhere, or by an earlier version, which no portal checks.
func (s *site) learn(t *testing.T, l facts.Line) {
	t.Helper()
	if err := s.store.Learn(t.Context(), []facts.Line{testkit.Sign(t, l)}, nil); err != nil {
		t.Fatal(err)
	}
}

// approve signs what waits, as `symbolon approve` does, and returns how much that was.
func (s *site) approve(t *testing.T) int {
	t.Helper()
	pending, err := s.store.Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pending {
		if p.Line.Purpose == facts.StartOver { // the approver adds every block it knows
			blocks, err := s.store.Learned(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range blocks[p.Account] {
				p.Line.Lifts = append(p.Line.Lifts, b.ID)
			}
		}
		if _, err := s.store.Enter(t.Context(), testkit.Sign(t, p.Line)); err != nil {
			t.Fatal(err)
		}
	}
	return len(pending)
}

// RoundTrip lets a client reach the server without a network.
func (s *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	in := r.Clone(r.Context())
	in.Host, in.RequestURI = r.URL.Host, r.URL.RequestURI()
	if in.Body == nil {
		in.Body = http.NoBody
	}
	s.Public.ServeHTTP(w, in)
	response := w.Result()
	response.Request = r
	return response, nil
}

// browser is one browser, with its own cookies.
type browser struct {
	t      *testing.T
	client *http.Client
}

func newBrowser(t *testing.T, s *Server) *browser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &browser{t, &http.Client{Transport: s, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

// get returns the status, where it redirects to, and the body.
func (b *browser) get(address string) (int, *url.URL, string) {
	b.t.Helper()
	response, err := b.client.Get(address)
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	next, _ := response.Location()
	return response.StatusCode, next, string(body)
}

// post sends JSON and reads the answer into out.
func (b *browser) post(address string, in, out any) int {
	b.t.Helper()
	raw, _ := json.Marshal(in)
	response, err := b.client.Post(address, "application/json", bytes.NewReader(raw))
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			b.t.Fatalf("%s: %v in %s", address, err, body)
		}
	}
	return response.StatusCode
}

type fields = map[string]any

type prompt struct {
	ID      string `json:"id"`
	Options any    `json:"options"`
}

// visit opens a page, which gives the browser its cookie.
func (b *browser) visit(address string) { b.get(address) }

func (b *browser) prove(origin, action, target string, key *testkit.Passkey) fields {
	b.t.Helper()
	path, ask := "/api/sign-in/ask", any(nil)
	if action != "" {
		path, ask = "/api/confirm/ask", fields{"action": action, "target": target}
	}
	var p prompt
	if status := b.post(origin+path, ask, &p); status != http.StatusOK {
		b.t.Fatalf("asking for a passkey: %d", status)
	}
	return fields{"id": p.ID, "answer": json.RawMessage(key.Answer(b.t, origin, p.Options))}
}

// signIn uses a passkey at origin and returns the status and session.
func (b *browser) signIn(origin string, key *testkit.Passkey) (int, string) {
	b.t.Helper()
	b.visit(origin + "/")
	var out struct{ Session string }
	status := b.post(origin+"/api/sign-in", b.prove(origin, "", "", key), &out)
	return status, out.Session
}

// signInFor uses a passkey to answer one app's request, as the sign-in page does, and returns the session.
func (b *browser) signInFor(request string, key *testkit.Passkey) string {
	b.t.Helper()
	var p prompt
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/ask", nil, &p); status != http.StatusOK {
		b.t.Fatalf("asking for a passkey: %d", status)
	}
	var out struct{ Session string }
	if status := b.post(testkit.Issuer+"/api/sign-in", fields{"request": request, "id": p.ID, "answer": json.RawMessage(key.Answer(b.t, testkit.Issuer, p.Options))}, &out); status != http.StatusOK {
		b.t.Fatalf("signing in: %d", status)
	}
	return out.Session
}

// paste enters a line at the portal.
func (b *browser) paste(line string) int {
	b.t.Helper()
	return b.post(testkit.Portal+"/api/lines/use", fields{"line": line}, nil)
}

// join makes a passkey with a link's secret, which then waits for approval.
func (b *browser) join(invite string) (int, *testkit.Passkey) {
	b.t.Helper()
	b.visit(testkit.Portal + "/join")
	var p prompt
	if status := b.post(testkit.Portal+"/api/invites/begin", fields{"invite": invite}, &p); status != http.StatusOK {
		return status, nil
	}
	key := testkit.NewPasskey()
	return b.finish(invite, p, key), key
}

// finish sends what the device made for a link's prompt.
func (b *browser) finish(invite string, p prompt, key *testkit.Passkey) int {
	b.t.Helper()
	return b.post(testkit.Portal+"/api/invites/add", fields{
		"invite": invite, "name": "Laptop", "id": p.ID, "answer": json.RawMessage(key.Register(b.t, testkit.Portal, p.Options)),
	}, nil)
}

// invite returns the secret that a signed line gives.
func (b *browser) invite(who string, replace bool) string {
	b.t.Helper()
	l := testkit.Sign(b.t, facts.Line{Purpose: facts.Invite, Who: who, Replace: replace})
	var out struct{ Invite string }
	if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": l.Text}, &out); status != http.StatusOK {
		b.t.Fatalf("a line for %s: %d", who, status)
	}
	return out.Invite
}

// member returns a browser and the passkey of someone who just registered it.
func (s *site) member(t *testing.T, email string) (*browser, *testkit.Passkey) {
	t.Helper()
	b := newBrowser(t, s.Server)
	status, key := b.join(b.invite(email, false))
	if status != http.StatusOK || s.approve(t) != 1 {
		t.Fatalf("a passkey for %s: %d", email, status)
	}
	return b, key
}

// authorize returns the address an app sends people to. Pairs change its parameters; an empty value removes one.
func authorize(pairs ...string) string {
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {"notes"}, "redirect_uri": {callback}, "response_type": {"code"}, "state": {"state"}, "nonce": {"nonce"},
		"scope":          {"openid profile email offline_access"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	for i := 0; i < len(pairs); i += 2 {
		q.Set(pairs[i], pairs[i+1])
		if pairs[i+1] == "" {
			q.Del(pairs[i])
		}
	}
	return testkit.Issuer + "/authorize?" + q.Encode()
}

// begin opens an app's sign-in and returns the request's ID.
func (b *browser) begin(pairs ...string) string {
	b.t.Helper()
	status, next, body := b.get(authorize(pairs...))
	if status != http.StatusSeeOther && status != http.StatusFound || next.Path != "/login" { // the older binaries send a 302
		b.t.Fatalf("authorize: %d to %v: %s", status, next, body)
	}
	return next.Query().Get("request")
}

// open signs a session in to the app behind request and returns the code.
func (b *browser) open(request, session string) string {
	b.t.Helper()
	var out struct{ Next string }
	if status := b.post(testkit.Issuer+"/api/requests/"+request+"/continue", fields{"session": session}, &out); status != http.StatusOK {
		b.t.Fatalf("continue: %d", status)
	}
	_, next, body := b.get(testkit.Issuer + out.Next)
	if next == nil || next.Query().Get("code") == "" {
		b.t.Fatalf("callback: %v %s", next, body)
	}
	if q := next.Query(); q.Get("state") != "state" || q.Get("iss") != testkit.Issuer {
		b.t.Errorf("wrong state or iss: %v", next)
	}
	return next.Query().Get("code")
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	ID      string `json:"id_token"`
	Scope   string `json:"scope"`
	Error   string `json:"error"`
	Why     string `json:"error_description"`
}

// token is an app calling the token endpoint. Pairs change the parameters.
func (s *Server) token(t *testing.T, secret string, pairs ...string) tokens {
	t.Helper()
	return trade(t, s, secret, pairs...)
}

// trade is token at whatever runs there.
func trade(t *testing.T, at http.RoundTripper, secret string, pairs ...string) tokens {
	t.Helper()
	q := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	client := "notes"
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i] == "client" {
			client = pairs[i+1]
			continue
		}
		q.Set(pairs[i], pairs[i+1])
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token", strings.NewReader(q.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(client, secret)
	response, err := at.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	var out tokens
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// userinfo returns the status and claims an access token gives.
func (s *Server) userinfo(t *testing.T, token string) (int, fields) {
	t.Helper()
	return about(t, s, token)
}

// about is userinfo at whatever runs there.
func about(t *testing.T, at http.RoundTripper, token string) (int, fields) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testkit.Issuer+"/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	response, err := at.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	var claims fields
	_ = json.NewDecoder(response.Body).Decode(&claims) // an error has no JSON
	return response.StatusCode, claims
}

// keysOn lists the passkeys the portal shows.
func (b *browser) keysOn() []string {
	var answer struct {
		Portal struct{ Passkeys []struct{ ID string } }
	}
	_, _, body := b.get(testkit.Portal + "/api/portal")
	_ = json.Unmarshal([]byte(body), &answer) // someone signed out has no keys
	var keys []string
	for _, key := range answer.Portal.Passkeys {
		keys = append(keys, key.ID)
	}
	return keys
}
