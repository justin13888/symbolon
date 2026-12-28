package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// listener is an app's end of the back channel.
type listener struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	heard  []string
}

// listen starts one that takes what it gets, until told to answer something else.
func listen(t *testing.T, serve func(http.Handler) *httptest.Server) *listener {
	t.Helper()
	l := &listener{status: http.StatusOK}
	l.Server = serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.URL.RawQuery == "app=1" {
			l.heard = append(l.heard, r.PostFormValue("logout_token"))
		}
		w.Header().Set("Location", "/elsewhere?app=1")
		w.WriteHeader(l.status)
	}))
	t.Cleanup(l.Close)
	return l
}

// answer sets what it says from now on.
func (l *listener) answer(status int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.status = status
}

// tokens returns what it got so far.
func (l *listener) tokens() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.heard)
}

// about returns whom the tokens so far, for the app "notes", are about, sorted: a person, and a sid if there's one. It fails for a token that an app would refuse.
func (l *listener) about(t *testing.T, c *config.Config) (all []string) {
	t.Helper()
	seen := map[any]bool{}
	for _, token := range l.tokens() {
		header, claims := readLogout(t, c, "notes", token)
		now, issued := float64(time.Now().Unix()), claims["iat"].(float64)
		if header.ExtraHeaders["typ"] != "logout+jwt" || claims["iss"] != c.Issuer || fmt.Sprint(claims["aud"]) != "[notes]" ||
			issued > now || issued < now-60 || claims["exp"] != issued+120 || seen[claims["jti"]] || claims["jti"] == nil ||
			fmt.Sprint(claims["events"]) != "map[http://schemas.openid.net/event/backchannel-logout:map[]]" {
			t.Errorf("a logout token: %v %v", header, claims)
		}
		seen[claims["jti"]] = true
		if _, there := claims["nonce"]; there {
			t.Error("it has a nonce, as an ID token")
		}
		who := claims["sub"].(string)
		if sid, there := claims["sid"].(string); there {
			who += " " + sid
		}
		all = append(all, who)
	}
	slices.Sort(all)
	return all
}

// readLogout checks a token's signature, with the key and algorithm that the app's ID tokens have.
func readLogout(t *testing.T, c *config.Config, app, token string) (jose.Header, fields) {
	t.Helper()
	algorithm := c.App(app).Algorithm()
	parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{algorithm})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parsed.Verify(c.SigningKey(algorithm).Public())
	if err != nil {
		t.Fatal(err)
	}
	var claims fields
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return parsed.Signatures[0].Header, claims
}

// announcing starts a server that tells the app "notes" of logouts, where l listens.
func announcing(t *testing.T, l *listener) *site {
	t.Helper()
	c := testkit.Servers(t, 1)[0]
	c.App("notes").BackchannelLogoutURI = l.URL + "/logout?app=1"
	s := &site{run(t, c), c}
	s.seed(t)
	s.announce(t)
	return s
}

// announce runs what tells apps until the test ends.
func (s *site) announce(t *testing.T) {
	t.Helper()
	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.apps.Announce(ctx)
	}()
	t.Cleanup(func() { stop(); <-done })
}

// counts reports whether the metrics have a line.
func (s *site) counts(t *testing.T, line string) bool {
	t.Helper()
	w := httptest.NewRecorder()
	if err := s.events.Write(w, nil); err != nil {
		t.Fatal(err)
	}
	return strings.Contains(w.Body.String(), line+"\n")
}

// sidOf returns the claim in an ID token.
func sidOf(t *testing.T, c *config.Config, app, token string) string {
	t.Helper()
	_, claims := readLogout(t, c, app, token)
	sid, _ := claims["sid"].(string)
	if len(sid) != 32 {
		t.Fatalf("sid %q in %v", sid, claims)
	}
	return sid
}

// A blocked person is out of an app that has a session of its own within seconds, also if their sign-in here had ended by itself long ago.
func TestBlockReachesApps(t *testing.T) {
	l := listen(t, httptest.NewServer)
	s := announcing(t, l)
	ada, adaKey := s.admin(t)
	ada.signIn(testkit.Issuer, adaKey)
	account := testkit.Accounts()[1]
	account.Apps = map[string][]string{"notes": {}, "phone": {}}
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &account})
	ben, benKey := s.member(t, "ben@example.com")
	_, session := ben.signIn(testkit.Issuer, benKey)
	sid := sidOf(t, s.config, "notes", s.token(t, testkit.Secret, "code", ben.open(ben.begin(), session)).ID)
	ben.open(ben.begin("client_id", "phone", "redirect_uri", "http://127.0.0.1:1/"), session) // which has no address
	ada.block(testkit.Portal, "2", adaKey)
	wait(t, func() bool { return len(l.tokens()) == 2 })
	if got := l.about(t, s.config); !slices.Equal(got, []string{"2", "2 " + sid}) {
		t.Errorf("told about %q, not %q", got, sid)
	}
	wait(t, func() bool { return s.counts(t, `symbolon_logouts_total{app="notes",result="taken"} 2`) })

	if status := ada.post(testkit.Portal+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusOK || s.approve(t) != 1 {
		t.Fatalf("unblocking: %d", status)
	}
	_, session = ben.signIn(testkit.Issuer, benKey)
	ben.open(ben.begin(), session)
	s.write(t, "UPDATE sessions SET expires = 1 WHERE person = '2'; UPDATE grants SET expires = 1 WHERE person = '2'")
	if err := s.store.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	ada.block(testkit.Portal, "2", adaKey)
	wait(t, func() bool { return len(l.tokens()) == 3 })
	if got := l.about(t, s.config); !slices.Equal(got[:2], []string{"2", "2"}) {
		t.Errorf("after the sign-in expired, told about %q", got)
	}
}

// With several servers, each tells its own apps of a block or an ended session, wherever that was done.
func TestBlockElsewhereReachesApps(t *testing.T) {
	l := listen(t, httptest.NewServer)
	a, b := testkit.Configs(t)
	b.App("notes").BackchannelLogoutURI = l.URL + "?app=1"
	first, second := upgraded(t, a, b)
	first.seed(t)
	ada, adaKey := first.admin(t)
	first.talk(t)
	second.announce(t)
	there := newBrowser(t, second.Server)
	begin := func() (session string) {
		t.Helper()
		_, session = there.signIn(testkit.Other, adaKey)
		request := strings.Replace(authorize(), testkit.Issuer, testkit.Other, 1)
		_, next, _ := there.get(request)
		if status := there.post(testkit.Other+"/api/requests/"+next.Query().Get("request")+"/continue", fields{"session": session}, nil); status != http.StatusOK {
			t.Fatalf("continue: %d", status)
		}
		return session
	}
	begin()
	session := begin()
	first.talk(t)
	in := ada.prove(testkit.Portal, "end-session", "auth2.example.com "+session, adaKey)
	in["session"], in["where"] = session, "auth2.example.com"
	if status := ada.post(testkit.Portal+"/api/sessions/end", in, nil); status != http.StatusOK {
		t.Fatalf("ending it: %d", status)
	}
	first.talk(t)
	wait(t, func() bool { return len(l.tokens()) == 1 })
	if got := l.about(t, b); got[0] != "1 "+store.SID(session, "notes") {
		t.Errorf("one session ended, and it told about %q", got)
	}
	if err := first.store.Learn(t.Context(), nil, []facts.Refusal{{Kind: facts.Block, Account: "1", ID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}}); err != nil {
		t.Fatal(err)
	}
	first.talk(t)
	wait(t, func() bool { return len(l.tokens()) == 3 })
	if got := l.about(t, b); !slices.Contains(got, "1") {
		t.Errorf("blocked elsewhere, and it told about %q", got)
	}
}

// Signing out here or from an app reaches the apps of that sign-in, and no others.
func TestSignOutReachesApps(t *testing.T) {
	l := listen(t, httptest.NewServer)
	s := announcing(t, l)
	b, key := s.member(t, "ada@example.com")
	other := newBrowser(t, s.Server)
	begin := func(b *browser) (who, session string, got tokens) {
		t.Helper()
		_, session = b.signIn(testkit.Issuer, key)
		got = s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
		return "1 " + sidOf(t, s.config, "notes", got.ID), session, got
	}
	begin(other)
	first, _, got := begin(b)
	b.get(testkit.Issuer + "/end_session?id_token_hint=" + got.ID)
	wait(t, func() bool { return len(l.tokens()) == 1 })
	if told := l.about(t, s.config); told[0] != first {
		t.Errorf("signed out from an app: %q, not %q", told, first)
	}
	second, session, _ := begin(b)
	if status := b.post(testkit.Issuer+"/api/sign-out", fields{"session": session}, nil); status != http.StatusOK {
		t.Fatalf("signing out: %d", status)
	}
	wait(t, func() bool { return len(l.tokens()) == 2 })
	if told := l.about(t, s.config); !slices.Contains(told, second) {
		t.Errorf("signed out here: %q, not %q", told, second)
	}
}

// An app that's down, or answers anything but that it took the token, gets another later. If it never takes one, the log and metrics say so.
func TestAppThatIsDownIsToldLater(t *testing.T) {
	l := listen(t, httptest.NewServer)
	l.answer(http.StatusInternalServerError)
	out := logged(t)
	s := announcing(t, l)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	b.open(b.begin(), session)
	sid := store.SID(session, "notes")
	if err := s.store.EndSession(t.Context(), "1", session); err != nil {
		t.Fatal(err)
	}
	failed := func(times int) func() bool {
		return func() bool {
			return s.counts(t, fmt.Sprintf(`symbolon_logouts_total{app="notes",result="failed"} %d`, times))
		}
	}
	// A redirect could lead anywhere, so it isn't followed, and it means no.
	for i, status := range []int{http.StatusInternalServerError, http.StatusBadRequest, http.StatusTemporaryRedirect, http.StatusSeeOther, http.StatusAccepted} {
		wait(t, failed(i+1))
		if got := len(l.tokens()); got != i+1 {
			t.Fatalf("%d attempts for %d, before it's time", got, status)
		}
		next := []int{http.StatusBadRequest, http.StatusTemporaryRedirect, http.StatusSeeOther, http.StatusAccepted, http.StatusNoContent}[i]
		l.answer(next)
		s.write(t, "UPDATE logouts SET next = 0")
	}
	wait(t, func() bool { return s.counts(t, `symbolon_logouts_total{app="notes",result="taken"} 1`) })
	s.write(t, "UPDATE logouts SET next = 0")
	if got := l.about(t, s.config); len(got) != 6 || got[0] != "1 "+sid || got[5] != got[0] {
		t.Errorf("told %q", got)
	}

	l.answer(http.StatusInternalServerError)
	_, session = b.signIn(testkit.Issuer, key)
	b.open(b.begin(), session)
	if err := s.store.EndSession(t.Context(), "1", session); err != nil {
		t.Fatal(err)
	}
	wait(t, failed(6))
	s.write(t, "UPDATE logouts SET expires = 1")
	wait(t, func() bool {
		return s.counts(t, `symbolon_logouts_total{app="notes",result="missed"} 1`) && s.counts(t, `symbolon_events_total{event="logout_missed"} 1`)
	})
	if !strings.Contains(out.String(), `"event":"logout_missed","person":"1","app":"notes","sid":"`+store.SID(session, "notes")+`"`) {
		t.Errorf("the log doesn't say who: %s", out)
	}
	if got := len(l.tokens()); got != 7 {
		t.Errorf("it got %d", got)
	}
}

// An app that never answers, or that something else answers for, takes nothing and holds nobody up.
func TestAppMustProveItselfAndAnswer(t *testing.T) {
	stranger := listen(t, httptest.NewTLSServer)
	good := listen(t, httptest.NewServer)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	c := testkit.Servers(t, 1)[0]
	c.App("notes").BackchannelLogoutURI = stranger.URL + "?app=1"
	c.App("phone").BackchannelLogoutURI = slow.URL
	c.App("tablet").BackchannelLogoutURI = good.URL + "?app=1"
	s := &site{run(t, c), c}
	s.seed(t)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	b.open(b.begin(), session)
	for _, app := range []string{"phone", "tablet"} {
		b.open(b.begin("client_id", app, "redirect_uri", "http://127.0.0.1:1/"), session)
	}
	if err := s.store.EndSession(t.Context(), "1", session); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	s.announce(t)
	wait(t, func() bool { return len(good.tokens()) == 1 })
	if took := time.Since(began); took > 4*time.Second {
		t.Errorf("another app held it up for %v", took)
	}
	wait(t, func() bool { return s.counts(t, `symbolon_logouts_total{app="notes",result="failed"} 1`) })
	if got := stranger.tokens(); len(got) > 0 {
		t.Error("something with a certificate of its own got a token")
	}
	wait(t, func() bool { return s.counts(t, `symbolon_logouts_total{app="phone",result="failed"} 1`) })
	if took := time.Since(began); took > 9*time.Second {
		t.Errorf("it waited %v for an answer", took)
	}
}

// Whoever has a logout token must not be able to use it as an ID token, though the same key signed it.
func TestLogoutTokenIsNoIDToken(t *testing.T) {
	l := listen(t, httptest.NewServer)
	s := announcing(t, l)
	b, key := s.member(t, "ada@example.com")
	_, session := b.signIn(testkit.Issuer, key)
	b.open(b.begin(), session)
	if err := s.store.EndSession(t.Context(), "1", session); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { return len(l.tokens()) == 1 })
	token := l.tokens()[0]
	_, session = b.signIn(testkit.Issuer, key)
	access := s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).Access
	for _, more := range []string{"", "&client_id=notes"} {
		if status, next, _ := b.get(testkit.Issuer + "/end_session?id_token_hint=" + token + more); status != http.StatusBadRequest {
			t.Errorf("signing out with it: %d to %v", status, next)
		}
	}
	if status, _ := s.userinfo(t, access); status != http.StatusOK {
		t.Errorf("it signed someone out: %d", status)
	}
	if status, _ := s.userinfo(t, token); status != http.StatusUnauthorized {
		t.Errorf("it's an access token: %d", status)
	}
	if status, next, _ := b.get(authorize("id_token_hint", token, "prompt", "none")); next == nil || next.Query().Get("error") == "" {
		t.Errorf("signing in with it as a hint: %d to %v", status, next)
	}
	// What an app checks of an ID token (Core section 3.1.3.7), with the nonce that it sent.
	_, claims := readLogout(t, s.config, "notes", token)
	for _, name := range []string{"nonce", "azp", "auth_time", "at_hash"} {
		if _, there := claims[name]; there {
			t.Errorf("it has %s", name)
		}
	}
}

// An app's own log has only the sid. It leads to the sign-in and the passkey, and two apps can't compare theirs.
func TestSidLeadsToTheSignIn(t *testing.T) {
	out := logged(t)
	s, b, session := signedIn(t)
	first := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	sid := sidOf(t, s.config, "notes", first.ID)
	again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
	if got := sidOf(t, s.config, "notes", again.ID); got != sid {
		t.Errorf("a renewal changed it from %s to %s", sid, got)
	}
	if got := sidOf(t, s.config, "notes", s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).ID); got != sid {
		t.Errorf("another visit changed it from %s to %s", sid, got)
	}
	device := "http://127.0.0.1:1/"
	_, answer := postForm(t, s.Server, "/oauth/token", nil, "client_id", "phone", "grant_type", "authorization_code",
		"code", b.open(b.begin("client_id", "phone", "redirect_uri", device), session), "redirect_uri", device, "code_verifier", verifier)
	other := sidOf(t, s.config, "phone", answer["id_token"].(string))
	if other == sid || strings.Contains(first.ID+out.String(), "sid\":\""+session) || sid == session {
		t.Errorf("two apps got %s and %s for session %s", sid, other, session)
	}

	if err := s.store.EndSession(t.Context(), "1", session); err != nil { // the log is all that's left
		t.Fatal(err)
	}
	keys, err := s.store.Passkeys(t.Context(), "1")
	if err != nil || len(keys) != 1 {
		t.Fatalf("%d passkeys, %v", len(keys), err)
	}
	for app, sid := range map[string]string{"notes": sid, "phone": other} {
		found := 0
		for line := range strings.Lines(out.String()) {
			var said fields
			if json.Unmarshal([]byte(line), &said) != nil || said["sid"] != sid {
				continue
			}
			found++
			if said["event"] != "app_opened" || said["app"] != app || said["person"] != "1" || said["session"] != session || said["passkey"] != store.PasskeyHash(keys[0].ID) {
				t.Errorf("%s leads to %v", sid, said)
			}
		}
		if found == 0 {
			t.Errorf("nothing says what %s is", sid)
		}
	}
}

// TestLogoutsBesideTheRealThing has the last release end sessions and block someone while it shares databases with this version, whose apps
// still hear of it. Then it goes back, and what the last release did alone reaches the apps once this version runs again.
func TestLogoutsBesideTheRealThing(t *testing.T) {
	released, this := versions(t)
	l := listen(t, httptest.NewTLSServer)
	trusted := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(trusted, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", trusted)
	a, b := testkit.Configs(t)
	file := strings.TrimSuffix(a.Database, ".db") + ".toml"
	plain, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	told := strings.Replace(string(plain), "name = \"Notes\"\n", fmt.Sprintf("name = \"Notes\"\nbackchannel_logout_uri = %q\n", l.URL+"?app=1"), 1)
	starts := func(binary, text string) [2]*process {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return launch(t, [2]string{binary, binary}, a, b)
	}
	old := starts(released, string(plain))
	keys := map[string]*testkit.Passkey{}
	for id, name := range map[string]string{"1": "ada", "2": "ben", "3": "cyd", "4": "dee"} {
		keys[name] = join(t, released, old, id, name)
	}
	ada := old[0].browse()
	ada.signIn(testkit.Portal, keys["ada"])
	opens := func(at *process, name string) string {
		t.Helper()
		b := at.browse()
		_, session := b.signIn(testkit.Issuer, keys[name])
		b.open(b.begin(), session)
		return store.SID(session, "notes")
	}
	hears := func(when string, count int, want ...string) {
		t.Helper()
		wait(t, func() bool { return len(l.tokens()) >= count })
		got := l.about(t, a)
		for _, one := range want {
			if !slices.Contains(got, one) || len(got) != count {
				t.Errorf("%s, the app heard of %q, not %q", when, got, one)
			}
		}
	}
	ben := opens(old[0], "ben") // before this version ever ran
	now := starts(this, told)
	cyd := opens(old[0], "cyd")
	ada.block(testkit.Portal, "2", keys["ada"])
	hears("blocked by the old one", 2, "2", "2 "+ben)
	ada.block(testkit.Portal, "3", keys["ada"])
	hears("signed in and blocked by the old one", 4, "3", "3 "+cyd)

	now[0].stop()
	now[1].stop()
	dee := opens(old[0], "dee")
	ada.block(testkit.Portal, "4", keys["ada"])
	old[0].stop()
	old[1].stop()
	now = starts(this, told)
	atEase(t, now)
	hears("up again", 6, "4", "4 "+dee)
}
