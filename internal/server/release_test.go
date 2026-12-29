package server

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// versions returns the binary of the last release, which `mise run last-release` fetches, and one of this version.
func versions(t *testing.T) (released, this string) {
	t.Helper()
	if released = os.Getenv("RELEASED"); released == "" {
		t.Skip("RELEASED names no binary of the last release")
	}
	return released, build(t, "v0.7.0")
}

// alike reports whether the release that versions returns has devices, joins and machines' keys, as this version does. They came with 0.7.0-rc.2.
func alike() bool { return strings.HasPrefix(os.Getenv("RELEASE"), "v0.7.0-rc.2") }

// build returns a binary of this version, but for what's changed in some files: old and new text by path.
func build(t *testing.T, version string, changed ...[3]string) string {
	t.Helper()
	dir, replace := t.TempDir(), map[string]string{}
	for i, one := range changed {
		path, err := filepath.Abs(one[0])
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || strings.Count(string(raw), one[1]) != 1 {
			t.Fatalf("no place for the change in %s: %v", path, err)
		}
		replace[path] = filepath.Join(dir, fmt.Sprintf("%d.go", i))
		if err := os.WriteFile(replace[path], []byte(strings.Replace(string(raw), one[1], one[2], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	overlay, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	listed, binary := filepath.Join(dir, "overlay.json"), filepath.Join(dir, "symbolon")
	if err := os.WriteFile(listed, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	flags := "-X github.com/justin13888/symbolon/internal/server.Version=" + version
	if out, err := exec.Command("go", "build", "-overlay", listed, "-ldflags", flags, "-o", binary, "../../cmd/symbolon").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return binary
}

// next returns a made-up next version, whose accounts have a colour.
func next(t *testing.T) string {
	t.Helper()
	const field = "	Email    string `json:\"email,omitempty\" toml:\"email,omitempty\"`\n"
	return build(t, "v0.8.0",
		[3]string{"../accounts/accounts.go", field, field + "	Colour string `json:\"colour,omitempty\" toml:\"colour,omitempty\"`\n"},
		[3]string{"../facts/reads.go", "	{Restricted, (*Line).restricts},\n", "	{Restricted, (*Line).restricts},\n	{\"colour\", func(l *Line) bool { return l.Account != nil && l.Account.Colour != \"\" }},\n"},
		[3]string{"../approve/approve.go", `{"email", ascii(a.Email)},`, `{"email", ascii(a.Email)}, {"colour", ascii(a.Colour)},`})
}

// process is a server of either version, on its own.
type process struct {
	t                *testing.T
	portal           string // its URL
	public, internal string // addresses
	running          *exec.Cmd
}

// launch starts two servers that are peers, on the databases of testkit's configurations, each with a binary.
func launch(t *testing.T, binaries [2]string, configs ...*config.Config) (both [2]*process) {
	t.Helper()
	hosts := [2]string{loopback(), loopback()}
	for i, c := range configs {
		p := &process{t: t, portal: c.Portal.URL, public: hosts[i] + ":8080", internal: hosts[i] + ":9090"}
		raw, err := os.ReadFile(strings.TrimSuffix(c.Database, ".db") + ".toml")
		if err != nil {
			t.Fatal(err)
		}
		text := strings.NewReplacer("peer.invalid", hosts[1-i], "[link]\n", fmt.Sprintf("[link]\nlisten = \"%s:9443\"\n", hosts[i])).Replace(string(raw))
		if c.Beta.DeviceJoin {
			text = "beta = { device_join = true }\n" + text
		}
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, fmt.Appendf(nil, "listen = %q\ninternal_listen = %q\n%s", p.public, p.internal, text), 0o600); err != nil {
			t.Fatal(err)
		}
		log := &bytes.Buffer{}
		p.running = exec.Command(binaries[i], "serve", "--config", path)
		p.running.Stdout, p.running.Stderr = log, log
		if err := p.running.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			p.stop()
			if t.Failed() {
				lines := slices.DeleteFunc(strings.SplitAfter(log.String(), "\n"), func(line string) bool { return strings.Contains(line, "weaker than") })
				t.Logf("%s at %s:\n%s", binaries[i], p.portal, strings.Join(lines, ""))
			}
		})
		both[i] = p
	}
	for _, p := range both {
		wait(t, func() bool { return p.ask("/healthz") != "" })
	}
	return both
}

// stop ends it, as a deploy does in the end.
func (p *process) stop() {
	_ = p.running.Process.Kill()
	_ = p.running.Wait()
}

// ask returns what the internal port answers, with a line break, or nothing if it doesn't.
func (p *process) ask(path string) string {
	response, err := http.Get("http://" + p.internal + path)
	if err != nil {
		return ""
	}
	defer response.Body.Close() //nolint:errcheck // a test
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		return ""
	}
	return string(body) + "\n"
}

// RoundTrip reaches it by name, as its proxy does.
func (p *process) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.Host, in.URL.Scheme, in.URL.Host = r.URL.Host, "http", p.public
	response, err := http.DefaultTransport.RoundTrip(in)
	if err == nil {
		response.Request = r
	}
	return response, err
}

// browse returns a new browser.
func (p *process) browse() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{p.t, &http.Client{Transport: p, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// approval runs one version's `symbolon approve` with every server, and returns what it shows. It fails if anything is refused.
func approval(t *testing.T, binary string, servers [2]*process, more ...string) (shown []map[string]any) {
	t.Helper()
	out, said, err := approving(t, binary, servers, more...)
	if err != nil || strings.Contains(said, "didn't") || strings.Contains(said, "refused") || strings.Contains(said, "NO EFFECT") {
		t.Fatalf("%s %q: %v: %s", binary, more, err, said)
	}
	if slices.Contains(more, "--show") {
		if err := json.Unmarshal(out, &shown); err != nil {
			t.Fatalf("%v in %s", err, out)
		}
	}
	return shown
}

// approving runs one version's `symbolon approve` with every server, and returns what it prints and what it says beside that.
func approving(t *testing.T, binary string, servers [2]*process, more ...string) (out []byte, says string, err error) {
	t.Helper()
	key := filepath.Join(t.TempDir(), "line.key")
	if err := os.WriteFile(key, []byte(testkit.LineKey().Encode()), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"approve", "--key", key}, more...)
	for _, p := range servers {
		portal, _ := url.Parse(p.portal)
		tunnel := httptest.NewServer(&httputil.ReverseProxy{Transport: p, Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(portal) }})
		defer tunnel.Close()
		args = append(args, "--server", p.portal+"="+tunnel.URL)
	}
	command, said := exec.Command(binary, args...), &bytes.Buffer{}
	command.Stderr = said
	out, err = command.Output()
	return out, said.String(), err
}

// approves signs the only thing that waits.
func approves(t *testing.T, binary string, servers [2]*process, more ...string) {
	t.Helper()
	shown := approval(t, binary, servers, append(more, "--show")...)
	if len(shown) != 1 {
		t.Fatalf("%d things wait: %v", len(shown), shown)
	}
	approval(t, binary, servers, append(more, "--approve", shown[0]["hash"].(string))...)
}

// join gives someone an account, and a passkey that one version's command approves.
func join(t *testing.T, binary string, servers [2]*process, id, name string) *testkit.Passkey {
	t.Helper()
	account := &accounts.Account{ID: id, Username: name, Name: name, Email: name + "@example.com", Admin: name == "ada", Apps: map[string][]string{"notes": {"reader"}, "phone": {}}}
	b := servers[0].browse()
	if status := b.paste(testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: account}).Text); status != http.StatusOK {
		t.Fatalf("an account for %s: %d", name, status)
	}
	status, key := b.join(b.invite(name, false))
	if status != http.StatusOK {
		t.Fatalf("a passkey for %s: %d", name, status)
	}
	approves(t, binary, servers)
	return key
}

// agree waits until both servers say that they're in step, and fails if either waits for a baseline.
func agree(t *testing.T, servers [2]*process) {
	t.Helper()
	for i, peer := range []string{testkit.Other, testkit.Issuer} {
		inStep := fmt.Sprintf("symbolon_peer_in_step{peer=%q} 1\n", strings.TrimPrefix(peer, "https://"))
		wait(t, func() bool { return strings.Contains(servers[i].ask("/metrics"), inStep) })
	}
	atEase(t, servers)
}

// atEase fails if a server waits for a baseline.
func atEase(t *testing.T, servers [2]*process) {
	t.Helper()
	for _, p := range servers {
		if !strings.Contains(p.ask("/metrics"), "symbolon_waiting 0\n") {
			t.Errorf("%s waits for a baseline", p.portal)
		}
	}
}

// TestUpgradeWithTheRealThing swaps the last release for this version, with both on the same databases for a while, goes back, and up
// again. Nobody signs in again, whoever is kept out stays out, and it takes no baseline.
func TestUpgradeWithTheRealThing(t *testing.T) {
	released, this := versions(t)
	a, b := testkit.Configs(t)
	old := launch(t, [2]string{released, released}, a, b)
	version, _, _ := strings.Cut(os.Getenv("RELEASE"), "@")
	if !strings.Contains(old[0].ask("/metrics"), fmt.Sprintf("symbolon_build_info{version=%q} 1\n", version)) {
		t.Fatalf("that isn't %q", version)
	}
	keys := map[string]*testkit.Passkey{}
	for id, name := range map[string]string{"1": "ada", "2": "ben", "3": "cyd", "4": "dee"} {
		keys[name] = join(t, released, old, id, name)
	}
	ada, app := old[0].browse(), old[0].browse()
	ada.signIn(testkit.Portal, keys["ada"])
	ada.block(testkit.Portal, "3", keys["ada"])
	_, session := app.signIn(testkit.Issuer, keys["ada"])
	held := trade(t, old[0], testkit.Secret, "code", app.open(app.begin(), session))
	mine := key()
	_, bound := postForm(t, old[0], "/oauth/token", []string{prove(t, mine, "POST", "/oauth/token")}, "client_id", "phone", "grant_type", "authorization_code",
		"code", app.open(app.begin("client_id", "phone", "redirect_uri", phone[3]), session), "redirect_uri", phone[3], "code_verifier", verifier)
	agree(t, old)
	// signedIn fails unless the app still works at every one, with what another one gave it, and the browser needs no passkey. What's bound to a
	// key is worth nothing without it.
	signedIn := func(when string, at ...*process) {
		t.Helper()
		for _, p := range at {
			if status, _ := about(t, p, held.Access); status != http.StatusOK {
				t.Errorf("%s, an access token gets %d", when, status)
			}
			next := trade(t, p, testkit.Secret, "grant_type", "refresh_token", "refresh_token", held.Refresh)
			if next.Access == "" || next.Refresh == "" {
				t.Fatalf("%s, a refresh token gets %+v", when, next)
			}
			held = next
			renew := func(proofs ...string) (got fields) {
				_, got = postForm(t, p, "/oauth/token", proofs, "client_id", "phone", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(bound["refresh_token"]))
				return got
			}
			for _, proofs := range [][]string{nil, {prove(t, key(), "POST", "/oauth/token")}} {
				if got := renew(proofs...); got["access_token"] != nil {
					t.Errorf("%s, a bound refresh token works without its key", when)
				}
			}
			if bound = renew(prove(t, mine, "POST", "/oauth/token")); bound["refresh_token"] == nil {
				t.Fatalf("%s, a bound refresh token gets %v", when, bound)
			}
			app.client.Transport = p
			// The first time, only the old one has shown a page.
			_, step, _ := app.get(testkit.Issuer + "/login?request=" + app.begin("prompt", "none"))
			if _, step, _ = app.get(testkit.Issuer + step.RequestURI()); step == nil || !step.Query().Has("code") {
				t.Errorf("%s, a silent sign-in for no more than before leads to %v", when, step)
			}
			app.open(app.begin(), session)
		}
	}
	// signsOut returns a browser where Ben and then Ada opened the app, which then revoked Ada's token, all at one of them.
	signsOut := func(at *process) *browser {
		t.Helper()
		b := at.browse()
		for _, name := range []string{"ben", "ada"} {
			_, session := b.signIn(testkit.Issuer, keys[name])
			got := trade(t, at, testkit.Secret, "code", b.open(b.begin(), session))
			if name == "ada" {
				if status, _ := postForm(t, at, "/oauth/revoke", nil, "client_id", "notes", "client_secret", testkit.Secret, "token", got.Access); status != http.StatusOK {
					t.Fatalf("revoking: %d", status)
				}
			}
		}
		return b
	}
	// staysOut fails if the app then gets Ben at this version, without a page.
	staysOut := func(when string, b *browser, at *process) {
		t.Helper()
		b.client.Transport = at
		_, step, _ := b.get(testkit.Issuer + "/login?request=" + b.begin("prompt", "none"))
		if step == nil || step.Query().Get("error") != "login_required" {
			t.Errorf("%s, a silent sign-in after the app revoked its token leads to %v", when, step)
		}
	}

	// Beside each other.
	now := launch(t, [2]string{this, this}, a, b)
	atEase(t, now)
	for _, both := range [][2]*process{old, now} {
		everyone(t, "during the swap", keys, "ada ben dee", both[0], both[1])
	}
	signedIn("during the swap", now[0], old[0], now[0])
	staysOut("during the swap", signsOut(old[0]), now[0])
	ada.block(testkit.Portal, "4", keys["ada"])
	if signsIn(t, now[0], testkit.Issuer, keys["dee"]) {
		t.Error("whom the old one blocks gets in at the new one")
	}
	ada.client.Transport = now[0]
	ada.block(testkit.Portal, "2", keys["ada"])
	if signsIn(t, old[0], testkit.Issuer, keys["ben"]) {
		t.Error("whom the new one blocks gets in at the old one")
	}
	unblock := func(who string) {
		t.Helper()
		if status := ada.post(testkit.Portal+"/api/changes/suggest", fields{"unblock": who}, nil); status != http.StatusOK {
			t.Fatalf("asking to unblock %s: %d", who, status)
		}
	}
	unblock("2")
	approves(t, this, now)
	if !signsIn(t, old[0], testkit.Issuer, keys["ben"]) {
		t.Error("whom the new one lets in again is kept out at the old one")
	}
	t.Run("both busy", func(t *testing.T) {
		for i := range 8 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				for range 20 {
					if !signsIn(t, [][2]*process{old, now}[i%2][0], testkit.Issuer, keys["ben"]) {
						t.Error("a sign-in failed")
					}
				}
			})
		}
	})
	agree(t, old)
	agree(t, now)

	// The new one alone, then back.
	old[0].stop()
	old[1].stop()
	keys["eve"] = join(t, this, now, "5", "eve")
	agree(t, now)
	everyone(t, "after the upgrade", keys, "ada ben eve", now[0], now[1])
	signedIn("after the upgrade", now[0])
	now[0].stop()
	now[1].stop()
	old = launch(t, [2]string{released, released}, a, b)
	agree(t, old)
	everyone(t, "after going back", keys, "ada ben eve", old[0], old[1])
	signedIn("after going back", old[0])
	left := signsOut(old[0])
	ada.client.Transport = old[0]
	unblock("4")
	approves(t, released, old)
	agree(t, old)
	old[0].stop()
	old[1].stop()

	now = launch(t, [2]string{this, this}, a, b)
	agree(t, now)
	everyone(t, "up again", keys, "ada ben dee eve", now[0], now[1])
	signedIn("up again", now[0])
	staysOut("up again", left, now[0])
}

// TestNewDatabaseGoesBackToTheRealThing has the last release go on with databases that it never made, since they began with this version.
func TestNewDatabaseGoesBackToTheRealThing(t *testing.T) {
	released, this := versions(t)
	t.Parallel()
	a, b := testkit.Configs(t)
	now := launch(t, [2]string{this, this}, a, b)
	keys := map[string]*testkit.Passkey{"ada": join(t, this, now, "1", "ada"), "ben": join(t, this, now, "2", "ben")}
	ada := now[0].browse()
	ada.signIn(testkit.Portal, keys["ada"])
	ada.block(testkit.Portal, "2", keys["ada"])
	agree(t, now)
	now[0].stop()
	now[1].stop()

	old := launch(t, [2]string{released, released}, a, b)
	agree(t, old)
	everyone(t, "after going back", keys, "ada", old[0], old[1])
	keys["cyd"] = join(t, released, old, "3", "cyd")
	agree(t, old)
	everyone(t, "in the end", keys, "ada cyd", old[0], old[1])
}

// TestPeerOfTheRealThing has the last release and this version share facts, whichever has the first portal and whichever's command
// approves.
func TestPeerOfTheRealThing(t *testing.T) {
	released, this := versions(t)
	together(t, "the release", released, "this version", this)
}

// TestNextVersionBesideTheRealThing does the same with a made-up next version, beside this one and with `mise run last-release` beside the last release.
func TestNextVersionBesideTheRealThing(t *testing.T) {
	t.Parallel()
	together(t, "this version", build(t, "v0.7.0"), "the next", next(t))
	if released := os.Getenv("RELEASED"); released != "" {
		together(t, "the release", released, "the next", next(t))
	}
}

// together has two versions share facts, the older one first.
func together(t *testing.T, oldName, old, newName, new string) {
	both, names := [2]string{old, new}, [2]string{oldName, newName}
	for i := range 4 {
		binaries, approver := [2]string{both[i%2], both[1-i%2]}, both[i/2]
		t.Run(fmt.Sprintf("%s first beside %s, %s approves", names[i%2], names[1-i%2], names[i/2]), func(t *testing.T) {
			t.Parallel()
			a, b := testkit.Configs(t)
			servers := launch(t, binaries, a, b)
			keys := map[string]*testkit.Passkey{"ada": join(t, approver, servers, "1", "ada"), "ben": join(t, approver, servers, "2", "ben")}
			agree(t, servers)
			everyone(t, "at first", keys, "ada ben", servers[0], servers[1])

			// A session at the second ends from the first.
			ben, here, there := servers[1].browse(), servers[0].browse(), servers[1].browse()
			_, session := ben.signIn(testkit.Other, keys["ben"])
			here.signIn(testkit.Portal, keys["ada"])
			wait(t, func() bool {
				here.get(testkit.Portal + "/api/status") // which has the first ask the second again, if it's been a while
				_, _, body := here.get(testkit.Portal + "/api/portal")
				return strings.Contains(body, session)
			})
			target := "auth2.example.com " + session
			if names[i%2] == "the release" && !alike() { // it can't be told which server
				target = session
			}
			in := here.prove(testkit.Portal, "end-session", target, keys["ada"])
			if in["session"] = session; target != session {
				in["where"] = "auth2.example.com"
			}
			if status := here.post(testkit.Portal+"/api/sessions/end", in, nil); status != http.StatusOK {
				t.Fatalf("ending a session: %d", status)
			}
			wait(t, func() bool {
				_, _, body := ben.get(testkit.Other + "/api/accounts")
				return !strings.Contains(body, "ben@example.com")
			})

			// Someone is blocked and let in again, from the second.
			there.signIn(testkit.Portal2, keys["ada"])
			there.block(testkit.Portal2, "2", keys["ada"])
			agree(t, servers)
			everyone(t, "blocked", keys, "ada", servers[0], servers[1])
			if status := there.post(testkit.Portal2+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusOK {
				t.Fatalf("asking to unblock: %d", status)
			}
			// What reads --show finds all that it did.
			was, is := approval(t, old, servers, "--show"), approval(t, new, servers, "--show")
			if len(was) != 1 || len(is) != 1 {
				t.Fatalf("the old command shows %v, and the new one %v", was, is)
			}
			for name := range maps.Keys(was[0]) {
				if text, _ := is[0][name].(string); text == "" {
					t.Errorf("--show lost %q", name)
				}
			}
			approves(t, approver, servers)
			agree(t, servers)
			everyone(t, "unblocked", keys, "ada ben", servers[0], servers[1])

			approves(t, approver, servers, "--baseline", testkit.Portal)
			agree(t, servers)
			everyone(t, "after a baseline", keys, "ada ben", servers[0], servers[1])

			// What only the newer one can read waits, and names the other.
			if newName == "the next" && i%2 == 1 {
				change := fields{"account": fields{"id": "2", "username": "ben", "name": "ben", "email": "ben@example.com", "colour": "red"}}
				if why := here.suggested(change); !strings.Contains(why, "Upgrade first: auth2.example.com.") {
					t.Errorf("a colour: %q", why)
				}
			}
			// 0.6 would let a machine in from anywhere, so until it's gone nobody can say otherwise, and nobody has to. After that everybody must.
			if i%2 == 1 {
				before, after := "", "Upgrade first: auth2.example.com."
				if oldName != "the release" || !strings.HasPrefix(os.Getenv("RELEASE"), "v0.6.") {
					before, after = "must name the servers it works at", ""
				}
				machine := testkit.Accounts()[2]
				suggest := func(what, want string) {
					t.Helper()
					why := here.suggested(fields{"account": machine})
					if (why == "") != (want == "") || !strings.Contains(why, want) {
						t.Fatalf("%s: %q, not %q", what, why, want)
					}
					if want == "" {
						approves(t, approver, servers)
						agree(t, servers)
					}
				}
				suggest("a machine", before)
				machine.From, machine.Secrets[0].Servers = []string{accounts.Anywhere}, []string{"auth.example.com"}
				machine.LegacyWithoutDPoP = oldName != "the release" || alike() // which can't read that somebody chose secrets, so nobody has to say it yet
				suggest("a machine that says where it calls from", after)
			}
		})
	}
}

// TestBackFromTheNextVersionByTheRealThing has two servers of a made-up next version use what only that can read, then takes one of them back to this
// one, and up again. Nothing is erased by anyone, whichever command approves, and who is kept out stays out.
func TestBackFromTheNextVersionByTheRealThing(t *testing.T) {
	t.Parallel()
	this, newer := build(t, "v0.7.0"), next(t)
	older := map[string]string{"this command": this}
	if released := os.Getenv("RELEASED"); released != "" {
		older["the released command"] = released
	}
	a, b := testkit.Configs(t)
	servers := launch(t, [2]string{newer, newer}, a, b)
	keys := map[string]*testkit.Passkey{}
	for id, name := range map[string]string{"1": "ada", "2": "ben", "3": "cyd"} {
		keys[name] = join(t, newer, servers, id, name)
	}
	ada := servers[0].browse()
	ada.signIn(testkit.Portal, keys["ada"])
	account := func(id, name, colour string) fields {
		return fields{"account": fields{"id": id, "username": name, "name": name, "email": name + "@example.com", "colour": colour}}
	}
	// refused fails unless an older command shows nothing to sign, and says what to upgrade.
	refused := func(when string, more ...string) {
		t.Helper()
		for name, binary := range older {
			out, said, err := approving(t, binary, servers, append(more, "--show")...)
			told := slices.ContainsFunc([]string{"takes a newer symbolon approve", "takes an upgrade of that server", "update this command"},
				func(want string) bool { return strings.Contains(said, want) })
			if shown := strings.TrimSpace(string(out)); shown != "[]" && (err == nil || shown != "") || !told {
				t.Errorf("%s, %s shows %s, %v, and says %q", when, name, out, err, said)
			}
		}
	}
	// coloured fails unless every server still has what was signed.
	coloured := func(when string) {
		t.Helper()
		for _, c := range []*config.Config{a, b} {
			db, err := sql.Open("sqlite", c.Database)
			if err != nil {
				t.Fatal(err)
			}
			var all string
			err = db.QueryRowContext(t.Context(), "SELECT group_concat(text, ' ') FROM signed").Scan(&all)
			found := false
			for _, text := range strings.Fields(all) {
				content, _ := base64.RawURLEncoding.DecodeString(strings.Split(text, ".")[1])
				found = found || strings.Contains(string(content), `"colour":"red"`)
			}
			if err := errors.Join(err, db.Close()); err != nil || !found {
				t.Errorf("%s, the colour is gone: %v", when, err)
			}
		}
	}

	agree(t, servers)
	if why := ada.suggested(account("2", "ben", "red")); why != "" {
		t.Fatal(why)
	}
	refused("a new colour")
	approves(t, newer, servers)
	agree(t, servers)
	coloured("at first")
	if why := ada.suggested(account("2", "ben", "")); why != "" {
		t.Fatal(why)
	}
	refused("taking it away")
	refused("a baseline", "--baseline", testkit.Portal)
	for _, one := range ada.portal().Changes {
		ada.post(testkit.Portal+"/api/changes/cancel", fields{"change": one.ID}, nil)
	}

	// The first goes back.
	servers[0].stop()
	servers[1].stop()
	servers = launch(t, [2]string{this, newer}, a, b)
	metric := func(at int, line string) {
		t.Helper()
		wait(t, func() bool { return strings.Contains(servers[at].ask("/metrics"), line+"\n") })
	}
	metric(0, "symbolon_outdated 1")
	metric(0, `symbolon_peer_in_step{peer="auth2.example.com"} 0`)
	metric(1, `symbolon_peer_result{peer="auth.example.com",result="outdated"} 1`)
	metric(1, `symbolon_peer_info{peer="auth.example.com",version="v0.7.0"} 1`)
	metric(1, `symbolon_peer_in_step{peer="auth.example.com"} 0`)
	atEase(t, servers)
	everyone(t, "after one went back", keys, "ada ben cyd", servers[0], servers[1])
	ada.client.Transport = servers[0]
	if why := ada.suggested(fields{"account": fields{"id": "2", "username": "ben", "name": "Benjamin", "email": "ben@example.com"}}); !strings.Contains(why, "Upgrade this server first") {
		t.Errorf("a new name at the older one: %q", why)
	}
	there := servers[1].browse()
	there.signIn(testkit.Portal2, keys["ada"])
	var out struct{ Detail string }
	there.post(testkit.Portal2+"/api/changes/suggest", account("2", "ben", "blue"), &out)
	if !strings.Contains(out.Detail, "Upgrade first: auth.example.com.") {
		t.Errorf("another colour at the newer one: %q", out.Detail)
	}
	refused("a baseline from the older one", "--baseline", testkit.Portal)
	if _, said, err := approving(t, newer, servers, "--baseline", testkit.Portal, "--show"); err == nil || !strings.Contains(said, "an upgrade of that server first") {
		t.Errorf("the next command makes a list from what the older one can't read: %v, %s", err, said)
	}
	there.block(testkit.Portal2, "3", keys["ada"])
	wait(t, func() bool { return !signsIn(t, servers[0], testkit.Issuer, keys["cyd"]) })
	if why := ada.suggested(fields{"account": fields{"id": "1", "username": "ada", "name": "Ada", "email": "ada@example.com", "admin": true}}); why != "" {
		t.Errorf("a change of another account: %q", why)
	}
	approves(t, newer, servers)
	coloured("after one went back")

	servers[0].stop()
	servers[1].stop()
	servers = launch(t, [2]string{newer, newer}, a, b)
	agree(t, servers)
	coloured("up again")
	everyone(t, "up again", keys, "ada ben", servers[0], servers[1])
}

// TestMachineKeysBesideTheRealThing has the last release share a database with this version while a machine has a key, and then go on alone. One
// that can't read the key gives that machine nothing, and says that its token is worth nothing, not that it works for whoever holds it.
func TestMachineKeysBesideTheRealThing(t *testing.T) {
	released, this := versions(t)
	if strings.HasPrefix(os.Getenv("RELEASE"), "v0.6.") {
		t.Skip("0.6 doesn't start once an account says where its machine calls from, which one with a key has to")
	}
	t.Parallel()
	a, b := testkit.Configs(t)
	now := launch(t, [2]string{this, this}, a, b)
	keys := map[string]*testkit.Passkey{"ada": join(t, this, now, "1", "ada"), "ben": join(t, this, now, "2", "ben")}
	agree(t, now)
	secret := backup(func(a *accounts.Account) { a.ID, a.Username = "4", "other" })
	for _, l := range []facts.Line{signing(func(*accounts.Account) {}), secret} {
		if status := now[0].browse().paste(testkit.Sign(t, l).Text); status != http.StatusOK {
			t.Fatalf("a machine: %d", status)
		}
	}
	agree(t, now)
	mine := key()
	proof := func() []string { return []string{prove(t, mine, "POST", "/oauth/token")} }
	active := func(at *process, token any) bool {
		t.Helper()
		status, about := postForm(t, at, "/oauth/introspect", nil, "client_id", "notes", "client_secret", testkit.Secret, "token", fmt.Sprint(token))
		if status != http.StatusOK {
			t.Fatalf("asking about a token: %d %v", status, about)
		}
		return about["active"] == true
	}
	_, bound := asks(t, now[0], proof(), asserting(t, machineKey)...)
	bearer := trade(t, now[0], testkit.Secret, "grant_type", "client_credentials", "client", "other", "audience", "notes").Access
	if !active(now[0], bound["access_token"]) || !active(now[0], bearer) {
		t.Fatalf("got %v and %q", bound, bearer)
	}
	// holds fails unless the last release lets in whom it can, and only them.
	holds := func(when string, old [2]*process) {
		t.Helper()
		atEase(t, old)
		if active(old[0], bound["access_token"]) != alike() {
			t.Errorf("%s, it says something else about a bound token", when)
		}
		if !active(old[0], bearer) {
			t.Errorf("%s, a token for a secret doesn't work", when)
		}
		for name, pairs := range map[string][]string{"its key": asserting(t, machineKey), "a secret": {"client_id", "backup", "client_secret", testkit.Secret}} {
			if status, got := asks(t, old[0], proof(), pairs...); (got["access_token"] != nil) != (alike() && name == "its key") {
				t.Errorf("%s, the machine with %s gets %d", when, name, status)
			}
		}
	}
	old := launch(t, [2]string{released, released}, a, b)
	holds("beside this version", old)
	ada := old[0].browse()
	ada.signIn(testkit.Portal, keys["ada"])
	ada.block(testkit.Portal, "2", keys["ada"]) // which has it write the accounts
	now[0].stop()
	now[1].stop()
	old[0].stop()
	old[1].stop()

	old = launch(t, [2]string{released, released}, a, b)
	holds("alone", old)
	everyone(t, "after going back", keys, "ada", old[0], old[1])
	old[0].stop()
	old[1].stop()
	now = launch(t, [2]string{this, this}, a, b)
	agree(t, now)
	if !active(now[0], bound["access_token"]) {
		t.Error("the bound token is gone after going back and up again")
	}
	if status, got := asks(t, now[0], proof(), asserting(t, machineKey)...); status != http.StatusOK {
		t.Errorf("the key is gone: %d %v", status, got)
	}
}
