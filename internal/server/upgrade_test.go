package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// old is a real older version on both databases, as a portal and its replica.
type old struct {
	t               *testing.T
	binary, lineKey string
	configs         [2]string
	at              [2]string
	running         [2]*exec.Cmd
}

// oldVersion prepares an older version for the databases of two configurations.
func oldVersion(t *testing.T, binary string, first, second *config.Config) *old {
	t.Helper()
	dir := filepath.Dir(first.Database)
	o := &old{t: t, binary: binary, lineKey: filepath.Join(dir, "line.key")}
	if err := os.WriteFile(o.lineKey, []byte(testkit.LineKey().Encode()), 0o600); err != nil {
		t.Fatal(err)
	}
	link := free(t)
	for i, c := range []*config.Config{first, second} {
		o.at[i] = free(t)
		role := fmt.Sprintf("[replica]\nlisten = %q\nkey = %q\nportal_key = %q\n", link, filepath.Join(dir, "link1.key"), second.Peers[0].Key)
		if i == 0 {
			role = fmt.Sprintf("[portal]\nurl = %q\nline_key = %q\n[portal.replica]\nissuer = %q\naddress = %q\nkey = %q\nreplica_key = %q\n",
				testkit.Portal, testkit.LineKey().Public(), testkit.Other, link, filepath.Join(dir, "link0.key"), first.Peers[0].Key)
		}
		text := fmt.Sprintf("issuer = %q\nrp_id = %q\nsession = \"12h\"\ndatabase = %q\nsigning_keys = [%q]\nlisten = %q\ninternal_listen = %q\n[brand]\nname = \"Example\"\n%s",
			c.Issuer, testkit.RPID, c.Database, filepath.Join(dir, "rsa.pem"), o.at[i], free(t), role)
		o.configs[i] = filepath.Join(dir, fmt.Sprintf("old%d.toml", i))
		if err := os.WriteFile(o.configs[i], []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

// free returns an address that nothing listens on.
func free(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // a test
	return l.Addr().String()
}

// start runs both, the replica first.
func (o *old) start() {
	o.t.Helper()
	for _, i := range []int{1, 0} {
		o.running[i] = exec.Command(o.binary, "serve", "--config", o.configs[i])
		o.running[i].Stderr = os.Stderr
		if err := o.running[i].Start(); err != nil {
			o.t.Fatal(err)
		}
		o.t.Cleanup(func() { _ = o.running[i].Process.Kill() })
		wait(o.t, func() bool {
			c, err := net.Dial("tcp", o.at[i])
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		})
	}
}

// stop ends both, as a deploy does.
func (o *old) stop() {
	for _, one := range o.running {
		_ = one.Process.Kill()
		_ = one.Wait()
	}
}

// wait fails if something doesn't come true soon.
func wait(t *testing.T, is func() bool) {
	t.Helper()
	for range 600 {
		if is() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("it didn't happen")
}

// RoundTrip reaches the older version by name, as its proxy does.
func (o *old) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.Host, in.URL.Scheme, in.URL.Host = r.URL.Host, "http", o.at[0]
	if strings.HasSuffix(testkit.Other, r.URL.Host) {
		in.URL.Host = o.at[1]
	}
	response, err := http.DefaultTransport.RoundTrip(in)
	if err == nil {
		response.Request = r
	}
	return response, err
}

// browse returns a browser that's at the older version.
func (o *old) browse() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{o.t, &http.Client{Transport: o, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// line signs a line of the old kind.
func (o *old) line(args ...string) string {
	o.t.Helper()
	out, err := exec.Command(o.binary, append([]string{"line", "--key", o.lineKey, "--portal", testkit.Portal}, args...)...).Output()
	if err != nil {
		o.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// save signs and pastes an account.
func (o *old) save(id, username, more string) {
	o.t.Helper()
	path := filepath.Join(o.t.TempDir(), "account.toml")
	if err := os.WriteFile(path, fmt.Appendf(nil, "id = %q\nusername = %q\nname = %q\nemail = \"%s@example.com\"\n%s", id, username, username, username, more), 0o600); err != nil {
		o.t.Fatal(err)
	}
	if status := o.browse().paste(o.line("set-account", path)); status != http.StatusOK {
		o.t.Fatalf("saving %s: %d", username, status)
	}
}

// passkey makes one with a signed line, which needs no approval there.
func (o *old) passkey(who string) *testkit.Passkey {
	o.t.Helper()
	b, line, key := o.browse(), o.line("add-passkey", who), testkit.NewPasskey()
	b.visit(testkit.Portal + "/line")
	var out struct{ Prompt prompt }
	if status := b.post(testkit.Portal+"/api/lines/use", fields{"line": line}, &out); status != http.StatusOK {
		o.t.Fatalf("a line for %s: %d", who, status)
	}
	if status := b.post(testkit.Portal+"/api/lines/add-passkey", fields{
		"line": line, "id": out.Prompt.ID, "answer": json.RawMessage(key.Register(o.t, testkit.Portal, out.Prompt.Options)),
	}, nil); status != http.StatusOK {
		o.t.Fatalf("a passkey for %s: %d", who, status)
	}
	return key
}

// block has an admin keep someone out, at one of the portals.
func (b *browser) block(portal, person string, key *testkit.Passkey) {
	b.t.Helper()
	in := b.prove(portal, "block", person, key)
	in["person"] = person
	if status := b.post(portal+"/api/people/block", in, nil); status != http.StatusOK {
		b.t.Fatalf("blocking %s: %d", person, status)
	}
}

// signsIn reports whether a passkey works at a server.
func signsIn(t *testing.T, at http.RoundTripper, origin string, key *testkit.Passkey) bool {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	b := &browser{t, &http.Client{Transport: at, Jar: jar}}
	status, _ := b.signIn(origin, key)
	return status == http.StatusOK
}

// approver fetches from both, as `symbolon approve` does.
func approver(t *testing.T, sites ...*site) (send func(facts.Line) []*approve.Taken, world *approve.World) {
	t.Helper()
	var held []*approve.Held
	var servers []approve.Server
	for _, s := range sites {
		if s.config.Portal == nil {
			continue
		}
		public := httptest.NewServer(s.Public)
		t.Cleanup(public.Close)
		one := approve.Server{Portal: s.config.Portal.URL, Via: public.URL}
		answer, err := one.Fetch(t.Context(), testkit.LineKey())
		if err != nil {
			t.Fatal(err)
		}
		held, servers = append(held, answer), append(servers, one)
	}
	world, err := approve.Merge(testkit.LineKey().Public(), held, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return func(l facts.Line) (all []*approve.Taken) {
		text := l.Text
		for _, s := range servers {
			taken, err := s.Send(t.Context(), testkit.LineKey(), []string{text})
			if err != nil || taken.Refused[0] != "" {
				t.Fatalf("%s: %+v, %v", s.Portal, taken, err)
			}
			all = append(all, taken)
		}
		return all
	}, world
}

// baseline approves the first one's list, and returns whether a server still waits, and how much the two differed in.
func baseline(t *testing.T, meanwhile func(), sites ...*site) (waits bool, differences int) {
	t.Helper()
	send, world := approver(t, sites...)
	var without []string
	for _, s := range sites {
		if s.config.Portal == nil {
			without = append(without, sites[0].config.Peers[0].Name())
		}
	}
	list, err := world.Baseline(sites[0].config.Portal.URL, without)
	if err != nil {
		t.Fatal(err)
	}
	change, err := list.Change()
	if err != nil {
		t.Fatal(err)
	}
	text, err := world.Sign(testkit.LineKey(), *change)
	if err != nil {
		t.Fatal(err)
	}
	meanwhile()
	for _, taken := range send(facts.Line{Text: text}) {
		waits = waits || taken.Waits
	}
	if len(without) > 0 {
		sites[0].talk(t)
		waits = waits || sites[1].waiting(t)
	}
	return waits, len(list.Differences)
}

// upgraded starts this version on the databases of both configurations, with a link between them.
func upgraded(t *testing.T, a, b *config.Config) (first, second *site) {
	t.Helper()
	link := httptest.NewUnstartedServer(nil)
	a.Peers[0].Address = link.Listener.Addr().String()
	first, second = &site{run(t, a), a}, &site{run(t, b), b}
	link.Config.Handler, link.TLS = second.Link.Handler, second.Link.TLSConfig
	link.StartTLS()
	t.Cleanup(link.Close)
	return first, second
}

// waiting reports whether a server waits for a baseline.
func (s *site) waiting(t *testing.T) bool {
	t.Helper()
	wait, err := s.store.Wait(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return wait != ""
}

// TestUpgradeFromAReplica goes from a version before 0.6 to this one, with both running for a while, back, and up again. OLD_SYMBOLON
// holds paths of older versions' binaries, with ":" between them. With DUMP=1 it also writes testdata for TestUpgrade, which CI runs.
func TestUpgradeFromAReplica(t *testing.T) {
	binaries := filepath.SplitList(os.Getenv("OLD_SYMBOLON"))
	if len(binaries) == 0 {
		t.Skip("OLD_SYMBOLON names no older version")
	}
	for i := range 2 * len(binaries) {
		binary, portals := binaries[i/2], 2-i%2
		t.Run(fmt.Sprintf("%s, %d portals", filepath.Base(binary), portals), func(t *testing.T) {
			a, b := testkit.Configs(t)
			if portals == 1 {
				a.Peers[0].Portal, b.Portal = "", nil
			}
			o := oldVersion(t, binary, a, b)
			o.start()
			o.save("1", "ada", "admin = true\n")
			o.save("2", "ben", "[attributes]\nteam = \"engines\"\n")
			o.save("3", "cyd", "")
			o.save("4", "dee", "")
			adas, bens, cyds, dees := o.passkey("ada"), o.passkey("ben"), o.passkey("cyd"), o.passkey("dee")
			ada := o.browse()
			ada.signIn(testkit.Portal, adas)
			ada.block(testkit.Portal, "3", adas)
			ada.signIn(testkit.Issuer, adas)
			ada.signIn(testkit.Portal, adas)
			wait(t, func() bool { return signsIn(t, o, testkit.Other, bens) }) // the replica has its copy
			wait(t, func() bool { return !signsIn(t, o, testkit.Other, cyds) })
			if portals == 2 {
				dump(t, binary, a, b)
			}

			// The new one beside the old one, on the same databases.
			first, second := upgraded(t, a, b)
			for name, s := range map[string]*site{testkit.Issuer: first, testkit.Other: second} {
				if !s.waiting(t) || !signsIn(t, s, name, adas) || !signsIn(t, s, name, bens) || signsIn(t, s, name, cyds) {
					t.Errorf("%s: someone is let in or kept out during the swap", name)
				}
			}
			ada.client.Transport = first
			if _, _, body := ada.get(testkit.Issuer + "/api/accounts"); !strings.Contains(body, "ada@example.com") {
				t.Error("the upgrade signed someone out")
			}

			first.talk(t)
			// What the old one still does counts, though a list was fetched before it did.
			still, _ := baseline(t, func() {
				ada.client.Transport = o
				ada.block(testkit.Portal, "4", adas)
				o.save("2", "benjamin", "")
			}, first, second)
			if !still {
				t.Fatal("the list ended a wait that began after it")
			}
			first.talk(t)
			for name, s := range map[string]*site{testkit.Issuer: first, testkit.Other: second} {
				if signsIn(t, s, name, dees) {
					t.Errorf("%s: whom the old one blocked meanwhile gets in", name)
				}
			}
			o.stop()
			if still, _ := baseline(t, func() {}, first, second); still || first.waiting(t) || second.waiting(t) {
				t.Fatal("still waiting")
			}
			for name, s := range map[string]*site{testkit.Issuer: first, testkit.Other: second} {
				if !signsIn(t, s, name, adas) || !signsIn(t, s, name, bens) || signsIn(t, s, name, cyds) || signsIn(t, s, name, dees) {
					t.Errorf("%s: someone is let in or kept out after the upgrade", name)
				}
				if ben, err := s.store.Account(t.Context(), "2"); err != nil || ben.Username != "benjamin" {
					t.Errorf("%s: what the old one changed is lost: %+v, %v", name, ben, err)
				}
			}

			// Work with it, then go back.
			_, adas2 := first.member(t, "ada")
			first.use(t, facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{ID: "5", Username: "eve", Name: "Eve", Email: "eve@example.com"}})
			_, eves := first.member(t, "eve")
			first.unblock(t, "3")
			first.talk(t)
			_, _ = first.store.Close(), second.store.Close()
			o.start()
			for name, key := range map[string]*testkit.Passkey{"ada": adas, "ada's new one": adas2, "ben": bens, "eve": eves, "cyd, unblocked": cyds} {
				if !signsIn(t, o, testkit.Portal, key) || !signsIn(t, o, testkit.Other, key) {
					t.Errorf("%s can't sign in after going back", name)
				}
			}
			if signsIn(t, o, testkit.Portal, dees) || signsIn(t, o, testkit.Other, dees) {
				t.Error("going back lets a blocked person in")
			}
			if status := o.browse().paste(o.line("remove-account", "eve")); status != http.StatusOK {
				t.Fatalf("the old one doesn't work after going back: %d", status)
			}
			wait(t, func() bool { return !signsIn(t, o, testkit.Other, eves) })
			o.stop()

			// And up again.
			first, second = upgraded(t, a, b)
			first.talk(t)
			if !first.waiting(t) || !second.waiting(t) {
				t.Error("it doesn't notice that an older version ran")
			}
			if still, differences := baseline(t, func() {}, first, second); still || differences == 0 {
				t.Errorf("up again: waits %v, %d differences", still, differences)
			}
			for name, s := range map[string]*site{testkit.Issuer: first, testkit.Other: second} {
				if !signsIn(t, s, name, adas2) || signsIn(t, s, name, eves) || signsIn(t, s, name, dees) {
					t.Errorf("%s: someone is let in or kept out after the second upgrade", name)
				}
			}
			same(t, first, second)
		})
	}
}

// unblock lifts every block of an account.
func (s *site) unblock(t *testing.T, who string) {
	t.Helper()
	blocks, err := s.store.Learned(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	l := facts.Line{Purpose: facts.Unblock, Who: who}
	for _, b := range blocks[who] {
		l.Lifts = append(l.Lifts, b.ID)
	}
	s.use(t, l)
}

// same fails unless two servers came to the same.
func same(t *testing.T, first, second *site) {
	t.Helper()
	first.talk(t)
	a, inFirst, _, err := first.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, inSecond, _, err := second.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, held := range []*facts.State{&inFirst, &inSecond} {
		for i := range held.Passkeys {
			held.Passkeys[i].Name = "" // which stays on its server
		}
		slices.SortFunc(held.Passkeys, func(a, b facts.Passkey) int { return strings.Compare(a.Key(), b.Key()) })
	}
	if a.Hash() != b.Hash() || !reflect.DeepEqual(inFirst, inSecond) {
		t.Errorf("the servers differ:\n%+v\n%+v", inFirst, inSecond)
	}
}

// dump saves both databases as text, with the version of their schema.
func dump(t *testing.T, binary string, all ...*config.Config) {
	t.Helper()
	if os.Getenv("DUMP") == "" {
		return
	}
	for i, c := range all {
		out, err := exec.Command("sqlite3", c.Database, ".dump", "SELECT 'PRAGMA user_version = ' || user_version || ';' FROM pragma_user_version").Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fmt.Sprintf("testdata/%s-%d.sql", filepath.Base(binary), i), out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUpgrade starts from what the real older versions left behind.
func TestUpgrade(t *testing.T) {
	for i, version := range []string{"symbolon-0.4.1", "symbolon-0.5.0", "symbolon-0.4.1", "symbolon-0.5.0"} {
		t.Run(fmt.Sprintf("%s, case %d", version, i), func(t *testing.T) {
			a, b := testkit.Configs(t)
			if i > 1 { // the second never gets a portal
				a.Peers[0].Portal, b.Portal = "", nil
			}
			for i, c := range []*config.Config{a, b} {
				text, err := os.ReadFile(fmt.Sprintf("testdata/%s-%d.sql", version, i))
				if err != nil {
					t.Fatal(err)
				}
				db, err := sql.Open("sqlite", c.Database)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(t.Context(), string(text)); err != nil {
					t.Fatal(err)
				}
				_ = db.Close()
			}
			first, second := upgraded(t, a, b)
			_, before, _, err := first.store.Facts(t.Context())
			if err != nil || !first.waiting(t) || !second.waiting(t) || len(before.Accounts) != 4 || len(before.Passkeys) != 4 {
				t.Fatalf("before the baseline: %+v, %v", before, err)
			}
			first.talk(t)
			if still, _ := baseline(t, func() {}, first, second); still {
				t.Error("still waiting")
			}
			_, after, _, err := first.store.Facts(t.Context())
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Errorf("the baseline changed something: %+v, %v", after, err)
			}
			for _, s := range []*site{first, second} {
				if out, err := s.store.Blocked(t.Context()); err != nil || !slices.Equal(out, []string{"3"}) {
					t.Errorf("blocked: %q, %v", out, err)
				}
			}
			same(t, first, second)
		})
	}
}

// step is one of the guide's in docs/deployment.md: a command and what it must say, or something to do by hand.
type step struct{ hand, run, says, want string }

// guide returns the steps under a heading. It fails for one that it can't follow.
func guide(t *testing.T, heading string) (steps []step) {
	t.Helper()
	text, err := os.ReadFile("../../docs/deployment.md")
	if err != nil {
		t.Fatal(err)
	}
	_, part, _ := strings.Cut(string(text), "\n### "+heading+"\n")
	part, _, _ = strings.Cut(part, "\n### ")
	command := regexp.MustCompile("(?s)^(.*?)\n\n   ```sh\n   (.+?)\n   ```\n\n   Go on (if it says only|if it says|once every line ends in) `(.+?)`\\.\\s*$")
	hand := regexp.MustCompile(`^\*\*(Point the proxy at it|Stop the (?:old|new) one)`)
	for i, item := range regexp.MustCompile(`(?m)^\d+\. `).Split(part, -1)[1:] {
		if found := command.FindStringSubmatch(item); found != nil {
			steps = append(steps, step{run: found[2], says: found[3], want: found[4]})
		} else if found := hand.FindStringSubmatch(item); found != nil {
			steps = append(steps, step{hand: found[1]})
		} else {
			t.Fatalf("%s: nobody can follow step %d: %s", heading, i+1, item)
		}
	}
	return steps
}

// relay passes on connections to wherever a server is now, as the way to its :9443 does.
type relay struct {
	net.Listener
	to atomic.Pointer[string]
}

// newRelay starts one.
func newRelay(t *testing.T) *relay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	r := &relay{Listener: l}
	go func() {
		for {
			from, err := l.Accept()
			if err != nil {
				return
			}
			to, err := net.Dial("tcp", *r.to.Load())
			if err != nil {
				_ = from.Close()
				continue
			}
			for _, way := range [][2]net.Conn{{from, to}, {to, from}} {
				go func() {
					_, _ = io.Copy(way[0], way[1])
					_, _ = from.Close(), to.Close()
				}()
			}
		}
	}()
	return r
}

// rehearsal is two servers behind a proxy, whose versions are swapped by the guide.
type rehearsal struct {
	t       *testing.T
	bin     string // holds symbolon and symbolon-old
	configs [2]*config.Config
	links   [2]*relay
	front   [2]*process // where the proxy points
	fresh   [2]*process // what was started last
	// stopping is what the proxy pointed at before.
	stopping [2]*process
}

// serve runs a command that starts a server, and returns once it says what it should.
func (r *rehearsal) serve(i int, command, want string) {
	r.t.Helper()
	c := r.configs[i]
	raw, err := os.ReadFile(strings.TrimSuffix(c.Database, ".db") + ".toml")
	if err != nil {
		r.t.Fatal(err)
	}
	// Each has an address of its own, as in launch. Both versions of a configuration are the same, but for that.
	host := fmt.Sprintf("127.%d.%d.%d", 1+rand.IntN(254), rand.IntN(256), 1+rand.IntN(254))
	p := &process{t: r.t, portal: c.Portal.URL, public: host + ":8080", internal: host + ":9090"}
	text := strings.NewReplacer("peer.invalid:9443", r.links[1-i].Addr().String(), "[link]\n", fmt.Sprintf("[link]\nlisten = \"%s:9443\"\n", host)).Replace(string(raw))
	for _, name := range []string{"new.toml", "old.toml"} {
		if err := os.WriteFile(filepath.Join(r.dir(i), name), fmt.Appendf(nil, "listen = %q\ninternal_listen = %q\n%s", p.public, p.internal, text), 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	log, err := os.Create(filepath.Join(r.t.TempDir(), "log"))
	if err != nil {
		r.t.Fatal(err)
	}
	p.running = r.command(i, "exec "+command)
	p.running.Stdout, p.running.Stderr = log, log
	if err := p.running.Start(); err != nil {
		r.t.Fatal(err)
	}
	said := func() string { text, _ := os.ReadFile(log.Name()); return string(text) }
	r.t.Cleanup(func() {
		p.stop()
		if _ = log.Close(); r.t.Failed() {
			r.t.Logf("%s at %s:\n%s", command, p.portal, said())
		}
	})
	// The proxy and the monitor find the last of the three ports a moment after the first.
	wait(r.t, func() bool { return strings.Count(said(), want) == 3 })
	r.fresh[i] = p
}

// dir is where one server's commands run.
func (r *rehearsal) dir(i int) string { return filepath.Join(r.bin, fmt.Sprint(i)) }

// command returns one of the guide's commands, to run at a server.
func (r *rehearsal) command(i int, text string) *exec.Cmd {
	c := exec.Command("sh", "-c", text)
	c.Dir, c.Env = r.dir(i), append(os.Environ(), "PATH="+r.bin+":"+os.Getenv("PATH"))
	return c
}

// point has the proxy and the other server use what was started last.
func (r *rehearsal) point(i int) {
	host, _, _ := net.SplitHostPort(r.fresh[i].internal)
	link := host + ":9443"
	r.links[i].to.Store(&link)
	r.front[i] = r.fresh[i]
}

// follow does a step at one server, and fails if the guide says to stop there.
func (r *rehearsal) follow(i int, s step) {
	r.t.Helper()
	switch {
	case strings.HasPrefix(s.hand, "Stop"):
		before := r.stopping[i]
		if err := before.running.Process.Signal(syscall.SIGTERM); err != nil {
			r.t.Fatal(err)
		}
		return
	case s.hand != "":
		r.stopping[i] = r.front[i]
		r.point(i)
		return
	case strings.Contains(s.run, " serve "):
		r.serve(i, s.run, s.want)
		return
	}
	text := s.run
	if r.fresh[i] != nil {
		text = strings.ReplaceAll(text, "localhost:9090", r.fresh[i].internal)
	}
	for _, p := range r.front { // the approver has no proxy with a certificate to go through
		portal, _ := url.Parse(p.portal)
		tunnel := httptest.NewServer(&httputil.ReverseProxy{Transport: p, Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(portal) }})
		defer tunnel.Close()
		text = strings.ReplaceAll(text, "--server "+p.portal+" ", "--server "+p.portal+"="+tunnel.URL+" ")
	}
	var out []byte
	var err error
	goOn := func() bool {
		out, err = r.command(i, text).CombinedOutput()
		said := strings.TrimSpace(string(out))
		switch s.says {
		case "if it says only":
			return err == nil && said == s.want
		case "if it says":
			return err == nil && strings.Contains(said, s.want)
		}
		return err == nil && !slices.ContainsFunc(strings.Split(said, "\n"), func(line string) bool { return !strings.HasSuffix(line, s.want) })
	}
	if strings.HasPrefix(s.says, "once") {
		wait(r.t, goOn)
	} else if !goOn() {
		r.t.Fatalf("%s at %s: %v, %s", text, r.configs[i].Issuer, err, out)
	}
}

// TestGuideWithTheRealThing follows the guide, and only that: two servers and an approver go from the last release to this version, and back.
// Without that release, it goes from this version to a made-up next one. Everyone gets in at every step, but for who's kept out.
func TestGuideWithTheRealThing(t *testing.T) {
	t.Parallel()
	old, now := os.Getenv("RELEASED"), ""
	if now = build(t, "v0.7.0"); old == "" {
		old, now = now, next(t)
	}
	r := &rehearsal{t: t, bin: t.TempDir()}
	r.configs[0], r.configs[1] = testkit.Configs(t)
	for name, binary := range map[string]string{"symbolon": now, "symbolon-old": old} {
		if err := os.Symlink(binary, filepath.Join(r.bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range r.configs {
		if err := os.Mkdir(r.dir(i), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.dir(i), "line.key"), []byte(testkit.LineKey().Encode()), 0o600); err != nil {
			t.Fatal(err)
		}
		r.links[i] = newRelay(t)
	}
	for i := range r.configs {
		nowhere := "127.0.0.1:1"
		r.links[1-i].to.CompareAndSwap(nil, &nowhere)
		r.serve(i, "symbolon-old serve --config old.toml", `"msg":"listening"`)
		r.point(i)
	}
	keys := map[string]*testkit.Passkey{}
	for id, name := range map[string]string{"1": "ada", "2": "ben", "3": "cyd", "4": "dee"} {
		keys[name] = join(t, old, r.front, id, name)
	}
	agree(t, r.front)
	block := func(id string, in ...string) {
		t.Helper()
		ada := r.front[0].browse()
		ada.signIn(testkit.Portal, keys["ada"])
		ada.block(testkit.Portal, id, keys["ada"])
		agree(t, r.front)
		everyone(t, "after blocking "+id, keys, strings.Join(in, " "), r.front[0], r.front[1])
	}
	// walk follows some steps at one server, and has people sign in after each.
	walk := func(i int, steps []step, in string) {
		t.Helper()
		for _, s := range steps {
			r.follow(i, s)
			everyone(t, "after "+s.hand+s.run, keys, in, r.front[0], r.front[1])
		}
	}

	up, back := guide(t, "Up"), guide(t, "Back")
	if len(up) != 7 || len(back) != 7 {
		t.Fatalf("the guide has %d steps up and %d back, so say here which are for which server", len(up), len(back))
	}
	walk(0, up[:1], "ada ben cyd dee")
	walk(0, up[1:], "ada ben cyd dee")
	block("2", "ada", "cyd", "dee") // with one server of each version
	walk(1, up[1:], "ada cyd dee")
	block("3", "ada", "dee")
	keys["eve"] = join(t, now, r.front, "5", "eve")
	walk(0, back[:6], "ada dee eve")
	walk(1, back[:6], "ada dee eve")
	walk(0, back[6:], "ada dee eve")
	block("4", "ada", "eve")
	keys["fay"] = join(t, old, r.front, "6", "fay")
	everyone(t, "in the end", keys, "ada eve fay", r.front[0], r.front[1])
}
