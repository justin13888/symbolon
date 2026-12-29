package server

import (
	"database/sql"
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

	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// loopback returns an address for one server alone, as Linux allows, so that nothing else here takes the ports it's told to use. A port
// that the system chose and got back could be anyone's by the time the server starts.
func loopback() string {
	return fmt.Sprintf("127.%d.%d.%d", 1+rand.IntN(254), rand.IntN(256), 1+rand.IntN(254))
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

// baseline approves the first one's list, and returns whether a server still waits.
func baseline(t *testing.T, meanwhile func(), sites ...*site) (waits bool) {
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
	return waits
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

// write changes a server's database behind its back.
func (s *site) write(t *testing.T, change string) {
	t.Helper()
	db, err := sql.Open("sqlite", s.config.Database+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	if _, err := db.ExecContext(t.Context(), change); err != nil {
		t.Fatal(err)
	}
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

// TestBaselineEndsTheWait has something else write to both databases, and `symbolon approve --baseline` end the waits that this begins. It
// changes nothing else. The second server may have no portal, and is then never asked.
func TestBaselineEndsTheWait(t *testing.T) {
	for _, portals := range []int{2, 1} {
		t.Run(fmt.Sprintf("%d portals", portals), func(t *testing.T) {
			a, b := testkit.Configs(t)
			if portals == 1 {
				a.Peers[0].Portal, b.Portal = "", nil
			}
			first, second := upgraded(t, a, b)
			first.seed(t)
			people(t, first)
			first.talk(t)
			for _, s := range []*site{first, second} {
				s.write(t, "UPDATE accounts SET data = json_set(data, '$.name', 'Benjamin') WHERE id = '2'")
			}
			first, second = restarted(t, first, second)
			_, before, _, err := first.store.Facts(t.Context())
			if err != nil || !first.waiting(t) || !second.waiting(t) || len(before.Accounts) != 5 || len(before.Passkeys) != 4 {
				t.Fatalf("before the baseline: %+v, %v", before, err)
			}
			first.talk(t)
			// What's written after the list was fetched counts, so the wait goes on.
			if still := baseline(t, func() { first.write(t, "UPDATE accounts SET data = json_set(data, '$.name', 'Ben') WHERE id = '2'") }, first, second); !still {
				t.Error("the list ended a wait that began after it")
			}
			first.talk(t)
			if still := baseline(t, func() {}, first, second); still {
				t.Error("still waiting")
			}
			_, after, _, err := first.store.Facts(t.Context())
			if before.Accounts[1].Name = "Ben"; err != nil || !reflect.DeepEqual(after, before) {
				t.Errorf("the baseline changed something: %+v, %v", after, err)
			}
			for _, s := range []*site{first, second} {
				if out, err := s.store.Blocked(t.Context()); err != nil || !slices.Equal(out, []string{"4"}) {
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
	// Both versions of a configuration are the same, but for the address.
	host := loopback()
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

// TestDevicesBesideTheRealThing signs one browser in at both versions in turn, on one database. What a release without devices did is on its own, and
// each version ends what the other began.
func TestDevicesBesideTheRealThing(t *testing.T) {
	released, this := versions(t)
	t.Parallel()
	a, b := testkit.Configs(t)
	now := launch(t, [2]string{this, this}, a, b)
	key := join(t, this, now, "1", "ada")
	old := launch(t, [2]string{released, released}, a, b)
	desk, ada := now[0].browse(), now[0].browse()
	at := func(p *process) string {
		t.Helper()
		desk.client.Transport = p
		status, session := desk.signIn(testkit.Issuer, key)
		if status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		return session
	}
	first, second, theirs, after := at(now[0]), at(now[0]), at(old[0]), at(now[0])
	ada.signIn(testkit.Portal, key)
	device := func() map[string]string {
		t.Helper()
		all := map[string]string{}
		for _, one := range ada.portal().Sessions {
			if all[one.ID] = "none"; one.Device != nil {
				all[one.ID] = one.Device.ID
			}
		}
		return all
	}
	seen := device()
	if alike() { // each version knows the other's
		if len(seen) != 5 || seen[first] == "none" || seen[second] != seen[first] || seen[theirs] != seen[first] || seen[after] != seen[first] {
			t.Errorf("devices by session: %v", seen)
		}
		ada.client.Transport = old[0]
		if status := ada.post(testkit.Portal+"/api/devices/end", fields{"device": seen[first], "where": "auth.example.com"}, nil); status != http.StatusOK {
			t.Errorf("ending a device at the last release: %d", status)
		}
		ada.client.Transport = now[0]
		if left := device(); len(left) != 1 {
			t.Errorf("left: %v", left)
		}
		return
	}
	if len(seen) != 5 || seen[first] == "none" || seen[first] != seen[second] || seen[theirs] != "none" || seen[after] == "none" || seen[after] == seen[first] {
		t.Errorf("devices by session: %v", seen)
	}
	if status := ada.post(testkit.Portal+"/api/devices/end", fields{"device": seen[first], "where": "auth.example.com"}, nil); status != http.StatusOK {
		t.Errorf("ending a device: %d", status)
	}
	if status := ada.post(testkit.Portal+"/api/sessions/end", fields{"session": theirs, "where": "auth.example.com"}, nil); status != http.StatusOK {
		t.Errorf("ending what the last release began: %d", status)
	}
	ada.client.Transport = old[0]
	if status := ada.post(testkit.Portal+"/api/sessions/end", fields{"session": after}, nil); status != http.StatusOK {
		t.Errorf("ending a device's at the last release: %d", status)
	}
	ada.client.Transport = now[0]
	if left := device(); len(left) != 1 {
		t.Errorf("left: %v", left)
	}
}
