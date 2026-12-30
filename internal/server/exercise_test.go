package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"modernc.org/sqlite"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
	"github.com/justin13888/symbolon/internal/web"
)

// The exercise of docs/exercise.md: some days of ordinary use at two servers and three apps, with an attacker among it. `mise run exercise` writes
// what an investigator may see, and apart from it who did what. Every other run of the tests plays it too, and checks that what each did is still
// where the document says.

// The people's and the attacker's programs and places come from the same lists, so that neither gives anyone away.
var agents = []string{
	"Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
}

const (
	phoneAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1"
	attacker   = "attacker"
	stranger   = "stranger"
)

// Where a deed shows. All but listed is a limit that docs/trail.md names.
const (
	listed = "listed" // in entries of its own, or an app's log
	hidden = "hidden" // in the app's log, but in a trail only in how often something happened
	either = "either" // one of the two, for what an app does by itself all day
	erased = "erased" // in no trail, since someone wrote it again and nobody has a copy
)

// deed is one thing that someone did, for the solution.
type deed struct {
	At      time.Time `json:"at"`
	Who     string    `json:"who"`
	What    string    `json:"what"`
	Server  string    `json:"server"`
	Address string    `json:"address,omitempty"`
	Agent   string    `json:"agent,omitempty"`
	Result  string    `json:"result"`
	Shows   string    `json:"shows"`
	Entries []string  `json:"entries"` // the IDs of what each trail and app's log has of it
}

// person is someone with an account.
type person struct {
	accounts.Account
	key           *testkit.Passkey
	home          string
	laptop, phone *device
}

// device is a browser somewhere.
type device struct {
	*browser
	e              *exercise
	who            string // in the solution
	address, agent string
	session        [2]string
	grants         map[string]*grant
}

// grant is what an app has of a sign-in.
type grant struct {
	app, sid, person, access, refresh string
	key                               ed25519.PrivateKey
}

// plan is something that happens later.
type plan struct {
	at time.Time
	do func()
}

// exercise is one run.
type exercise struct {
	*testing.T
	*rand.Rand
	sites   []*site
	people  []*person
	admin   *person
	plans   []plan
	deeds   []deed
	now     *deed // what's happening
	logs    map[string][]string
	alarms  []string
	counts  [2]map[string]float64
	seen    [2]map[string]bool
	places  []string
	used    map[string]string // everything that lets someone in, and what it is
	said    *bytes.Buffer     // the servers' own log
	report  []string
	signed  int64
	days    int // how long life goes on
	limited string
}

var (
	// home is the server that each app signs people in at.
	home  = map[string]int{"notes": 0, "ledger": 0, "mail": 1}
	leads = map[string]string{"notes": callback, "ledger": ledgerCallback, "mail": "https://mail.example.com/callback"}
	apps  = []string{"notes", "mail", "ledger"}
	// fromApp is where each app calls from.
	fromApp = map[string]string{"notes": "10.8.0.11", "ledger": "10.8.0.12", "mail": "10.8.0.13"}
	names   = []string{"Ada", "Ben", "Carol", "Dana", "Emil", "Farah", "Goran", "Hana", "Igor", "Jonas", "Kim", "Lena"}
	did     = map[string][]string{
		"notes":  {"changed the note Holidays", "read the note Keys to the shed", "made the note Shopping", "deleted the note Budget"},
		"mail":   {"sent a message", "read 14 messages", "forwards all messages to other@example.com now", "deleted 3 messages"},
		"ledger": {"read the accounts", "exported all bookings", "booked 40.00", "changed the payee of a standing order"},
	}
	// bySQLite has SQLite go by the clock that the test has, as everything else does.
	bySQLite = sync.OnceFunc(func() {
		sqlite.MustRegisterScalarFunction("unixepoch", -1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			if len(args) > 0 {
				return float64(time.Now().UnixMilli()) / 1000, nil
			}
			return time.Now().Unix(), nil
		})
		sqlite.MustRegisterScalarFunction("strftime", -1, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
			return time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), nil
		})
	})
)

// begin starts two servers with their accounts on a Monday morning. copies says which of them sends the other its entries.
func (e *exercise) begin(copies ...int) {
	e.Helper()
	time.Sleep(time.Until(time.Date(2026, 10, 5, 6, 0, 0, 0, time.UTC)))
	e.logs, e.used = map[string][]string{}, map[string]string{}
	e.keep("app's secret", testkit.Secret)
	e.keep("app's private key", string(testkit.AppKey.Seed()))
	e.keep("code verifier", verifier)
	e.keepKey("line key", testkit.LineKey())
	for i, c := range testkit.Servers(e.T, 2) {
		e.keepKey("link key", c.Link.Key)
		for _, k := range c.SigningKeys {
			raw, err := x509.MarshalPKCS8PrivateKey(k.Signer)
			if err != nil {
				e.Fatal(err)
			}
			e.keep("signing key", string(raw))
			if seed, is := k.Signer.(ed25519.PrivateKey); is {
				e.keep("signing key", string(seed.Seed()))
			}
		}
		if slices.Contains(copies, i) {
			c.Trail.SendTo = []string{c.Peers[0].Name()}
		}
		c.Beta.DeviceJoin = true
		e.sites = append(e.sites, &site{run(e.T, c), c})
		e.seen[i], e.counts[i] = map[string]bool{}, map[string]float64{}
		e.sites[i].events.Trace(e.Context(), telemetry.ServerStarted, "version", "v0.7.0")
	}
	for _, i := range e.Perm(240) {
		e.places = append(e.places, fmt.Sprintf([]string{"192.0.2.%d", "198.51.100.%d", "203.0.113.%d"}[i%3], 5+i))
	}
	office := e.place()
	ids := e.Perm(90)
	for i, n := range e.Perm(len(names))[:3+e.days/2+1] {
		p := &person{Account: accounts.Account{
			ID: strconv.Itoa(10 + ids[i]), Username: strings.ToLower(names[n]), Name: names[n], Email: strings.ToLower(names[n]) + "@example.com", Admin: i == 0,
			Apps: map[string][]string{"notes": {"editor"}, "mail": {}},
		}, key: e.passkey(), home: e.place()}
		if i < 2 || e.IntN(2) == 0 {
			p.Apps["ledger"] = []string{"reader"}
		}
		p.key.Options.BackupEligible = i == 1 || e.IntN(2) == 0
		e.people = append(e.people, p)
		p.laptop, p.phone = e.device(p.ID, office, agents[e.IntN(len(agents))]), e.device(p.ID, e.place(), phoneAgent)
	}
	e.admin = e.people[0]
	for _, p := range e.people {
		e.sites[0].knows(e, facts.Line{Purpose: facts.SetAccount, Account: &p.Account})
	}
	for _, p := range e.people {
		e.do(p.ID, p.laptop, 0, "makes the first passkey", func() string { return e.join(p, p.laptop, e.invite(p.ID, false), p.key) })
		e.approves()
	}
	e.life()
}

// knows has a server learn a line that was signed before the trail began.
func (s *site) knows(e *exercise, l facts.Line) {
	if err := s.store.Learn(e.Context(), []facts.Line{e.sign(l)}, nil); err != nil {
		e.Fatal(err)
	}
}

// place returns an address that nobody had yet.
func (e *exercise) place() (one string) {
	one, e.places = e.places[0], e.places[1:]
	return one
}

// keep notes something that must never be in a trail.
func (e *exercise) keep(what, secret string) {
	if len(secret) < 20 {
		e.Fatalf("%s is %q", what, secret)
	}
	e.used[secret] = what
}

// keepKey does the same for a line or link key, as text and as the seeds of its two halves.
func (e *exercise) keepKey(what string, k *hybrid.PrivateKey) {
	text := k.Encode()
	seeds, err := base64.RawURLEncoding.DecodeString(text[strings.LastIndex(text, ".")+1:])
	if err != nil || len(seeds) != 64 {
		e.Fatalf("%s: %d bytes, %v", what, len(seeds), err)
	}
	for _, one := range []string{text, string(seeds), string(seeds[:32]), string(seeds[32:])} {
		e.keep(what, one)
	}
}

// passkey returns a new passkey.
func (e *exercise) passkey() *testkit.Passkey {
	made := testkit.NewPasskey()
	e.keep("passkey's whole ID", string(made.ID()))
	e.keep("passkey's private key", string(made.Private()))
	return made
}

// proofKey returns a new key that tokens get bound to.
func (e *exercise) proofKey() ed25519.PrivateKey {
	made := key()
	e.keep("token-binding key", string(made.Seed()))
	return made
}

// sign signs a line as the approver does. testkit's clock would be that of the other tests.
func (e *exercise) sign(l facts.Line) facts.Line {
	e.Helper()
	l.Audience = testkit.RPID
	signed, err := facts.Sign(testkit.LineKey(), l, time.Now(), e.signed, facts.MaxLifetime)
	if err != nil {
		e.Fatal(err)
	}
	e.signed = signed.Time
	e.keep("signed line", signed.Text)
	return *signed
}

// device returns a new browser at an address.
func (e *exercise) device(who, address, agent string) *device {
	jar, _ := cookiejar.New(nil)
	d := &device{e: e, who: who, address: address, agent: agent, grants: map[string]*grant{}}
	d.browser = &browser{e.T, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	d.client.Transport = trip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.RemoteAddr = d.address + ":1"
		if strings.Contains(d.address, ":") {
			r.RemoteAddr = "[" + d.address + "]:1"
		}
		r.Header.Set("User-Agent", d.agent)
		for _, s := range e.sites {
			if r.URL.Host == s.config.Name() || "https://"+r.URL.Host == s.config.Portal.URL {
				response, err := s.RoundTrip(r)
				for _, c := range response.Cookies() {
					if c.Value != "" { // or it takes one away
						e.keep("cookie", c.Value)
					}
				}
				return response, err
			}
		}
		return nil, fmt.Errorf("nobody is at %s", r.URL.Host)
	})
	return d
}

// copied returns the cookies of a browser, as they're now, in someone else's.
func (d *device) copied(who, address, agent string) *device {
	other := d.e.device(who, address, agent)
	for _, s := range d.e.sites {
		for _, at := range []string{s.config.Issuer, s.config.Portal.URL} {
			site, _ := url.Parse(at)
			other.client.Jar.SetCookies(site, d.client.Jar.Cookies(site))
		}
	}
	other.session = d.session
	return other
}

// soon has something happen a while from now, and a bit more.
func (e *exercise) soon(after time.Duration, do func()) {
	e.plans = append(e.plans, plan{time.Now().Add(after + e.N64(after/4+time.Second)), do})
}

// on has something happen on a day, the first being 0, at some time in the hour.
func (e *exercise) on(day, hour int, do func()) {
	at := time.Date(2026, 10, 5+day, hour, 0, 0, 0, time.UTC).Add(e.N64(50 * time.Minute))
	e.plans = append(e.plans, plan{at, do})
}

// N64 returns a random duration.
func (e *exercise) N64(below time.Duration) time.Duration {
	return time.Duration(e.Int64N(int64(below)))
}

// tick lets a few seconds go by, as between two clicks.
func (e *exercise) tick() { time.Sleep(time.Second + e.N64(6*time.Second)) }

// play has all that's planned happen, in order, and then a quiet day.
func (e *exercise) play() {
	for len(e.plans) > 0 {
		i := 0
		for j := range e.plans {
			if e.plans[j].at.Before(e.plans[i].at) {
				i = j
			}
		}
		next := e.plans[i]
		e.plans = slices.Delete(e.plans, i, i+1)
		e.pass(next.at)
		next.do()
	}
	e.pass(time.Now().Add(26 * time.Hour))
}

// pass lets time go by, and has the servers do what they do meanwhile.
func (e *exercise) pass(until time.Time) {
	for time.Now().Before(until) {
		time.Sleep(min(time.Until(until), time.Until(time.Now().Truncate(time.Hour).Add(time.Hour))))
		e.settle(time.Now().UTC().Hour()%6 == 0) // in truth it's each minute, but that takes long, and changes only when a copy arrives
		e.watch()
		for _, s := range e.sites {
			if err := s.expire(e.Context()); err != nil {
				e.Fatal(err)
			}
		}
		if time.Now().Equal(time.Now().Truncate(24 * time.Hour)) {
			for _, s := range e.sites {
				size, _ := s.store.TrailSize(e.Context())
				e.alarms = append(e.alarms, fmt.Sprintf("%s %s symbolon_trail_entries is %d", stamp(), s.config.Name(), size))
			}
		}
	}
}

// stamp is the time, as logs have it.
func stamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// settle writes both trails, and may have the servers talk.
func (e *exercise) settle(talk bool) {
	if e.collect(); talk {
		e.talk()
		e.collect()
	}
}

// watch notes what a monitor would alert on.
func (e *exercise) watch() {
	on := alerts(e.T)
	for i, s := range e.sites {
		w := &bytes.Buffer{}
		if err := s.events.Write(w, nil); err != nil {
			e.Fatal(err)
		}
		for line := range strings.Lines(w.String()) {
			name, value, _ := strings.Cut(strings.TrimSpace(line), "} ")
			_, event, found := strings.Cut(name, `symbolon_events_total{event="`)
			count, _ := strconv.ParseFloat(value, 64)
			event = strings.TrimSuffix(event, `"`)
			if more := count - e.counts[i][event]; found && more > 0 {
				if slices.Contains(on, event) {
					e.alarms = append(e.alarms, fmt.Sprintf("%s %s symbolon_events_total %s +%v", stamp(), s.config.Name(), event, more))
				}
				e.counts[i][event] = count
			}
		}
	}
}

// alerts returns the events that docs/deployment.md says to alert on.
func alerts(t *testing.T) (all []string) {
	raw, err := os.ReadFile("../../docs/deployment.md")
	_, table, _ := strings.Cut(string(raw), "Alert on any increase of these events:")
	table, _, _ = strings.Cut(table, "\nAlert too")
	for line := range strings.Lines(table) {
		if name, found := strings.CutPrefix(line, "| `"); found {
			name, _, _ = strings.Cut(name, "`")
			all = append(all, name)
		}
	}
	if err != nil || len(all) < 10 {
		t.Fatalf("alerts on %q, %v", all, err)
	}
	return all
}

// collect writes both trails, and has what's happening own the entries that are new.
func (e *exercise) collect() {
	for i, s := range e.sites {
		s.Server.write(e.Context(), false)
		for before, more := int64(1<<62), true; more; { // the newest first, up to one that it knows
			next, err := s.store.History(e.Context(), "", before, 50)
			if err != nil {
				e.Fatal(err)
			}
			more = len(next) == 50
			for _, one := range next {
				if before = one.Number; e.seen[i][one.ID] {
					more = false
					break
				}
				e.seen[i][one.ID] = true
				if e.now != nil && one.Times == 0 {
					e.now.Entries = append(e.now.Entries, one.ID)
				}
			}
		}
	}
}

// read returns a server's trail, or its copy of another one's.
func (e *exercise) read(i int, of string) (all []trail.Entry) {
	if _, _, err := e.sites[i].store.Trail(e.Context(), of, func(text string) error {
		var one trail.Entry
		all = append(all, one)
		return json.Unmarshal([]byte(text), &all[len(all)-1])
	}); err != nil {
		e.Fatal(err)
	}
	return all
}

// talk has each server call the other until both have said what they have to. No time goes by while anyone listens on a network, so
// they do only meanwhile.
func (e *exercise) talk() {
	ctx, stop := context.WithCancel(e.Context())
	var running, closing sync.WaitGroup
	defer closing.Wait()
	told := []chan struct{}{make(chan struct{}, 100), make(chan struct{}, 100)} // by whom
	over, cancel := context.WithCancel(ctx)
	cancel()
	var done bool
	var busy sync.RWMutex // or a request that's cut short would be refused, and that's an alarm
	for i, s := range e.sites {
		link := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			busy.RLock()
			defer busy.RUnlock()
			if done {
				return
			}
			s.Link.Handler.ServeHTTP(w, r)
			if r.URL.Path != "/trail" {
				return
			}
			// One that comes after a talk is the last. What was written before may bring another one meanwhile.
			if of, err := e.sites[1-i].peers.Status(e.Context()); err != nil || of[0].Result == peers.Reached {
				told[1-i] <- struct{}{}
			}
		}))
		link.TLS, link.Config.ConnState, link.Config.ConnContext = s.Link.TLSConfig, s.Link.ConnState, s.Link.ConnContext
		link.StartTLS()
		defer closing.Go(link.Close) // both at once, since a connection may wait a moment, and time stands still until nobody listens
		e.sites[1-i].config.Peers[0].Address = link.Listener.Addr().String()
	}
	for i, s := range e.sites {
		_ = s.peers.Talk(over, e.sites[1-i].config.Name()) // fails, so that what the last talk came to doesn't count
		running.Go(func() { s.peers.Run(ctx) })
	}
	for _, one := range told {
		<-one
	}
	busy.Lock()
	done = true
	busy.Unlock()
	stop()
	running.Wait()
}

// silence has the second server say nothing for a while. The first goes on calling.
func (e *exercise) silence(length time.Duration) {
	e.sites[0].config.Peers[0].Address = "127.0.0.1:1" // where nobody answers
	ctx, stop := context.WithCancel(e.Context())
	var running sync.WaitGroup
	running.Go(func() { e.sites[0].peers.Run(ctx) })
	time.Sleep(length)
	stop()
	running.Wait()
}

// do has someone do something now, and notes what comes of it.
func (e *exercise) do(who string, d *device, server int, what string, do func() string) string {
	e.settle(false)
	one := deed{At: time.Now().UTC().Truncate(time.Millisecond), Who: who, Entries: []string{}, What: what, Server: e.sites[server].config.Name(), Shows: listed}
	if e.limited != "" {
		one.Shows = e.limited
	}
	if d != nil {
		one.Address, one.Agent = d.address, d.agent
	}
	e.now = &one
	e.tick()
	one.Result = do()
	e.settle(who == attacker || who == e.admin.ID) // for the others it can wait
	e.now = nil
	e.deeds = append(e.deeds, one)
	return one.Result
}

// log adds a line to an app's log, as the README says to: with the sid of every sign-in and change.
func (e *exercise) log(app string, line fields) {
	id := cryptorand.Text()
	line["id"], line["time"] = id, stamp()
	raw, _ := json.Marshal(line)
	e.logs[app] = append(e.logs[app], string(raw))
	if e.now != nil {
		e.now.Entries = append(e.now.Entries, id)
	}
}

// calls returns an app's own way to a server, and what proves the app there.
func (e *exercise) calls(app string) (at http.RoundTripper, proof []string) {
	issuer := e.sites[home[app]].config.Issuer
	at = trip(func(r *http.Request) (*http.Response, error) {
		r.RemoteAddr = fromApp[app] + ":1"
		r.Header.Set("User-Agent", app+"/3.2")
		return e.sites[home[app]].at(issuer).RoundTrip(r)
	})
	if app == "ledger" {
		proof = asLedger(e.T, "aud", issuer)
		e.keep("app's assertion", proof[5])
		return at, proof
	}
	return at, []string{"client_id", app, "client_secret", testkit.Secret}
}

// proves returns an app's proof of its key, if it has one.
func (e *exercise) proves(g *grant, method, path string, more ...any) []string {
	if g.app == "notes" {
		return nil
	}
	one := prove(e.T, g.key, method, path, append([]any{"htu", e.sites[home[g.app]].config.Issuer + path}, more...)...)
	e.keep("proof", one)
	return []string{one}
}

// opens opens an app: with a passkey, or if it's nil with the sign-in that the browser has. It returns what came of it.
func (d *device) opens(app string, key *testkit.Passkey) string {
	e, at := d.e, home[app]
	issuer := e.sites[at].config.Issuer
	address := strings.Replace(authorize("client_id", app, "redirect_uri", leads[app]), testkit.Issuer, issuer, 1)
	call, proof := e.calls(app)
	if app != "notes" {
		u, _ := url.Parse(address)
		pairs := proof
		for name, values := range u.Query() {
			pairs = append(pairs, name, values[0])
		}
		status, got := postForm(e.T, call, "/oauth/par", nil, pairs...)
		uri, _ := got["request_uri"].(string)
		if status != http.StatusCreated {
			e.Fatalf("%s can't push: %d %v", app, status, got)
		}
		e.keep("request URI", uri)
		address = issuer + "/authorize?" + url.Values{"client_id": {app}, "request_uri": {uri}}.Encode()
	}
	_, next, body := d.get(address)
	if next == nil || next.Path != "/login" {
		e.Fatalf("opening %s: %v %s", app, next, body)
	}
	request := next.Query().Get("request")
	e.tick()
	if key != nil {
		var p prompt
		d.post(issuer+"/api/requests/"+request+"/ask", nil, &p)
		e.tick()
		var out struct{ Session, Detail string }
		answer := json.RawMessage(key.Answer(e.T, issuer, p.Options))
		if status := d.post(issuer+"/api/sign-in", fields{"request": request, "id": p.ID, "answer": answer}, &out); status != http.StatusOK {
			return "refused the passkey: " + out.Detail
		}
		d.session[at] = out.Session
	}
	var out struct{ Next, Detail string }
	switch status := d.post(issuer+"/api/requests/"+request+"/continue", fields{"session": d.session[at]}, &out); status {
	case http.StatusOK:
	case http.StatusUnauthorized: // so the page asks for a passkey, which nobody has
		d.post(issuer+"/api/requests/"+request+"/ask", nil, nil)
		return "asked for a passkey, and got none"
	default:
		return "refused the app: " + out.Detail
	}
	_, next, body = d.get(issuer + out.Next)
	if next == nil || next.Query().Get("code") == "" {
		e.Fatalf("%s gets no code: %v %s", app, next, body)
	}
	g := &grant{app: app, person: e.whose(at, d.session[at]), key: e.proofKey()}
	code := next.Query().Get("code")
	e.keep("code", code)
	call, proof = e.calls(app)
	g.took(e, call, append(proof, "grant_type", "authorization_code", "code", code, "redirect_uri", leads[app], "code_verifier", verifier))
	g.sid = store.SID(d.session[at], app)
	d.grants[app] = g
	e.log(app, fields{"event": "signed_in", "sub": g.person, "sid": g.sid, "client": d.address, "server": e.sites[at].config.Name()})
	g.goesOn(e, d)
	return "in"
}

// whose returns the person of a session.
func (e *exercise) whose(at int, session string) string {
	all, err := e.sites[at].store.Sessions(e.Context())
	i := slices.IndexFunc(all, func(one store.Session) bool { return one.ID == session })
	if err != nil || i < 0 {
		e.Fatalf("no session %s: %v", session, err)
	}
	return all[i].Person
}

// took trades something for tokens, and reports whether it got them.
func (g *grant) took(e *exercise, call http.RoundTripper, pairs []string) bool {
	status, got := postForm(e.T, call, "/oauth/token", e.proves(g, "POST", "/oauth/token"), pairs...)
	if status != http.StatusOK {
		return false
	}
	g.access = got["access_token"].(string)
	if next, there := got["refresh_token"].(string); there { // for the others the first one goes on working
		g.refresh = next
	}
	e.keep("access token", g.access)
	e.keep("refresh token", g.refresh)
	if token, there := got["id_token"].(string); there {
		e.keep("ID token", token)
	}
	return true
}

// goesOn has the app ask about the person now and again by itself, and renew its access, until the sign-in ends or they open it again.
func (g *grant) goesOn(e *exercise, d *device) {
	who := d.who
	e.soon(time.Hour+e.N64(2*time.Hour), func() {
		if d.grants[g.app] != g {
			return
		}
		var renewed bool
		e.limited = either
		defer func() { e.limited = "" }()
		name := who
		if who != attacker {
			name = "app"
		}
		e.do(name, nil, home[g.app], g.app+" renews its access by itself, from a sign-in of "+who, func() string {
			call, proof := e.calls(g.app)
			if renewed = g.took(e, call, append(proof, "grant_type", "refresh_token", "refresh_token", g.refresh)); !renewed {
				return "refused"
			}
			r := httptest.NewRequestWithContext(e.Context(), http.MethodGet, testkit.Issuer+"/userinfo", nil)
			r.Header.Set("Authorization", "Bearer "+g.access)
			if proof := e.proves(g, "GET", "/userinfo", "ath", ath(g.access)); proof != nil {
				r.Header.Set("Authorization", "DPoP "+g.access)
				r.Header.Set("DPoP", proof[0])
			}
			if response, err := call.RoundTrip(r); err != nil || response.StatusCode != http.StatusOK {
				e.Errorf("%s asks who it is: %v, %v", g.app, response, err)
			}
			return "renewed"
		})
		if renewed {
			g.goesOn(e, d)
		}
	})
}

// uses does something in an app, where a sign-in lasts until the app hears otherwise.
func (d *device) uses(app, what string) string {
	g := d.grants[app]
	d.e.log(app, fields{"event": "action", "did": what, "sub": g.person, "sid": g.sid, "client": d.address})
	return "done"
}

// something returns what one can do in an app.
func (e *exercise) something(app string) string { return did[app][e.IntN(len(did[app]))] }

// works opens an app and does something there.
func (d *device) works(app string, key *testkit.Passkey) {
	how := "with the sign-in it has"
	if key != nil {
		how = "with a passkey"
	}
	if d.e.do(d.who, d, home[app], "opens "+app+" "+how, func() string { return d.opens(app, key) }) == "in" {
		what := d.e.something(app)
		d.e.do(d.who, d, home[app], what+" in "+app, func() string { return d.uses(app, what) })
	}
}

// portalURL is the portal of a server.
func (e *exercise) portalURL(at int) string { return e.sites[at].config.Portal.URL }

// looks signs in to a portal, and looks at it.
func (d *device) looks(at int, key *testkit.Passkey) {
	d.e.do(d.who, d, at, "signs in to the portal", func() string {
		status, _ := d.signIn(d.e.portalURL(at), key)
		d.e.tick()
		d.get(d.e.portalURL(at) + "/api/portal")
		return map[bool]string{true: "in", false: "refused"}[status == http.StatusOK]
	})
}

// sends does something at a portal, with a fresh passkey if there's an action.
func (d *device) sends(at int, path, action, target string, key *testkit.Passkey, more fields) string {
	in := fields{}
	if action != "" {
		in = d.prove(d.e.portalURL(at), action, target, key)
	}
	maps.Copy(in, more)
	var out struct{ Detail, Link string }
	d.e.tick()
	if status := d.post(d.e.portalURL(at)+path, in, &out); status != http.StatusOK {
		return "refused: " + out.Detail
	}
	if _, link, found := strings.Cut(out.Link, "#"); found {
		d.e.keep("link", link)
		return link
	}
	if path == "/api/people/block" || path == "/api/devices/end" { // which the servers tell each other at once
		d.e.talk()
	}
	return "done"
}

// invite returns the secret of a link for someone, made by a line.
func (e *exercise) invite(who string, replace bool) string {
	d := e.device("approver", e.admin.laptop.address, "symbolon-approver")
	l := e.sign(facts.Line{Purpose: facts.Invite, Who: e.person(who).Username, Replace: replace})
	var out struct{ Invite string }
	if status := d.post(e.portalURL(0)+"/api/lines/use", fields{"line": l.Text}, &out); status != http.StatusOK {
		e.Fatalf("a link: %d", status)
	}
	e.keep("link", out.Invite)
	return out.Invite
}

// person returns the one with an ID.
func (e *exercise) person(id string) *person {
	return e.people[slices.IndexFunc(e.people, func(p *person) bool { return p.ID == id })]
}

// join makes a passkey with a link.
func (e *exercise) join(p *person, d *device, invite string, key *testkit.Passkey) string {
	d.visit(e.portalURL(0) + "/join")
	var made prompt
	if status := d.post(e.portalURL(0)+"/api/invites/begin", fields{"invite": invite}, &made); status != http.StatusOK {
		return "refused"
	}
	e.tick()
	answer := json.RawMessage(key.Register(e.T, e.portalURL(0), made.Options))
	d.post(e.portalURL(0)+"/api/invites/add", fields{"invite": invite, "name": p.Name + "'s", "id": made.ID, "answer": answer}, nil)
	return "waits for approval"
}

// approves signs whatever waits at either server, as an admin does who takes it for what it says.
func (e *exercise) approves() {
	for at, s := range e.sites {
		pending, err := s.store.Pending(e.Context())
		if err != nil {
			e.Fatal(err)
		}
		for _, p := range pending {
			e.enters(at, fmt.Sprintf("approves the change %s for %s", p.Line.Purpose, p.Account), p.Line)
		}
	}
}

// enters signs a line and has the approver bring it to a server.
func (e *exercise) enters(at int, what string, l facts.Line) {
	d := e.device("approver", e.admin.laptop.address, "symbolon-approver")
	e.do(e.admin.ID, d, at, what, func() string {
		if l.Purpose == facts.StartOver || l.Purpose == facts.Unblock {
			blocks, err := e.sites[at].store.Learned(e.Context())
			if err != nil {
				e.Fatal(err)
			}
			for l.Lifts = nil; len(l.Lifts) < len(blocks[l.About()]); {
				l.Lifts = append(l.Lifts, blocks[l.About()][len(l.Lifts)].ID)
			}
		}
		var out struct{ Detail string }
		if status := d.post(e.portalURL(at)+"/api/lines/use", fields{"line": e.sign(l).Text}, &out); status != http.StatusOK {
			e.Fatalf("a line for %s: %d %s", l.About(), status, out.Detail)
		}
		e.talk()
		return "done"
	})
}

// life plans what everyone does on five days, and what strangers do.
func (e *exercise) life() {
	for day := range e.days {
		for _, p := range e.people {
			office := p.laptop.address
			e.on(day, 7+e.IntN(3), func() { p.laptop.address = office; p.laptop.works("notes", p.key) })
			e.on(day, 7+e.IntN(3), func() { // at home, at the office or on the way
				p.phone.address = []string{p.home, office, e.place()}[e.IntN(3)]
				p.phone.works("mail", p.key)
			})
			if e.IntN(2) == 0 { // the same sign-in, on a network where nobody was before
				e.on(day, 18+e.IntN(3), func() { p.phone.address = e.place(); p.phone.works("mail", nil) })
			}
			if p.Apps["ledger"] != nil {
				e.on(day, 11+e.IntN(2), func() { p.laptop.works("ledger", nil) })
			}
			if e.IntN(3) == 0 { // the same sign-in, from another place
				e.on(day, 16+e.IntN(2), func() { p.laptop.address = p.home; p.laptop.works("notes", nil) })
			}
			if e.IntN(4) == 0 {
				e.on(day, 13+e.IntN(3), func() { p.laptop.looks(e.IntN(2), p.key) })
			}
			if e.IntN(6) == 0 {
				e.on(day, 14, func() {
					e.do(p.ID, p.phone, 0, "opens notes, and leaves at the prompt", func() string {
						had := p.phone.session
						defer func() { p.phone.session = had }()
						p.phone.session[0] = ""
						return p.phone.opens("notes", nil)
					})
				})
			}
		}
		e.on(day, e.IntN(24), func() {
			d := e.device(stranger, e.place(), agents[e.IntN(len(agents))])
			unknown := e.passkey()
			unknown.Options.UserHandle = []byte(e.people[2].ID)
			e.do(stranger, d, 0, "opens notes with a passkey that nobody has", func() string { return d.opens("notes", unknown) })
		})
	}
}

// rewrite has whoever owns a server write its trail again from the start, hashes and all.
func (e *exercise) rewrite(at int, change func(trail.Entry) (trail.Entry, bool)) {
	e.collect()
	db, err := sql.Open("sqlite", e.sites[at].config.Database+"?_pragma=busy_timeout(5000)")
	if err != nil {
		e.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	kept, before, number := e.read(at, ""), "", int64(0)
	if _, err := db.ExecContext(e.Context(), "DELETE FROM trail"); err != nil {
		e.Fatal(err)
	}
	for _, one := range kept {
		one, stays := change(one)
		if !stays {
			continue
		}
		number++
		one.Number, one.Before = number, before
		text, _ := one.Text()
		if _, err := db.ExecContext(e.Context(), "INSERT INTO trail (number, time, text) VALUES (?, ?, ?)", number, one.Time.UnixMilli(), text); err != nil {
			e.Fatal(err)
		}
		before = trail.Hash(text)
	}
	if _, err := db.ExecContext(e.Context(), "UPDATE meta SET value = ? WHERE key = 'trail'", trail.End(number, before)); err != nil {
		e.Fatal(err)
	}
}

// machine adds an account of a machine's: with a secret for both servers, or else a key.
func (e *exercise) machine(name string, key ed25519.PrivateKey, from ...string) (id string) {
	id = strconv.Itoa(100 + e.IntN(100))
	a := accounts.Account{ID: id, Username: name, Name: name, Machine: true, Apps: map[string][]string{"notes": {"reader"}}, From: from}
	if key == nil {
		sum := sha256.Sum256([]byte(machineSecret))
		a.LegacyWithoutDPoP = true
		a.Secrets = []accounts.Secret{{Hash: hex.EncodeToString(sum[:]), Expires: time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second), Servers: []string{auth, auth2}}}
		e.keep("machine's secret", machineSecret)
	} else {
		a.Keys = []accounts.Key{accounts.NewKey(key.Public().(ed25519.PublicKey))}
		e.keep("machine's key", string(key.Seed()))
	}
	e.enters(0, "adds the machine "+name, facts.Line{Purpose: facts.SetAccount, Account: &a})
	return id
}

const machineSecret = "symbolon_secret_4fJk2Lw9Qz7Xn3Vb8Rt6Yp1Hs5"

// asks has a machine get a token at a server and use it at notes, which asks symbolon about it.
func (e *exercise) asks(who, id, name string, key ed25519.PrivateKey, address string) {
	d := &device{address: address, agent: name + "/1.4"}
	e.do(who, d, 0, "gets a token as the machine "+name+" and reads all notes", func() string {
		call := trip(func(r *http.Request) (*http.Response, error) {
			r.RemoteAddr = address + ":1"
			r.Header.Set("User-Agent", d.agent)
			return e.sites[0].at(testkit.Issuer).RoundTrip(r)
		})
		pairs, proofs := []string{"client_id", name, "client_secret", machineSecret}, []string(nil)
		if key != nil {
			claims := ledgerClaims("iss", name, "sub", name)
			signed := sign(e.T, jose.EdDSA, key, nil, claims)
			pairs = []string{"client_assertion_type", assertionType, "client_assertion", signed}
			proofs = []string{prove(e.T, e.proofKey(), "POST", "/oauth/token")}
			e.keep("machine's assertion", signed)
			e.keep("proof", proofs[0])
		}
		status, got := postForm(e.T, call, "/oauth/token", proofs, append(pairs, "grant_type", "client_credentials", "audience", "notes")...)
		if status != http.StatusOK {
			return "refused"
		}
		token := got["access_token"].(string)
		e.keep("machine's token", token)
		at, proof := e.calls("notes")
		if _, about := postForm(e.T, at, "/oauth/introspect", nil, append(proof, "token", token)...); about["active"] != true {
			e.Errorf("the token of %s: %v", name, about)
		}
		e.log("notes", fields{"event": "action", "did": "read all notes", "sub": id, "client": address})
		return "done"
	})
}

// attack does something as the attacker.
func (d *device) attack(at int, what string, do func() string) {
	d.e.do(attacker, d, at, what, do)
}

// elsewhere is the attacker's own browser.
func (e *exercise) elsewhere() *device {
	return e.device(attacker, e.place(), agents[e.IntN(len(agents))])
}

// tells adds to the report that the investigator gets.
func (e *exercise) tells(format string, values ...any) {
	e.report = append(e.report, fmt.Sprintf(format, values...))
}

// passkeyLeaks has someone's synced passkey used elsewhere, for whatever one can do with it. They get a new laptop meanwhile.
func passkeyLeaks(e *exercise) {
	e.begin(0, 1)
	v, day := e.people[1], e.first()
	other, own := e.people[2], e.passkey()
	delete(v.Apps, "ledger")
	e.enters(0, "takes ledger from "+v.Name, facts.Line{Purpose: facts.SetAccount, Account: &v.Account})
	x, y := e.elsewhere(), e.elsewhere()
	leakedKey := *v.key
	e.on(day, 10+e.IntN(9), func() {
		x.works("notes", &leakedKey)
		e.do(attacker, x, 0, "opens ledger, which that person may not use", func() string { return x.opens("ledger", nil) })
		e.soon(12*time.Minute, func() {
			x.looks(0, &leakedKey)
			with := x.keysAt(e.portalURL(0))[0]
			x.attack(0, "asks for a passkey of their own", func() string { return e.adds(x, &leakedKey, own, with) })
			e.soon(15*time.Minute, e.approves)
		})
		e.soon(30*time.Minute, func() {
			x.works("mail", &leakedKey)
			x.attack(1, "has mail forward everything", func() string { return x.uses("mail", did["mail"][2]) })
		})
	})
	e.on(day+1, 8, func() { // which looks the same, but is theirs
		v.laptop = e.device(v.ID, []string{v.home, e.place()}[e.IntN(2)], agents[e.IntN(len(agents))])
		v.laptop.works("notes", v.key)
	})
	e.on(day+1, 9, func() { // and so does this
		other.laptop.looks(0, other.key)
		with := other.laptop.keysAt(e.portalURL(0))[0]
		e.do(other.ID, other.laptop, 0, "asks for a second passkey", func() string { return e.adds(other.laptop, other.key, e.passkey(), with) })
		e.soon(10*time.Minute, e.approves)
	})
	e.on(day+1, 14+e.IntN(4), func() {
		y.works("notes", own)
		y.looks(0, own)
		y.attack(0, "ends the session of "+v.Name+"'s laptop", func() string {
			return y.sends(0, "/api/sessions/end", "", "", nil, fields{"session": v.laptop.session[0], "where": auth})
		})
	})
	e.on(day+2, 12, func() {
		e.admin.laptop.looks(1, e.admin.key)
		e.do(e.admin.ID, e.admin.laptop, 1, "blocks "+v.Name, func() string {
			return e.admin.laptop.sends(1, "/api/people/block", "block", v.ID, e.admin.key, fields{"person": v.ID})
		})
		for _, one := range []struct {
			*device
			key *testkit.Passkey
			app string
		}{{x, &leakedKey, "notes"}, {y, own, "mail"}, {y, own, "notes"}} {
			e.soon(time.Hour, func() { one.works(one.app, one.key) })
		}
	})
	e.on(day+2, 17, func() {
		v.key = e.passkey()
		e.do(v.ID, v.laptop, 0, "makes a new passkey with a link that starts over", func() string { return e.join(v, v.laptop, e.invite(v.ID, true), v.key) })
		e.approves()
		e.soon(20*time.Minute, func() { v.laptop.works("notes", v.key) })
		e.soon(2*time.Hour, func() { x.works("notes", &leakedKey) })
	})
	e.tells("%s (account %s): \"On %s the maker of my password manager wrote that someone had been in my account there, they can't say since when. My passkey was in it. Later I saw that my mail does things I never told it to.\"", v.Name, v.ID, weekday(day+2))
	e.tells("%s, who is the admin: \"I blocked %s at once, and later let them start over with a link. Before that I approved what waited, as every day, without asking anyone.\"", e.admin.Name, v.Name)
}

// first returns the day on which it begins.
func (e *exercise) first() int { return 1 + e.IntN(e.days-2) }

// weekday names a day of the run.
func weekday(day int) string {
	return time.Date(2026, 10, 5+day, 0, 0, 0, 0, time.UTC).Weekday().String()
}

// keysAt lists the passkeys that a portal shows.
func (d *device) keysAt(portal string) (keys []string) {
	var answer struct {
		Portal struct{ Passkeys []struct{ ID string } }
	}
	_, _, body := d.get(portal + "/api/portal")
	if err := json.Unmarshal([]byte(body), &answer); err != nil || len(answer.Portal.Passkeys) == 0 {
		d.t.Fatalf("no passkeys: %v in %s", err, body)
	}
	for _, key := range answer.Portal.Passkeys {
		keys = append(keys, key.ID)
	}
	return keys
}

// adds asks for another passkey for whoever is signed in to the first portal.
func (e *exercise) adds(d *device, with, added *testkit.Passkey, id string) string {
	var made prompt
	portal := e.portalURL(0)
	if status := d.post(portal+"/api/passkeys/begin", named(d.prove(portal, "add-passkey", "", with), "Phone"), &made); status != http.StatusOK {
		return "refused"
	}
	e.tick()
	answer := json.RawMessage(added.Register(e.T, portal, made.Options))
	if status := d.post(portal+"/api/passkeys/add", fields{"id": made.ID, "name": "Phone", "with": id, "answer": answer}, nil); status != http.StatusOK {
		return "refused"
	}
	return "waits for approval"
}

// phoneStolen has an unlocked phone taken, whose browser was joined at both servers, and someone else's cookies copied from a laptop.
func phoneStolen(e *exercise) {
	e.begin(0, 1)
	v, w, day := e.people[1], e.people[2], e.first()
	w.Apps["ledger"] = []string{"reader"}
	e.enters(0, "gives ledger to "+w.Name, facts.Line{Purpose: facts.SetAccount, Account: &w.Account})
	e.on(day, 10, func() { // so its sessions live when it's taken
		v.phone.works("notes", v.key)
		v.phone.looks(0, v.key)
		e.do(v.ID, v.phone, 0, "joins the phone's browser at both servers", func() string {
			for _, server := range []string{auth, auth2} {
				_, there := v.phone.leaves(testkit.Portal, server, v.key)
				_, begun := question(e.T, there)
				e.keep("join's value", begun["value"].(string))
				e.tick()
				_, back := v.phone.says(there, v.key)
				_, answer, _ := strings.Cut(back, "/#")
				said, _ := url.ParseQuery(answer)
				e.keep("join's answer", said.Get("device"))
				if status := v.phone.returns(back); status != http.StatusOK {
					e.Fatalf("joining %s: %d", server, status)
				}
			}
			return "joined"
		})
	})
	e.on(day, 15, func() { // from where it was, and then not
		phone := *v.phone
		x := &phone
		x.who = attacker
		where := e.place()
		x.works("mail", nil)
		e.soon(20*time.Minute, func() {
			v.phone.address, x.address = where, where // one browser, of which this is a copy
			x.works("notes", nil)
			x.works("ledger", nil)
			x.attack(0, "opens the portal, which is idle, and leaves at the prompt", func() string {
				x.get(testkit.Portal + "/api/portal")
				x.post(testkit.Portal+"/api/sign-in/ask", nil, nil)
				return "asked for a passkey, and got none"
			})
		})
		e.soon(4*time.Hour, func() { x.works("mail", nil) })
	})
	e.on(day, 17, func() {
		v.laptop.address = v.home
		v.laptop.looks(0, v.key)
		for at, s := range e.sites {
			e.do(v.ID, v.laptop, 0, "ends the phone's sessions at "+s.config.Name(), func() string {
				all, err := s.store.Sessions(e.Context())
				i := slices.IndexFunc(all, func(one store.Session) bool { return one.ID == v.phone.session[at] })
				if err != nil || i < 0 {
					return "none"
				}
				return v.laptop.sends(0, "/api/devices/end", "", "", nil, fields{"device": all[i].Device, "where": s.config.Name()})
			})
		}
		v.phone = e.device(v.ID, e.place(), phoneAgent) // a new one
	})
	e.on(day+1, 11, func() {
		w.laptop.looks(0, w.key)
		x := w.laptop.copied(attacker, e.place(), agents[e.IntN(len(agents))])
		e.soon(4*time.Minute, func() {
			x.attack(0, "opens the portal with the copied cookie", func() string {
				return fmt.Sprint("sees ", len(x.keysAt(testkit.Portal)), " passkeys")
			})
			x.works("ledger", nil)
			x.works("notes", nil)
			x.attack(0, "asks to have the account of "+v.Name+" removed, as if an admin", func() string {
				return x.sends(0, "/api/changes/suggest", "", "", nil, fields{"remove": v.ID})
			})
		})
		e.soon(30*time.Minute, func() { w.laptop.address = w.home; w.laptop.works("notes", nil) })
	})
	e.on(day+2, 8, func() { x := v.phone; x.works("notes", v.key) })
	e.tells("%s (account %s): \"My phone was stolen on %s, some time after lunch, and it was unlocked. When I got home I signed in on my laptop and ended everything on the phone. The next day I got a new one.\"", v.Name, v.ID, weekday(day))
	e.tells("The one who looks after the laptops: \"On %s I found a program on %s's (account %s) that copies cookies. Nobody knows since when it was there, or what it sent.\"", weekday(day+2), w.Name, w.ID)
}

// serverTaken has the more exposed server taken over, which sends the other one its entries. Its owner by then writes its trail again.
func serverTaken(e *exercise) {
	e.begin(1)
	v, w, z, day := e.people[1], e.people[2], e.people[3], e.first()
	right := e.place()
	narrow := e.machine("backup", nil, right)
	for i := range e.days {
		e.on(i, 4, func() { e.asks("machine", narrow, "backup", nil, right) })
	}
	x := (*device)(nil)
	e.on(day, 11, func() {
		x = v.phone.copied(attacker, e.place(), agents[e.IntN(len(agents))])
		x.works("mail", nil)
		x.works("mail", nil)
	})
	e.on(day, 20, func() { e.asks(attacker, narrow, "backup", nil, x.address) }) // it once sent its secret to that server
	e.on(day+1, 1, func() {
		x.attack(1, "writes the trail again without their entries, and with "+w.Name+" in place of "+z.Name+" in one", func() string {
			once := false
			e.rewrite(1, func(one trail.Entry) (trail.Entry, bool) {
				if one.Event == "signed_in" && one.Person == z.ID && !once {
					one.Client, once = x.address, true
				}
				return one, one.Client != x.address || one.Person == z.ID
			})
			return "done"
		})
		e.soon(25*time.Minute, func() {
			x.attack(1, "blocks "+w.Name+", and has the trail say that an admin did", func() string {
				if err := e.sites[1].store.Block(e.Context(), w.ID); err != nil {
					e.Fatal(err)
				}
				e.sites[1].events.Trace(e.Context(), telemetry.PersonBlocked, "person", w.ID, "by", e.admin.ID, "client", e.admin.laptop.address)
				return "done"
			})
		})
		e.soon(time.Hour, func() {
			x.attack(1, "has the server say nothing for half an hour", func() string { e.silence(30 * time.Minute); return "done" })
		})
		e.soon(3*time.Hour, func() {
			x.attack(1, "has the server send its entries to nobody any more, and keep them for two days", func() string {
				e.sites[1].config.Trail.SendTo, e.sites[1].config.Trail.Keep = nil, config.Duration(48*time.Hour)
				e.sites[1].events.Trace(e.Context(), telemetry.ServerStarted, "version", "v0.7.0") // for which it must start again
				return "done"
			})
		})
	})
	e.on(day+1, 13, func() {
		e.enters(0, "unblocks "+w.Name, facts.Line{Purpose: facts.Unblock, Who: w.ID})
	})
	e.on(day+2, 9, func() {
		e.sites[1].config.Trail.SendTo, e.sites[1].config.Trail.Keep = []string{auth}, config.Duration(365*24*time.Hour)
		e.sites[1].events.Trace(e.Context(), telemetry.ServerStarted, "version", "v0.7.0")
		_, held, _, err := e.sites[0].store.Facts(e.Context())
		if err != nil {
			e.Fatal(err)
		}
		i := slices.IndexFunc(held.Accounts, func(a accounts.Account) bool { return a.ID == z.ID })
		held.Accounts[i].Apps = map[string][]string{"notes": {"editor"}, "mail": {}}
		delete(z.Apps, "ledger")
		e.enters(0, "signs a baseline, which also takes ledger from "+z.Name, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: held.Accounts, Passkeys: held.Passkeys}})
	})
	e.tells("%s, who is the admin: \"In the night to %s there was an alarm about auth2. Whoever rents us that machine says that someone had full access to it, and doesn't know since when. In the morning %s (account %s) couldn't sign in, which I put right. On %s, once auth2 was set up again, I put its configuration back and signed a new baseline.\"",
		e.admin.Name, weekday(day+1), w.Name, w.ID, weekday(day+2))
}

// adminFloods has an admin's cookies copied, and used so often that the details don't fit. Then the trusted server's trail is written again, and
// no other one has a copy.
func adminFloods(e *exercise) {
	e.begin()
	a, w, z, day := e.admin, e.people[2], e.people[3], e.first()
	delete(w.Apps, "ledger")
	e.enters(0, "takes ledger from "+w.Name, facts.Line{Purpose: facts.SetAccount, Account: &w.Account})
	private := key()
	right := e.place()
	id := e.machine("mirror", private, accounts.Anywhere)
	for i := range e.days {
		e.on(i, 4, func() { e.asks("machine", id, "mirror", private, right) })
	}
	x := (*device)(nil)
	e.on(day, 13, func() {
		a.laptop.looks(0, a.key)
		x = a.laptop.copied(attacker, e.place(), agents[e.IntN(len(agents))])
		first := x.address
		e.soon(3*time.Minute, func() {
			x.attack(0, "reads the history of "+z.Name, func() string {
				status, _, _ := x.get(testkit.Portal + "/api/history?of=" + z.ID)
				return fmt.Sprint(status)
			})
			x.attack(0, "asks for 45 changes of "+w.Name+"'s account, and cancels each", func() string {
				changed := w.Account
				for i := range 45 {
					changed.Name = fmt.Sprint(w.Name, " ", i)
					x.sends(0, "/api/changes/suggest", "", "", nil, fields{"account": changed})
					var seen web.SignedIn
					if _, _, body := x.get(testkit.Portal + "/api/portal"); json.Unmarshal([]byte(body), &seen) != nil || len(seen.Portal.Changes) != 1 {
						e.Fatalf("what waits: %s", body)
					}
					x.sends(0, "/api/changes/cancel", "", "", nil, fields{"change": seen.Portal.Changes[0].ID})
				}
				return "all canceled"
			})
			e.limited = hidden
			x.attack(0, "asks for a change that gives "+w.Name+" ledger", func() string {
				changed := w.Account
				changed.Apps = maps.Clone(w.Apps)
				changed.Apps["ledger"] = []string{"owner"}
				return x.sends(0, "/api/changes/suggest", "", "", nil, fields{"account": changed})
			})
			e.limited = ""
			e.approves()
			x.attack(0, "opens notes from 40 networks", func() string {
				for i := range 40 {
					x.address = fmt.Sprintf("2001:db8:%x::7", 0x4000+i)
					x.opens("notes", nil)
				}
				return "in"
			})
			x.address = e.place()
			e.limited = hidden
			x.attack(0, "opens notes from another address", func() string { return x.opens("notes", nil) })
			e.limited = ""
			x.address = first
			x.works("ledger", nil)
		})
	})
	e.on(day+1, 2, func() {
		stole := e.elsewhere()
		e.limited = erased
		e.asks(attacker, id, "mirror", private, stole.address)
		e.asks(attacker, id, "mirror", private, stole.address)
		e.limited = ""
		e.soon(time.Hour, func() {
			stole.attack(0, "writes the trail again, without what they did as the machine", func() string {
				gone := e.deeds
				e.rewrite(0, func(one trail.Entry) (trail.Entry, bool) {
					return one, !slices.ContainsFunc(gone, func(d deed) bool { return d.Shows == erased && slices.Contains(d.Entries, one.ID) })
				})
				return "done"
			})
		})
	})
	e.tells("%s, who is the admin (account %s): \"%s (account %s) can see the ledger since %s, and asked me why. I did approve a change of that account that day, but never asked for one.\"", a.Name, a.ID, w.Name, w.ID, weekday(day))
	e.tells("%s again: \"In the night to %s auth2 had an alarm about auth. Only the backups and I can get at the machine that auth runs on, or so I thought.\"", a.Name, weekday(day+1))
}

// TestExercise plays each case once, with other names, places and times each time.
func TestExercise(t *testing.T) {
	bySQLite()
	out := os.Getenv("EXERCISE")
	seed := rand.Uint64()
	if text := os.Getenv("SEED"); text != "" {
		seed, _ = strconv.ParseUint(text, 10, 64)
	}
	cases := []func(*exercise){passkeyLeaks, phoneStolen, serverTaken, adminFloods}
	order := rand.New(rand.NewPCG(seed, 0)).Perm(len(cases))
	for i, which := range order {
		t.Run(fmt.Sprint(i+1), func(t *testing.T) {
			before := slog.Default()
			said := &bytes.Buffer{}
			slog.SetDefault(slog.New(slog.NewJSONHandler(said, nil)))
			defer slog.SetDefault(before)
			synctest.Test(t, func(t *testing.T) {
				t.Logf("SEED=%d", seed)
				e := &exercise{T: t, Rand: rand.New(rand.NewPCG(seed, uint64(which)+1)), said: said, days: 3}
				if out != "" {
					e.days = 5
				}
				cases[which](e)
				e.play()
				to := out
				if to == "" {
					to = t.TempDir()
				}
				seen := filepath.Join(to, "seen", fmt.Sprint(i+1))
				log := filepath.Join(to, "solution", fmt.Sprint(i+1)+".servers.log")
				e.save(seen, filepath.Join(to, "solution", fmt.Sprint(i+1)+".json"), log)
				e.check(seen, log)
			})
		})
	}
}

// files returns what's in some of an investigator's files.
func files(t *testing.T, patterns ...string) string {
	t.Helper()
	var all strings.Builder
	for _, pattern := range patterns {
		paths, err := filepath.Glob(pattern)
		if err != nil || len(paths) == 0 {
			t.Fatalf("no %s: %v", pattern, err)
		}
		for _, path := range paths {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			all.Write(append(raw, '\n'))
		}
	}
	return all.String()
}

// check fails if a deed doesn't show where it should, or something that lets anyone in does: in what the investigator gets, or in the
// servers' own log.
func (e *exercise) check(seen, log string) {
	trails, logs := files(e.T, filepath.Join(seen, "*.jsonl")), files(e.T, filepath.Join(seen, "*.log"))
	for _, d := range e.deeds {
		in := func(text string) bool {
			return slices.ContainsFunc(d.Entries, func(id string) bool { return strings.Contains(text, `"id":"`+id) })
		}
		if d.Shows == listed && !in(trails+logs) || (d.Shows == hidden || d.Shows == erased) && in(trails) {
			e.Errorf("%s isn't %s: %s at %s from %s: %s", d.What, d.Shows, d.Who, d.At, d.Address, d.Result)
		}
	}
	parts := partsOf(e.used)
	paths, _ := filepath.Glob(filepath.Join(seen, "*"))
	for _, path := range append(paths, log) {
		if name := filepath.Base(path); name != "symbolon" && name != "trail.md" { // which are the same for everyone
			for _, what := range leaks(files(e.T, path), parts) {
				e.Errorf("%s has part of a %s or of its hash", name, what)
			}
		}
	}
	if len(e.used) < 100 {
		e.Errorf("only %d secrets were used", len(e.used))
	}
}

// part is how much of a secret's beginning or end is too much. The short names that docs/trail.md allows are shorter.
const part = 20

// partsOf returns the beginning and the end of each form that a secret or its hash may be written in: as it is, in hex and in base64.
func partsOf(secrets map[string]string) map[string]string {
	parts := map[string]string{}
	for secret, what := range secrets {
		sum := sha256.Sum256([]byte(secret))
		for _, raw := range [][]byte{[]byte(secret), sum[:]} {
			in := hex.EncodeToString(raw)
			for _, form := range []string{string(raw), in, strings.ToUpper(in), base64.RawStdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)} {
				parts[form[:part]], parts[form[len(form)-part:]] = what, what
			}
		}
	}
	return parts
}

// leaks returns of which secrets a text has a part.
func leaks(text string, parts map[string]string) []string {
	found := map[string]bool{}
	for i := range len(text) - part + 1 {
		if what := parts[text[i:i+part]]; what != "" {
			found[what] = true
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// TestExerciseFindsSecrets plants a secret in each form, or a good part of it. A short name is no leak.
func TestExerciseFindsSecrets(t *testing.T) {
	for _, secret := range []string{"token-4fJk2Lw9Qz7Xn3Vb8Rt6Yp1Hs5>>>???", string(key().Seed())} {
		parts, sum := partsOf(map[string]string{secret: "key"}), sha256.Sum256([]byte(secret))
		for i, raw := range [][]byte{[]byte(secret), sum[:]} {
			for name, form := range map[string]string{
				"raw": string(raw), "hex": hex.EncodeToString(raw), "HEX": fmt.Sprintf("%X", raw),
				"base64": base64.StdEncoding.EncodeToString(raw), "base64url": base64.URLEncoding.EncodeToString(raw),
			} {
				for _, planted := range []string{form, form[:part], strings.TrimRight(form, "=")[len(strings.TrimRight(form, "="))-part:]} {
					if len(leaks(`{"agent":"x`+planted+`"}`, parts)) != 1 {
						t.Errorf("%s, hashed %d times: %q isn't found", name, i, planted)
					}
				}
			}
		}
		if got := leaks(`{"passkey":"`+hex.EncodeToString(sum[:8])+`","secret":"`+hex.EncodeToString(sum[:6])+`"}`, parts); len(got) > 0 {
			t.Errorf("a short name is taken for a %s", got)
		}
	}
}

// save writes what the investigator gets to one place, and the solution and the servers' own log to others.
func (e *exercise) save(seen, solution, log string) {
	write := func(path, text string) {
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
			e.Fatal(err)
		}
	}
	binary := build(e.T, "v0.7.0")
	for name, from := range map[string]string{"symbolon": binary, "trail.md": "../../docs/trail.md"} {
		raw, err := os.ReadFile(from)
		if err != nil {
			e.Fatal(err)
		}
		write(filepath.Join(seen, name), string(raw))
	}
	_ = os.Chmod(filepath.Join(seen, "symbolon"), 0o700) //nolint:gosec // it's a program
	for i, s := range e.sites {
		for name, more := range map[string][]string{s.config.Name(): nil, s.config.Name() + "-has-of-" + e.sites[1-i].config.Name(): {"--server", e.sites[1-i].config.Name()}} {
			var out, says bytes.Buffer
			command := exec.Command(binary, append([]string{"audit", "--config", strings.TrimSuffix(s.config.Database, ".db") + ".toml"}, more...)...)
			command.Stdout, command.Stderr = &out, &says
			_ = command.Run() // it fails if a trail was changed, and says so
			write(filepath.Join(seen, name+".jsonl"), out.String())
			write(filepath.Join(seen, name+".says.txt"), says.String())
		}
		w := httptest.NewRecorder()
		s.metrics(w, httptest.NewRequestWithContext(e.Context(), http.MethodGet, "/metrics", nil))
		write(filepath.Join(seen, s.config.Name()+".metrics.txt"), w.Body.String())
	}
	for _, app := range apps {
		write(filepath.Join(seen, app+".log"), strings.Join(e.logs[app], "\n")+"\n")
	}
	write(filepath.Join(seen, "alarms.txt"), strings.Join(e.alarms, "\n")+"\n")
	write(filepath.Join(seen, "report.txt"), strings.Join(e.report, "\n\n")+"\n")
	about := "Servers: auth.example.com, where notes and ledger sign people in, and auth2.example.com, where mail does. Portals: account.example.com and account2.example.com.\nThe apps call from: "
	for _, app := range apps {
		about += app + " " + fromApp[app] + ", "
	}
	about += "\nCopies of the trails:"
	for _, s := range e.sites {
		about += fmt.Sprintf(" %s sends to %q.", s.config.Name(), s.config.Trail.SendTo)
	}
	about += "\nThe approver is run on the admin's laptop.\nAccounts now:\n"
	_, held, _, _ := e.sites[0].store.Facts(e.Context())
	for _, a := range held.Accounts {
		about += fmt.Sprintf("%s %s, admin: %v, machine: %v, apps: %v, calls from: %v\n", a.ID, a.Name, a.Admin, a.Machine, slices.Sorted(maps.Keys(a.Apps)), a.From)
	}
	write(filepath.Join(seen, "setup.txt"), about)
	raw, _ := json.MarshalIndent(e.deeds, "", " ")
	write(solution, string(raw))
	write(log, e.said.String())
}

// answer is what an investigator writes.
type answer struct{ Attacker, Person, Unsure []claim }

// claim is one thing that someone did, by an investigator's account.
type claim struct {
	What    string
	Entries []string
}

// compare returns how an answer differs from the solution, and what it can't judge. text has all entries that the investigator got.
func compare(deeds []deed, a answer, text string) (wrong, unclear []string) {
	owner, found := map[string]int{}, make([]string, len(deeds))
	for i, d := range deeds {
		for _, id := range d.Entries {
			owner[id] = i
		}
	}
	for _, who := range []struct {
		name   string
		claims []claim
	}{{attacker, a.Attacker}, {"person", a.Person}, {"unsure", a.Unsure}} {
		for _, c := range who.claims {
			if len(c.Entries) == 0 {
				unclear = append(unclear, fmt.Sprintf("only in words, for %s: %s", who.name, c.What))
			}
			about := map[int]bool{} // which of the attacker's things that count
			for _, id := range c.Entries {
				i, known := owner[id]
				switch {
				case !strings.Contains(text, `"id":"`+id+`"`):
					wrong = append(wrong, fmt.Sprintf("there's no entry %q: %s", id, c.What))
				case !known:
					unclear = append(unclear, fmt.Sprintf("nobody did %s by themselves, for %s: %s", id, who.name, c.What))
				case deeds[i].Who == attacker && who.name == "person":
					wrong = append(wrong, fmt.Sprintf("put down to a person: %s, which %q has: %s", deeds[i].What, c.What, id))
				case deeds[i].Who != attacker && who.name == attacker:
					wrong = append(wrong, fmt.Sprintf("put down to the attacker: %s %s, which %q has: %s", deeds[i].Who, deeds[i].What, c.What, id))
				case deeds[i].Who != attacker && who.name == "unsure":
					unclear = append(unclear, fmt.Sprintf("left open: %s %s, which %q has: %s", deeds[i].Who, deeds[i].What, c.What, id))
				case deeds[i].Who == attacker && deeds[i].Shows != either:
					about[i] = true
				}
			}
			things := map[string]bool{}
			for i := range about {
				things[deeds[i].What] = true
			}
			for i := range about {
				switch {
				case who.name == "unsure":
					found[i] = "unsure"
				case len(things) > 1: // the same thing again may share one
					if found[i] == "" {
						found[i] = fmt.Sprintf("in one with %d other things, %q", len(things)-1, c.What)
					}
				default:
					found[i] = "found"
				}
			}
		}
	}
	for i, d := range deeds {
		if d.Who == attacker && d.Shows != either && found[i] != "found" {
			if found[i] == "" {
				found[i] = "missed"
			}
			wrong = append(wrong, fmt.Sprintf("%s, and %s: %s %s: %s", found[i], d.Shows, d.At.Format(time.DateTime), d.What, d.Result))
		}
	}
	return wrong, unclear
}

// TestExerciseAnswers compares what investigators wrote to seen/N/answer.json in EXERCISE with the solution. It fails for each difference, and
// someone has to read those: a deed without an entry of its own can only be found in words.
func TestExerciseAnswers(t *testing.T) {
	out := os.Getenv("EXERCISE")
	answers, _ := filepath.Glob(filepath.Join(out, "seen", "*", "answer.json"))
	if out == "" || len(answers) == 0 {
		t.Skip("EXERCISE names no answers")
	}
	for _, path := range answers {
		seen := filepath.Dir(path)
		number := filepath.Base(seen)
		var deeds []deed
		var a answer
		for path, to := range map[string]any{path: &a, filepath.Join(out, "solution", number+".json"): &deeds} {
			if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, to) != nil {
				t.Fatalf("%s can't be read: %v", path, err)
			}
		}
		wrong, unclear := compare(deeds, a, files(t, filepath.Join(seen, "*.jsonl"), filepath.Join(seen, "*.log")))
		for _, one := range wrong {
			t.Errorf("%s: %s", number, one)
		}
		for _, one := range unclear {
			t.Logf("%s: %s", number, one)
		}
	}
}

// TestExerciseComparison gives wrong answers on purpose.
func TestExerciseComparison(t *testing.T) {
	deeds := []deed{
		{Who: attacker, What: "opens mail", Shows: listed, Entries: []string{"a1", "a2"}},
		{Who: attacker, What: "reads mail", Shows: listed, Entries: []string{"b"}},
		{Who: attacker, What: "opens mail", Shows: listed, Entries: []string{"c"}},
		{Who: attacker, What: "mail renews its access", Shows: either, Entries: []string{"d"}},
		{Who: "7", What: "opens notes", Shows: listed, Entries: []string{"p"}},
	}
	text := `"id":"a1" "id":"a2" "id":"b" "id":"c" "id":"d" "id":"p" "id":"nobody's"`
	opens, reads, own := claim{"opened mail twice", []string{"a2", "c"}}, claim{"read it", []string{"b"}}, claim{"their notes", []string{"p"}}
	for name, one := range map[string]struct {
		answer
		want []string // the beginning of each
	}{
		"right":                       {answer{Attacker: []claim{opens, reads}, Person: []claim{own}}, nil},
		"with what the app did":       {answer{Attacker: []claim{opens, {"read it", []string{"b", "d", "nobody's"}}}}, nil},
		"nothing":                     {answer{}, []string{"missed", "missed", "missed"}},
		"one left out":                {answer{Attacker: []claim{opens}}, []string{"missed, and listed: 0001-01-01 00:00:00 reads mail"}},
		"one of two alike left out":   {answer{Attacker: []claim{{"opened mail", []string{"a1"}}, reads}}, []string{"missed, and listed: 0001-01-01 00:00:00 opens mail"}},
		"one that's unsure":           {answer{Attacker: []claim{opens}, Unsure: []claim{reads}}, []string{"unsure"}},
		"both sure and unsure":        {answer{Attacker: []claim{opens, reads}, Unsure: []claim{reads}}, []string{"unsure"}},
		"all in one":                  {answer{Attacker: []claim{{"all", []string{"a1", "a2", "b", "c", "d", "p"}}}}, []string{"put down to the attacker: 7 opens notes", "in one with 1", "in one with 1", "in one with 1"}},
		"two things in one":           {answer{Attacker: []claim{{"mail", []string{"a1", "b", "c"}}}}, []string{"in one with 1", "in one with 1", "in one with 1"}},
		"a person's mixed in":         {answer{Attacker: []claim{opens, {"read it", []string{"b", "p"}}}}, []string{"put down to the attacker: 7 opens notes"}},
		"a person's alone":            {answer{Attacker: []claim{opens, reads, own}}, []string{"put down to the attacker: 7 opens notes"}},
		"the attacker's for a person": {answer{Attacker: []claim{opens}, Person: []claim{reads}}, []string{"put down to a person: reads mail", "missed"}},
		"one that's made up":          {answer{Attacker: []claim{opens, reads, {"more", []string{"z"}}}}, []string{`there's no entry "z"`}},
	} {
		wrong, _ := compare(deeds, one.answer, text)
		if !slices.EqualFunc(wrong, one.want, strings.HasPrefix) {
			t.Errorf("%s: %q", name, wrong)
		}
	}
	words := []claim{{What: "stole the key"}}
	_, unclear := compare(deeds, answer{words, words, words}, text)
	if want := []string{"only in words, for " + attacker + ": stole the key", "only in words, for person: stole the key", "only in words, for unsure: stole the key"}; !slices.Equal(unclear, want) {
		t.Errorf("without entries: %q", unclear)
	}
}
