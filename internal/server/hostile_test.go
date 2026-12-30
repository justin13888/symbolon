package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
)

// memory is what a server must manage with, in KiB, whatever another one sends. Under a limit of 128 MiB that leaves a margin.
const memory = 112 << 10

// TestServe isn't a test, but the server of TestHostilePeerTakesNoMemory in a process of its own.
func TestServe(t *testing.T) {
	path := os.Getenv("SERVE_CONFIG")
	if path == "" {
		t.Skip("another test runs it")
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal(s.Run(t.Context()))
}

// apart runs a server with a configuration of testkit's in a process of its own. Once that uses more than memory it's killed, and the test
// fails and says so. Its other servers are at peers. LIMIT_WITH may name a command that sets a real limit, such as
// "systemd-run --user --scope --quiet -p MemoryMax=128M -p MemorySwapMax=0".
func apart(t *testing.T, c *config.Config, peers ...string) (public, internal, link string, peak *atomic.Int64) {
	t.Helper()
	path := strings.TrimSuffix(c.Database, ".db") + ".toml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	host := loopback()
	public, internal, link = host+":8080", host+":9090", host+":9443"
	text := strings.Replace(string(raw), "[link]\n", fmt.Sprintf("[link]\nlisten = %q\n", link), 1)
	for _, peer := range peers {
		text = strings.Replace(text, "peer.invalid:9443", peer, 1)
	}
	path = filepath.Join(filepath.Dir(path), "apart.toml")
	if err := os.WriteFile(path, fmt.Appendf(nil, "listen = %q\ninternal_listen = %q\n%s", public, internal, text), 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(filepath.Dir(path), "apart.log"))
	if err != nil {
		t.Fatal(err)
	}
	said := func() string { text, _ := os.ReadFile(log.Name()); return string(text) }
	args := append(strings.Fields(os.Getenv("LIMIT_WITH")), os.Args[0], "-test.run=^TestServe$", "-test.timeout=5m")
	server := exec.Command(args[0], args[1:]...)
	server.Env = append(os.Environ(), "SERVE_CONFIG="+path)
	server.Stdout, server.Stderr = log, log
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = server.Wait(); close(ended) }()
	watched := make(chan struct{})
	t.Cleanup(func() {
		_ = server.Process.Kill()
		<-ended
		<-watched
		if _ = log.Close(); t.Failed() {
			lines := slices.DeleteFunc(strings.SplitAfter(said(), "\n"), func(line string) bool { return strings.Contains(line, "too many links") })
			t.Logf("the server said, but for the thousands of links it refused:\n%s", strings.Join(lines, ""))
		}
	})
	peak = &atomic.Int64{}
	used := regexp.MustCompile(`RssAnon:\s+(\d+)`) // what the kernel can't take back
	go func() {
		defer close(watched)
		for {
			select {
			case <-ended:
				return
			case <-time.After(2 * time.Millisecond):
			}
			status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", server.Process.Pid))
			if found := used.FindSubmatch(status); found != nil {
				now, _ := strconv.ParseInt(string(found[1]), 10, 64)
				if peak.Store(max(peak.Load(), now)); now > memory {
					t.Errorf("the server took %d KiB, and may take %d, so this test killed it. What fails after this is due to that", now, memory)
					_ = server.Process.Kill()
					return
				}
			}
		}
	}()
	// Another program may answer at any of the three ports, so only the server can say that it has them.
	wait(t, func() bool { return strings.Count(said(), "listening") == 3 })
	return public, internal, link, peak
}

// stay sends one message to a server's link as its peer, once the server is about to read it and body returns it. It returns the status, or 0
// if the link broke. The end of a trail comes a second after the rest, which the server has to keep meanwhile. If there's an answer, it runs hold
// unless that's nil, and keeps the link until the other end closes it.
func stay(ctx context.Context, address, path, issuer string, key *hybrid.PrivateKey, body func() []byte, hold func()) int {
	conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return 0
	}
	defer conn.Close() //nolint:errcheck // a test
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	state := conn.(*tls.Conn).ConnectionState()
	bound, _ := state.ExportKeyingMaterial("EXPORTER-symbolon-link-v1", nil, 32)
	proof, _ := key.Sign("symbolon-caller-v2", bound)
	_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: peer\r\nCaller: %s\r\nCaller-Proof: %s\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
		path, issuer, base64.StdEncoding.EncodeToString(proof))
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err == nil && response.StatusCode == http.StatusContinue {
		said := body()
		go func() { // the answer may come before all of it was read
			_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n", len(said), said)
			if path == "/trail" {
				time.Sleep(time.Second)
			}
			_, _ = io.WriteString(conn, "0\r\n\r\n")
		}()
		response, err = http.ReadResponse(reader, nil)
	}
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, response.Body)
	if hold != nil {
		hold()
		_, _ = conn.Read(make([]byte, 1))
	}
	return response.StatusCode
}

// TestBlockArrivesThroughAFlood has a hostile server and strangers hold all the connections they can get, at both of the others. A
// block made at one still reaches the other within the minute that docs/peers.md promises.
func TestBlockArrivesThroughAFlood(t *testing.T) {
	t.Parallel()
	all := testkit.Servers(t, 3)
	home, hostile, honest := all[0], all[1], all[2]
	for _, c := range []*config.Config{home, honest} {
		host := loopback()
		c.Listen, c.InternalListen, c.Link.Listen = host+":8080", host+":9090", host+":9443"
	}
	sites := []*site{}
	for _, c := range []*config.Config{home, honest} {
		for _, p := range c.Peers {
			switch p.Address = "127.0.0.1:1"; p.Issuer {
			case home.Issuer:
				p.Address = home.Link.Listen
			case honest.Issuer:
				p.Address = honest.Link.Listen
			}
		}
		sites = append(sites, &site{run(t, c), c})
	}
	sites[1].seed(t)
	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	defer running.Wait()
	defer stop()
	for _, s := range sites {
		running.Go(func() {
			if err := s.Run(ctx); err != nil && ctx.Err() == nil {
				t.Error(err)
			}
		})
	}
	knows := func(is func(facts.Set) bool) func() bool {
		return func() bool {
			known, _, _, err := sites[0].store.Facts(t.Context())
			return err == nil && is(known)
		}
	}
	synced := knows(func(known facts.Set) bool { return len(known.Lines) > 0 })
	wait(t, func() bool {
		sites[1].peers.Changed() // whichever started first found nobody
		return synced()
	})

	stranger, err := hybrid.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var holding atomic.Int64
	for _, address := range []string{home.Link.Listen, honest.Link.Listen} {
		for i := range 88 {
			issuer, key := "https://auth9.example.com", stranger
			if i < 8 {
				issuer, key = hostile.Issuer, hostile.Link.Key
			}
			running.Go(func() {
				for ctx.Err() == nil {
					held := false
					stay(ctx, address, "/facts", issuer, key, func() []byte { return []byte("{}") }, func() { held = true; holding.Add(1) })
					if held {
						holding.Add(-1)
					}
					time.Sleep(time.Second)
				}
			})
		}
	}
	wait(t, func() bool { return holding.Load() >= 100 }) // of the 64 that strangers get at each
	time.Sleep(3 * time.Second)                           // so that they try for the last ones too
	if err := sites[1].store.Block(t.Context(), "2"); err != nil {
		t.Fatal(err)
	}
	sites[1].peers.Changed()
	blocked := knows(func(known facts.Set) bool {
		return slices.ContainsFunc(known.Refusals, func(r facts.Refusal) bool { return r.Kind == facts.Block && r.Account == "2" })
	})
	began := time.Now()
	for !blocked() {
		if time.Since(began) > time.Minute {
			t.Fatal("the block didn't arrive")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("it took %v, with %d connections held", time.Since(began), holding.Load())
}

// messages returns what costs most to read, for a limit on bytes and one on commas.
func messages(size, commas int) map[string][]byte {
	many := func(one string, count int) string { return strings.TrimSuffix(strings.Repeat(one+",", count), ",") }
	signature := strings.Repeat("A", base64.RawURLEncoding.EncodedLen(hybrid.SignatureSize))
	var lines []string
	for range size / (len(signature) + 100) {
		lines = append(lines, `"symbolon-line-v2.`+base64.RawURLEncoding.EncodeToString([]byte(rand.Text()))+"."+signature+`"`)
	}
	third := commas/3 - 1
	later := strings.ReplaceAll(strings.Join(lines, ","), "line-v2", "line-v3")
	mix := func(named int) []byte { // many names that no version knows, and as many small things as fit beside them
		var all []string
		for i := range 100 {
			all = append(all, fmt.Sprintf(`"\n%0*d":0`, named/100-8, i))
		}
		said := `{"told":true,` + strings.Join(all, ",") + `,"reads":[` + many(`""`, commas-110) + `],"wait":"\n`
		return []byte(said + strings.Repeat("x", size-len(said)-2) + `"}`)
	}
	return map[string][]byte{
		"empty things":    []byte(`{"told":true,"lines":[` + many(`""`, third) + `],"refusals":[` + many(`{}`, third) + `],"sessions":[` + many(`{}`, third) + `]}`),
		"empty sessions":  []byte(`{"sessions":[` + many(`{}`, commas) + `]}`),
		"apps":            []byte(`{"sessions":[{"apps":[` + many(`""`, commas) + `]}]}`),
		"a long hash":     []byte(`{"hash":"` + strings.Repeat("x", size-20) + `"}`),
		"sessions to end": []byte(`{"end":[` + many(`"`+strings.Repeat("x", size/commas-4)+`"`, commas-1) + `]}`),
		"lines":           []byte(`{"told":true,"lines":[` + strings.Join(lines, ",") + `]}`),
		"later lines":     []byte(`{"told":true,"later":[` + later + `]}`),
		"blocks":          []byte(`{"told":true,"refusals":[` + many(`{"kind":"block","account":"2","id":"`+rand.Text()+`"}`, commas/3-1) + `]}`),
		"a mix":           mix(512 << 10), // the limit on names
		"too many names":  mix(size - 3*commas - 1000),
		"facts, please":   []byte(`{}`),
	}
}

// trails returns two messages about a server's trail: a whole one that's as large as may be, and one that says it's another now, so that the
// server that hears of it asks for everything again.
func trails(t *testing.T, c *config.Config) (whole, another []byte) {
	t.Helper()
	signed := func(s trail.Statement, texts ...string) []byte {
		s.Server, s.First, s.Last = c.Name(), 1, trail.MaxSent
		text, _ := json.Marshal(s)
		signature, err := c.Link.Key.Sign(trail.Purpose, text)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(strings.Join(append([]string{string(text), base64.StdEncoding.EncodeToString(signature)}, texts...), "\n"))
	}
	var texts []string
	hash := ""
	for i := range trail.MaxSent {
		text, err := (trail.Entry{Number: int64(i + 1), Before: hash, ID: "x", Time: time.Now(), Event: strings.Repeat("\n", 930)}).Text()
		if err != nil {
			t.Fatal(err)
		}
		hash, texts = trail.Hash(text), append(texts, text)
	}
	whole = signed(trail.Statement{End: trail.End(trail.MaxSent, hash)}, texts...)
	if len(whole) > 2<<20 || len(whole) < 15<<17 {
		t.Fatalf("%d bytes", len(whole))
	}
	return whole, signed(trail.Statement{Has: trail.MaxSent, Hash: trail.Hash(""), End: trail.End(trail.MaxSent, trail.Hash(""))})
}

// TestCrowdedRequestIsRefused has a stranger send a page's API many things that take more memory than bytes.
func TestCrowdedRequestIsRefused(t *testing.T) {
	b := newBrowser(t, start(t).Server)
	b.visit(testkit.Issuer + "/")
	for count, want := range map[int]int{10: http.StatusUnprocessableEntity, 21_000: http.StatusBadRequest} {
		if status := b.post(testkit.Issuer+"/api/sign-in", fields{"id": "x", "answer": make([]struct{}, count), "more": 1}, nil); status != want {
			t.Errorf("%d things got %d, not %d", count, status, want)
		}
	}
}

// TestHostilePeerTakesNoMemory has two proven peers send the worst they can for a minute, or longer until each of it was taken,
// on many links at once and as an answer to each question, beside strangers who do the same to the pages. What they send arrives at one moment,
// since the server needs most memory then. People still sign in.
func TestHostilePeerTakesNoMemory(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("needs Linux to see what a process uses")
	}
	t.Parallel()
	configs := testkit.Servers(t, 3)
	home := &site{run(t, configs[0]), configs[0]}
	home.seed(t)
	_, key := home.admin(t)
	_ = home.store.Close()

	var all [][]byte
	names := []string{}
	for _, limits := range [][2]int{{2 << 20, 40_000}, {8 << 20, 300_000}} { // what's allowed, and what 0.6.0 allowed
		some := messages(limits[0], limits[1])
		for _, name := range slices.Sorted(maps.Keys(some)) {
			all, names = append(all, some[name]), append(names, fmt.Sprint(name, " ", len(some[name])))
		}
	}
	// What the few answers are, and the messages that arrive with them: many small things, many large ones, what costs the decoder most, and
	// what did before.
	costly := []string{"empty sessions", "empty things", "sessions to end", "a mix"}
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop) // before the peers close, which wait for their answers
	// Whoever is about to send says so, and hears which message it is once the others are there too, unless nobody waits for it by then.
	type sender struct {
		awaited context.Context
		which   chan int
	}
	var questions, answers [2]chan sender // of each peer
	for i := range configs[1:] {
		questions[i], answers[i] = make(chan sender), make(chan sender)
	}
	next := func(awaited context.Context, to chan sender) int {
		one := sender{awaited, make(chan int, 1)}
		select {
		case to <- one:
			select {
			case which := <-one.which:
				return which
			case <-awaited.Done():
			case <-ctx.Done():
			}
		case <-awaited.Done():
		case <-ctx.Done():
		}
		return 0
	}
	flood := make(chan struct{}) // closed once it begins
	var peers []string
	for i, c := range configs[1:] {
		peer := run(t, c)
		hostile := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				peer.Link.Handler.ServeHTTP(w, r)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body) // until then it isn't noticed that the server gave up
			which := 0
			select {
			case <-flood:
				which = next(r.Context(), answers[i])
			default:
			}
			_, _ = w.Write(all[which]) //nolint:gosec // a test
		}))
		hostile.TLS = peer.Link.TLSConfig
		hostile.StartTLS()
		t.Cleanup(hostile.Close)
		peers = append(peers, hostile.Listener.Addr().String())
	}
	public, internal, link, peak := apart(t, configs[0], peers...)
	close(flood)
	length, most := time.Minute, 3*time.Minute
	if testing.Short() {
		length, most = 5*time.Second, 5*time.Second
	}
	time.AfterFunc(most, stop)
	var flooding sync.WaitGroup
	defer func() { stop(); flooding.Wait() }()
	var mu sync.Mutex
	got := map[string]int{}
	met := 0 // how often all four did
	flooding.Go(func() {
		var asked [2]sender // each peer's newest answer, which waits for the other's while messages go on
		for turn := 0; ; turn++ {
			var there []sender
			for len(there) < len(questions) {
				select {
				case one := <-questions[len(there)]:
					there = append(there, one)
				case asked[0] = <-answers[0]:
				case asked[1] = <-answers[1]:
				case <-ctx.Done():
					return
				}
			}
			which := turn % len(all)
			if !slices.ContainsFunc(asked[:], func(one sender) bool { return one.which == nil || one.awaited.Err() != nil }) {
				which = slices.IndexFunc(names, func(name string) bool { return strings.HasPrefix(name, costly[met%len(costly)]) })
				there, asked = append(there, asked[:]...), [2]sender{}
				mu.Lock()
				met++
				mu.Unlock()
			}
			for _, one := range there {
				one.which <- which
			}
		}
	})
	for i := range 8 {
		c, to := configs[1+i%2], questions[i%2]
		flooding.Go(func() {
			for ctx.Err() == nil {
				name := "nothing"
				status := stay(ctx, link, "/facts", c.Issuer, c.Link.Key, func() []byte { which := next(ctx, to); name = names[which]; return all[which] }, nil)
				mu.Lock()
				got[fmt.Sprint(name, " ", status)]++
				mu.Unlock()
			}
		})
	}
	for _, c := range configs[1:] { // each also has its trail's place all the time, with as much as fits that's checked and stored, again and again
		whole, another := trails(t, c)
		for range 2 {
			flooding.Go(func() {
				for turn := 0; ctx.Err() == nil; turn++ {
					said := [][]byte{whole, another}[turn%2]
					status := stay(ctx, link, "/trail", c.Issuer, c.Link.Key, func() []byte { return said }, nil)
					mu.Lock()
					got[fmt.Sprint("trail ", status)]++
					mu.Unlock()
				}
			})
		}
	}
	flooding.Go(func() { // whoever asks how the peers are makes the server ask them, every ten seconds
		for ctx.Err() == nil {
			if response, err := http.Get("http://" + internal + "/readyz"); err == nil {
				_ = response.Body.Close()
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	for range 80 { // links that say nothing, more than there's room for
		flooding.Go(func() {
			for ctx.Err() == nil {
				if conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", link); err == nil {
					undo := context.AfterFunc(ctx, func() { _ = conn.Close() })
					_, _ = conn.Read(make([]byte, 1)) // until it's closed
					undo()
					_ = conn.Close()
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
	form := []byte(`{"id":"x","answer":[` + strings.TrimSuffix(strings.Repeat(`{},`, 21_000), ",") + `]}`)
	for range 32 {
		flooding.Go(func() {
			for ctx.Err() == nil {
				r, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+public+"/api/sign-in", bytes.NewReader(form))
				r.Host = "auth.example.com"
				r.Header.Set("Content-Type", "application/json")
				if response, err := http.DefaultClient.Do(r); err == nil {
					_, _ = io.Copy(io.Discard, response.Body)
					_ = response.Body.Close()
				}
			}
		})
	}

	lacks := func() (names []string) { // what's refused costs nothing, and would test nothing
		mu.Lock()
		defer mu.Unlock()
		for _, name := range append(costly, "trail") {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(got)), func(one string) bool { return strings.HasPrefix(one, name) && strings.HasSuffix(one, " 200") }) {
				names = append(names, name)
			}
		}
		if met < len(costly) {
			names = append(names, fmt.Sprint("all four together, but for ", met, " times"))
		}
		return names
	}
	began, at, slowest, count := time.Now(), &process{public: public}, time.Duration(0), 0
	for ctx.Err() == nil && (time.Since(began) < length || len(lacks()) > 0) {
		began := time.Now()
		jar, _ := cookiejar.New(nil)
		b := &browser{t, &http.Client{Transport: at, Jar: jar, Timeout: 10 * time.Second}}
		if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		slowest, count = max(slowest, time.Since(began)), count+1
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	flooding.Wait()
	t.Logf("%d sign-ins, the slowest in %v, with at most %d KiB of %d. All four met %d times\n%v", count, slowest, peak.Load(), memory, met, got)
	if lacking := lacks(); len(lacking) > 0 && !testing.Short() {
		t.Errorf("in %v none of these was taken: %q", most, lacking)
	}
	if slowest > 5*time.Second {
		t.Errorf("a sign-in took %v", slowest)
	}
}
