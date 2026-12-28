package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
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

// apart runs a server with a configuration of testkit's in a process of its own, which dies once it uses more than memory. Its other
// server is at peer. LIMIT_WITH may name a command that sets a real limit, such as
// "systemd-run --user --scope --quiet -p MemoryMax=128M -p MemorySwapMax=0".
func apart(t *testing.T, c *config.Config, peer string) (public, link string, peak *atomic.Int64) {
	t.Helper()
	path := strings.TrimSuffix(c.Database, ".db") + ".toml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	host := loopback()
	public, link = host+":8080", host+":9443"
	text := strings.NewReplacer("peer.invalid:9443", peer, "[link]\n", fmt.Sprintf("[link]\nlisten = %q\n", link)).Replace(string(raw))
	path = filepath.Join(filepath.Dir(path), "apart.toml")
	if err := os.WriteFile(path, fmt.Appendf(nil, "listen = %q\ninternal_listen = %q\n%s", public, host+":9090", text), 0o600); err != nil {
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
	t.Cleanup(func() {
		_ = server.Process.Kill()
		<-ended
		if _ = log.Close(); t.Failed() {
			lines := slices.DeleteFunc(strings.SplitAfter(said(), "\n"), func(line string) bool { return strings.Contains(line, "too many links") })
			t.Logf("the server said, but for the thousands of links it refused:\n%s", strings.Join(lines, ""))
		}
	})
	peak = &atomic.Int64{}
	used := regexp.MustCompile(`RssAnon:\s+(\d+)`) // what the kernel can't take back
	go func() {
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
					_ = server.Process.Kill()
				}
			}
		}
	}()
	// Another program may answer at any of the three ports, so only the server can say that it has them.
	wait(t, func() bool { return strings.Count(said(), "listening") == 3 })
	return public, link, peak
}

// call sends one message to a server's link as its peer, and returns the status, or 0 if the link broke.
func call(ctx context.Context, address, issuer string, key *hybrid.PrivateKey, body []byte) int {
	return stay(ctx, address, issuer, key, body, nil)
}

// stay is call, but then runs hold, if there's one, and keeps the link until the other end closes it.
func stay(ctx context.Context, address, issuer string, key *hybrid.PrivateKey, body []byte, hold func()) int {
	conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return 0
	}
	defer conn.Close() //nolint:errcheck // a test
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	state := conn.(*tls.Conn).ConnectionState()
	bound, _ := state.ExportKeyingMaterial("EXPORTER-symbolon-link-v1", nil, 32)
	proof, _ := key.Sign("symbolon-caller-v2", bound)
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://peer/facts", bytes.NewReader(body))
	r.Header.Set("Caller", issuer)
	r.Header.Set("Caller-Proof", base64.StdEncoding.EncodeToString(proof))
	go func() { _ = r.Write(conn) }() // the answer may come before all of it was read
	response, err := http.ReadResponse(bufio.NewReader(conn), r)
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
					stay(ctx, address, issuer, key, []byte("{}"), func() { held = true; holding.Add(1) })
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
	return map[string][]byte{
		"empty things":    []byte(`{"told":true,"lines":[` + many(`""`, third) + `],"refusals":[` + many(`{}`, third) + `],"sessions":[` + many(`{}`, third) + `]}`),
		"empty sessions":  []byte(`{"sessions":[` + many(`{}`, commas) + `]}`),
		"apps":            []byte(`{"sessions":[{"apps":[` + many(`""`, commas) + `]}]}`),
		"a long hash":     []byte(`{"hash":"` + strings.Repeat("x", size-20) + `"}`),
		"sessions to end": []byte(`{"end":[` + many(`"`+strings.Repeat("x", size/commas-4)+`"`, commas-1) + `]}`),
		"lines":           []byte(`{"told":true,"lines":[` + strings.Join(lines, ",") + `]}`),
		"later lines":     []byte(`{"told":true,"later":[` + later + `]}`),
		"blocks":          []byte(`{"told":true,"refusals":[` + many(`{"kind":"block","account":"2","id":"`+rand.Text()+`"}`, commas/3-1) + `]}`),
		"facts, please":   []byte(`{}`),
	}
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

// TestHostilePeerTakesNoMemory has a proven peer send the worst it can for a minute, on many links at once and as an answer to each
// question, beside strangers who do the same to the pages. People still sign in.
func TestHostilePeerTakesNoMemory(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("needs Linux to see what a process uses")
	}
	t.Parallel()
	a, b := testkit.Configs(t)
	first, second := &site{run(t, a), a}, &site{run(t, b), b}
	first.seed(t)
	_, key := first.admin(t)
	_ = first.store.Close()

	var all [][]byte
	names := []string{}
	for _, limits := range [][2]int{{2 << 20, 40_000}, {8 << 20, 300_000}} { // what's allowed, and what 0.6.0 allowed
		for name, body := range messages(limits[0], limits[1]) {
			all, names = append(all, body), append(names, fmt.Sprint(name, " ", len(body)))
		}
	}
	var turn atomic.Int64
	next := func() (string, []byte) { i := int(turn.Add(1)) % len(all); return names[i], all[i] }
	hostile := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			second.Link.Handler.ServeHTTP(w, r)
			return
		}
		_, body := next()
		_, _ = w.Write(body) //nolint:gosec // a test
	}))
	hostile.TLS = second.Link.TLSConfig
	hostile.StartTLS()
	t.Cleanup(hostile.Close)
	public, link, peak := apart(t, a, hostile.Listener.Addr().String())

	length := time.Minute
	if testing.Short() {
		length = 5 * time.Second
	}
	ctx, stop := context.WithTimeout(t.Context(), length)
	defer stop()
	var flooding sync.WaitGroup
	defer flooding.Wait()
	var mu sync.Mutex
	got := map[string]int{}
	for range 8 {
		flooding.Go(func() {
			for ctx.Err() == nil {
				name, body := next()
				status := call(ctx, link, b.Issuer, b.Link.Key, body)
				mu.Lock()
				got[fmt.Sprint(name, " ", status)]++
				mu.Unlock()
			}
		})
	}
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

	at, slowest, count := &process{public: public}, time.Duration(0), 0
	for ctx.Err() == nil {
		began := time.Now()
		jar, _ := cookiejar.New(nil)
		b := &browser{t, &http.Client{Transport: at, Jar: jar, Timeout: 10 * time.Second}}
		if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
		slowest, count = max(slowest, time.Since(began)), count+1
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("%d sign-ins, the slowest in %v, with at most %d MiB\n%v", count, slowest, peak.Load()>>10, got)
	if slowest > 5*time.Second {
		t.Errorf("a sign-in took %v", slowest)
	}
}
