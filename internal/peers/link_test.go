package peers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

// listen serves handler with a TLS configuration, or without TLS if it's nil, and returns the address.
func listen(t *testing.T, secure *tls.Config, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	if secure == nil {
		server.Start()
	} else {
		server.TLS = secure
		server.StartTLS()
	}
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// TestOnlyThePeerHearsFacts puts something else where the peer should be.
func TestOnlyThePeerHearsFacts(t *testing.T) {
	first, second := testkit.Configs(t)
	home, away := serve(t, first), serve(t, second)
	check(t, home.store.Learn(t.Context(), testkit.Seed(t), nil))
	real := second.Link.Listen
	stranger, _ := hybrid.GenerateKey()
	key := first.Peers[0].Key

	// The relay ends the caller's TLS itself, and passes every request on to the real peer.
	through := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	received := 0
	relay := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			received++
		}
		onward, _ := http.NewRequestWithContext(r.Context(), r.Method, "https://"+real+"/facts", r.Body)
		answer, err := through.Do(onward)
		if err != nil {
			t.Error(err)
			return
		}
		defer answer.Body.Close() //nolint:errcheck // a test
		w.WriteHeader(answer.StatusCode)
		_, _ = io.Copy(w, answer.Body)
	})
	silent := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			received++
		}
	})
	secure, _ := listenConfig()
	classical := secure.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	old := secure.Clone()
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	server, _ := away.Server()

	for name, tt := range map[string]struct {
		address string
		key     *hybrid.PublicKey
		want    Result
	}{
		"another peer":         {real, stranger.Public(), Unproven},
		"a relay":              {listen(t, secure, relay), key, Unproven},
		"no proof":             {listen(t, secure, silent), key, Unproven},
		"another website":      {listen(t, secure, http.NotFoundHandler()), key, Unproven},
		"plain HTTP":           {listen(t, nil, silent), key, Unreachable},
		"a classical exchange": {listen(t, classical, server.Handler), key, Unreachable},
		"nobody":               {"127.0.0.1:1", key, Unreachable},
		"TLS 1.2":              {listen(t, old, server.Handler), key, Unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			first.Peers[0].Address, first.Peers[0].Key = tt.address, tt.key
			err := home.Talk(t.Context(), first.Peers[0].Name())
			if got := status(t, home); err == nil || got.Result != tt.want || got.Checked == 0 || got.InStep {
				t.Errorf("got %+v: %v", got, err)
			}
			if got := known(t, away); len(got.Lines) != 0 || received != 0 {
				t.Error("it heard the facts")
			}
		})
	}

	// The peer doesn't accept a classical exchange either.
	if conn, err := tls.Dial("tcp", real, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		_ = conn.Close()
		t.Error("the peer took a classical exchange")
	}
	// The same setup works with nothing in between.
	first.Peers[0].Address, first.Peers[0].Key = real, key
	check(t, home.Talk(t.Context(), first.Peers[0].Name()))
	if got := status(t, home); got.Result != Reached || !got.InStep {
		t.Errorf("got %+v", got)
	}
}

// TestHandshakesStayOutOfTheLog has each end say something in its part of the handshake, where errors quote it.
func TestHandshakesStayOutOfTheLog(t *testing.T) {
	var logged bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)
	first, second := testkit.Configs(t)
	home := prepare(t, first)
	server, err := home.Server()
	check(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	done := make(chan struct{})
	go func() { _ = server.ServeTLS(listener, "", ""); close(done) }()
	if conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"CALL-THIS-NUMBER"}}); err == nil {
		_ = conn.Close()
		t.Error("the handshake worked, so this tests nothing")
	}
	check(t, server.Shutdown(t.Context()))
	<-done

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), URIs: []*url.URL{{Scheme: "x", Opaque: "//CALL-THIS-NUMBER:a%zz"}}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	check(t, err)
	secure := linkConfig()
	secure.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	bad, err := tls.Listen("tcp", "127.0.0.1:0", secure)
	check(t, err)
	defer bad.Close() //nolint:errcheck // a test
	go func() {
		if conn, err := bad.Accept(); err == nil {
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	_, err = dial(t.Context(), bad.Addr().String(), second.Link.Key.Public())
	if resultOf(err) != Unreachable || strings.Contains(err.Error(), "NUMBER") {
		t.Errorf("got %v", err)
	}
	if strings.Contains(logged.String(), "NUMBER") {
		t.Errorf("logged %s", &logged)
	}
	if _, _ = (quiet{}).Write([]byte("http: panic serving")); !strings.Contains(logged.String(), "panic") {
		t.Error("a fault of its own isn't logged")
	}
}

// open serves a server's link as Run does, and returns the address.
func open(t *testing.T, p *Peers) string {
	t.Helper()
	server, err := p.Server()
	check(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	return listener.Addr().String()
}

// stranger connects without proving anything.
func stranger(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
	check(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// ended reports whether the other end closes a connection within a time.
func ended(conn net.Conn, within time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(within))
	_, err := conn.Read(make([]byte, 1))
	late, ok := errors.AsType[net.Error](err)
	return err != nil && (!ok || !late.Timeout())
}

// TestStrangersMakeRoom has strangers hold as many connections as they can. The oldest makes room for a peer, and only that one.
func TestStrangersMakeRoom(t *testing.T) {
	first, second := testkit.Configs(t)
	address := open(t, prepare(t, first))
	var held []net.Conn
	for range maxStrangers {
		held = append(held, stranger(t, address))
	}
	link, err := dial(t.Context(), address, second.Peers[0].Key)
	if err != nil {
		t.Fatalf("a peer isn't let in: %v", err)
	}
	defer link.conn.Close() //nolint:errcheck // a test
	if !ended(held[0], 5*time.Second) {
		t.Error("the oldest is still there, so there's no limit")
	}
	if ended(held[1], 100*time.Millisecond) {
		t.Error("more than one had to go")
	}
	// Once it has proven itself, no number of strangers takes its place.
	proof := callerProof(t, second.Issuer, second.Link.Key, link.bound)
	for range 2 {
		_, err = link.exchange(t.Context(), http.MethodPost, "/facts", proof, []byte("{}"))
		check(t, err)
		for range maxStrangers + 1 {
			stranger(t, address)
		}
	}
}

// TestEvictedPeerIsNotBlamed has strangers take a peer's place after it sent its proof, and before that's checked.
func TestEvictedPeerIsNotBlamed(t *testing.T) {
	first, second := testkit.Configs(t)
	home := prepare(t, first)
	server, err := home.Server()
	check(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	address, inner := listener.Addr().String(), server.Handler
	answered := make(chan int, 1)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			inner.ServeHTTP(w, r)
			return
		}
		for range maxStrangers {
			conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				t.Error(err)
				break
			}
			defer conn.Close() //nolint:errcheck // a test
		}
		seen := httptest.NewRecorder()
		inner.ServeHTTP(seen, r)
		answered <- seen.Code
	})
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	l, err := dial(t.Context(), address, second.Peers[0].Key)
	check(t, err)
	defer l.conn.Close() //nolint:errcheck // a test
	if _, err = l.exchange(t.Context(), http.MethodPost, "/facts", callerProof(t, second.Issuer, second.Link.Key, l.bound), []byte("{}")); err == nil {
		t.Error("it kept its place, so this tests nothing")
	}
	if got := <-answered; got != http.StatusServiceUnavailable {
		t.Errorf("its message was read without a place: status %d", got)
	}
	if refused(t, home) {
		t.Error("an honest peer is blamed for what strangers did")
	}
}

// TestEachPeerHasItsOwnRoom has a hostile peer prove itself on as many connections as it can. Another one still gets in.
func TestEachPeerHasItsOwnRoom(t *testing.T) {
	all := testkit.Servers(t, 3)
	home, hostile, honest := prepare(t, all[0]), all[1], all[2]
	address, key := open(t, home), all[0].Link.Key.Public()
	call := func(from *config.Config) (*link, error) {
		link, err := dial(t.Context(), address, key)
		check(t, err)
		t.Cleanup(func() { _ = link.conn.Close() })
		_, err = link.exchange(t.Context(), http.MethodPost, "/facts", callerProof(t, from.Issuer, from.Link.Key, link.bound), []byte("{}"))
		return link, err
	}
	var held []*link
	for range maxEach {
		link, err := call(hostile)
		check(t, err)
		held = append(held, link)
	}
	if refused(t, home) {
		t.Error("its own places count as an attack")
	}
	extra, err := call(hostile)
	if resultOf(err) != Refused {
		t.Errorf("it got one more: %v", err)
	}
	if !refused(t, home) {
		t.Error("one more doesn't count as an attack")
	}
	if !ended(extra.conn, 5*time.Second) {
		t.Error("the one that was refused stays open")
	}
	_, err = call(honest)
	check(t, err)
	// Those that end make room.
	_ = held[0].conn.Close()
	for began := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if _, err = call(hostile); err == nil {
			break
		}
		if time.Since(began) > 10*time.Second {
			t.Fatal("one that ended makes no room")
		}
	}
}

// TestRoomForASwap has two processes of a peer's, one of which takes over from the other, each with a connection for its facts and one for its trail.
// Two more that broke off before that haven't ended yet.
func TestRoomForASwap(t *testing.T) {
	first, second := testkit.Configs(t)
	home := prepare(t, first)
	address := open(t, home)
	for i, path := range []string{"/facts", "/facts", "/facts", "/trail", "/facts", "/trail"} {
		link, err := dial(t.Context(), address, first.Link.Key.Public())
		check(t, err)
		defer link.conn.Close() //nolint:errcheck // a test
		_, err = link.exchange(t.Context(), http.MethodPost, path, callerProof(t, second.Issuer, second.Link.Key, link.bound), []byte("{}"))
		if path == "/facts" && err != nil || errors.Is(err, errTrouble) { // that isn't a statement, but it's read
			t.Fatalf("connection %d: %v", i+1, err)
		}
	}
	home.room.mu.Lock()
	defer home.room.mu.Unlock()
	if got := home.room.count(home.links[0]); got != 6 {
		t.Errorf("it holds %d, so this tests less than it says", got)
	}
}

// TestNoLinkStays has a peer and strangers keep a connection in every way there is. None outlasts the limits.
func TestNoLinkStays(t *testing.T) {
	const short, long = 300 * time.Millisecond, time.Minute
	proven := func(t *testing.T, l *link, c *config.Config) {
		_, err := l.exchange(t.Context(), http.MethodPost, "/facts", callerProof(t, c.Issuer, c.Link.Key, l.bound), []byte("{}"))
		check(t, err)
	}
	ask := func(conn net.Conn) { _, _ = conn.Write([]byte("GET /facts HTTP/1.1\r\nHost: peer\r\n\r\n")) }
	for name, tt := range map[string]struct {
		idle, life time.Duration
		stay       func(t *testing.T, l *link, c *config.Config)
	}{
		"a stranger is idle": {short, long, func(*testing.T, *link, *config.Config) {}},
		"a peer is idle":     {short, long, proven},
		"a stranger asks all the time": {long, short, func(t *testing.T, l *link, _ *config.Config) {
			go func() {
				for t.Context().Err() == nil {
					ask(l.conn)
					time.Sleep(short / 10)
				}
			}()
		}},
		"a stranger never ends its request": {short, 2 * short, func(_ *testing.T, l *link, _ *config.Config) {
			_, _ = l.conn.Write([]byte("GET /facts HTTP/1.1\r\n"))
		}},
		"a peer never ends its message": {short, 2 * short, func(t *testing.T, l *link, c *config.Config) {
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://peer/facts", nil)
			r.Header = callerProof(t, c.Issuer, c.Link.Key, l.bound)
			r.Header.Set("Content-Length", "100")
			_, _ = l.conn.Write([]byte("POST /facts HTTP/1.1\r\nHost: peer\r\n"))
			_ = r.Header.Write(l.conn)
			_, _ = l.conn.Write([]byte("\r\n{"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, second := testkit.Configs(t)
			home := prepare(t, first)
			home.room.idle, home.room.life = tt.idle, tt.life
			l, err := dial(t.Context(), open(t, home), second.Peers[0].Key)
			check(t, err)
			defer l.conn.Close() //nolint:errcheck // a test
			tt.stay(t, l, second)
			_ = l.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, err = io.Copy(io.Discard, l.conn)
			if late, ok := errors.AsType[net.Error](err); ok && late.Timeout() {
				t.Error("it's still there")
			}
		})
	}
}

// TestStrangersCantCall has the called server refuse whoever isn't a peer, before it reads what they say.
func TestStrangersCantCall(t *testing.T) {
	first, second := testkit.Configs(t)
	serve(t, second)
	call := func(issuer string, key *hybrid.PrivateKey, otherLink bool) error {
		t.Helper()
		link, err := dial(t.Context(), second.Link.Listen, first.Peers[0].Key)
		check(t, err)
		defer link.conn.Close() //nolint:errcheck // a test
		bound := link.bound
		if otherLink {
			other, err := dial(t.Context(), second.Link.Listen, first.Peers[0].Key)
			check(t, err)
			defer other.conn.Close() //nolint:errcheck // a test
			bound = other.bound
		}
		_, err = link.exchange(t.Context(), http.MethodPost, "/facts", callerProof(t, issuer, key, bound), []byte("{}"))
		return err
	}
	stranger, _ := hybrid.GenerateKey()
	for name, err := range map[string]error{
		"an unknown server":          call("https://auth9.example.com", first.Link.Key, false),
		"a peer's name, another key": call(first.Issuer, stranger, false),
		"another connection's proof": call(first.Issuer, first.Link.Key, true),
		"the server itself":          call(second.Issuer, second.Link.Key, false),
	} {
		if resultOf(err) != Refused {
			t.Errorf("%s: %v", name, err)
		}
	}
	check(t, call(first.Issuer, first.Link.Key, false))
}
