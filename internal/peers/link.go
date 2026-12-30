package peers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
)

// The link is TLS without certificate authorities or names: its certificate means nothing. Instead each end signs a value that
// only this connection's two ends share, with both algorithms of its pinned key, the one that was called first. Someone in
// between has a different value on each side, so can't pass a signature on. The key exchange is hybrid too. What stays
// classical is the throwaway certificate, which nothing relies on.

const (
	// calledPurpose separates the proofs of the server that was called from every other use of a key.
	calledPurpose = "symbolon-called-v2"
	// callerPurpose does the same for the one that calls.
	callerPurpose = "symbolon-caller-v2"
	// bindingLabel names the value taken from the connection.
	bindingLabel = "EXPORTER-symbolon-link-v1"
	// proofHeader holds the caller's proof, and callerHeader its issuer.
	proofHeader, callerHeader = "Caller-Proof", "Caller"
	// linkTimeout bounds one exchange, from dialling to the last byte.
	linkTimeout = 20 * time.Second
	// turnTimeout bounds the wait for an earlier message of the same peer. It leaves time to read this one.
	turnTimeout = 5 * time.Second
	// idleTimeout bounds how long a connection to this server says nothing. A caller only checks what it heard meanwhile.
	idleTimeout = 5 * time.Second
)

// linkConfig allows only TLS 1.3 with a hybrid key exchange.
func linkConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}

// listenConfig is linkConfig with a certificate made up on the spot, since TLS needs one.
func listenConfig() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	config := linkConfig()
	config.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	return config, nil
}

// quiet passes on what an http.Server logs, but for failed handshakes: those quote whoever called.
type quiet struct{}

// Write logs one line.
func (quiet) Write(line []byte) (int, error) {
	if !bytes.HasPrefix(line, []byte("http: TLS handshake error")) {
		slog.Error("the link's server", "error", string(line))
	}
	return len(line), nil
}

// room is who holds the connections to this server. Whoever hasn't proven a peer's key is a stranger, and a new one takes the place
// of the oldest. A peer that has proven itself can lose its place to nobody, and take no other peer's.
type room struct {
	// idle is how long a connection may say nothing between requests, and life how long it may last.
	idle, life time.Duration

	mu   sync.Mutex
	held []*guest // the oldest first
}

// guest is one connection.
type guest struct {
	conn net.Conn
	from *peer // nil for a stranger
	ends time.Time
	end  *time.Timer
}

// connKey is where a request's context has its connection.
type connKey struct{}

// track is told by the http.Server what each connection does. The server has time limits too, but none for a connection's whole life.
func (r *room) track(conn net.Conn, state http.ConnState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch state {
	case http.StateNew:
		r.held = append(r.held, &guest{conn: conn, ends: time.Now().Add(r.life), end: time.AfterFunc(r.life, func() { cut(conn) })})
		if r.count(nil) > maxStrangers {
			r.drop(slices.IndexFunc(r.held, func(g *guest) bool { return g.from == nil }))
		}
	case http.StateIdle:
		if i := r.find(conn); i >= 0 {
			r.held[i].end.Reset(min(r.idle, time.Until(r.held[i].ends)))
		}
	case http.StateActive:
		if i := r.find(conn); i >= 0 {
			r.held[i].end.Reset(time.Until(r.held[i].ends))
		}
	case http.StateClosed: // which comes once its request is done, so a peer can't have more of those by hanging up
		if i := r.find(conn); i >= 0 {
			r.drop(i)
		}
	}
}

// What admit fails with. Only errFull is the peer's own doing: strangers took the place of a connection with errEvicted.
var (
	errFull    = errors.New("it holds too many links")
	errEvicted = errors.New("strangers took its place before its proof was checked")
)

// admit gives a stranger that proved itself one of the peer's places.
func (r *room) admit(conn net.Conn, from *peer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.find(conn)
	if i < 0 {
		return errEvicted
	}
	if r.held[i].from != from {
		if r.count(from) >= maxEach {
			return errFull
		}
		r.held[i].from = from
	}
	return nil
}

// count returns how many connections a peer has, or strangers if it's nil. The caller holds mu, as for find and drop.
func (r *room) count(from *peer) (n int) {
	for _, g := range r.held {
		if g.from == from {
			n++
		}
	}
	return n
}

// find returns the place of a connection, or -1.
func (r *room) find(conn net.Conn) int {
	return slices.IndexFunc(r.held, func(g *guest) bool { return g.conn == conn })
}

// drop ends the connection at a place, and forgets it.
func (r *room) drop(i int) {
	r.held[i].end.Stop()
	cut(r.held[i].conn)
	r.held = slices.Delete(r.held, i, i+1)
}

// cut ends a connection without TLS's goodbye, which could wait for the other end to read it.
func cut(conn net.Conn) {
	if secure, ok := conn.(*tls.Conn); ok {
		conn = secure.NetConn()
	}
	_ = conn.Close()
}

// binding returns the value that only the two ends of a connection share.
func binding(state tls.ConnectionState) ([]byte, error) {
	return state.ExportKeyingMaterial(bindingLabel, nil, 32)
}

// maxHeader bounds the start of an answer.
const maxHeader = 32 << 10

// link is a connection to a peer, which has proven its key on it.
type link struct {
	conn   net.Conn
	reader *bufio.Reader
	// left is how much more the peer may send.
	left  *io.LimitedReader
	bound []byte
}

// dial connects to a peer, and fails unless it proves that it holds key. Nothing is sent before that but the
// request for the proof. The caller closes the link, which also ends with ctx.
func dial(ctx context.Context, address string, key *hybrid.PublicKey) (*link, error) {
	config := linkConfig()
	config.InsecureSkipVerify = true //nolint:gosec // the proof below replaces the certificate
	plain, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	conn := tls.Client(plain, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = plain.Close()
		if late, ok := errors.AsType[net.Error](err); ok && late.Timeout() || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: it took too long", errUnreachable)
		}
		return nil, fmt.Errorf("%w: no TLS 1.3 with a hybrid key exchange", errUnreachable) // the error can quote a certificate
	}
	// The peer may be hostile, so all it can ever send is bounded.
	left := &io.LimitedReader{R: conn}
	l := &link{conn: conn, reader: bufio.NewReader(left), left: left}
	if l.bound, err = binding(conn.ConnectionState()); err == nil {
		var proof []byte
		if proof, err = l.exchange(ctx, http.MethodGet, "/facts", nil, nil); err == nil {
			err = key.Verify(calledPurpose, l.bound, proof)
		}
	}
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, errUnreachable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", errUnproven, err)
	}
	return l, nil
}

// exchange sends one request on the link, and returns the answer. It never follows a redirect or uses a proxy.
func (l *link) exchange(ctx context.Context, method, path string, header http.Header, body []byte) (answer []byte, err error) {
	defer context.AfterFunc(ctx, func() { _ = l.conn.Close() })()
	request, err := http.NewRequestWithContext(ctx, method, "https://peer"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if header != nil {
		request.Header = header
	}
	if err := request.Write(l.conn); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	l.left.N = maxHeader
	response, err := http.ReadResponse(l.reader, request)
	if err != nil {
		return nil, fmt.Errorf("%w: no answer in HTTP", errUnreachable) // the error quotes it, and it goes into the log
	}
	defer response.Body.Close() //nolint:errcheck // nothing is written
	l.left.N = 2 * maxSize      // with what chunks add
	if response.StatusCode >= http.StatusInternalServerError {
		return nil, fmt.Errorf("%w: %w: status %d", errRefused, errTrouble, response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", errRefused, response.StatusCode)
	}
	answer, err = io.ReadAll(io.LimitReader(response.Body, maxSize))
	if err != nil {
		return nil, fmt.Errorf("%w: the answer broke off", errUnreachable)
	}
	return answer, nil
}
