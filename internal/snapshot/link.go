package snapshot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
)

// The link is TLS without certificate authorities or names: its certificate means nothing. Instead the replica signs a
// value that only this connection's two ends share, with both algorithms of its pinned key. Someone in between has a
// different value on each side, so can't pass a signature on. The portal then does the same, before its snapshot. The key exchange is hybrid too. What stays classical is
// the throwaway certificate, which nothing relies on.

const (
	// replicaPurpose separates the replica's proofs from every other use of a key.
	replicaPurpose = "symbolon-replica-v1"
	// portalPurpose does the same for the portal's.
	portalPurpose = "symbolon-portal-v1"
	// bindingLabel names the value taken from the connection.
	bindingLabel = "EXPORTER-symbolon-link-v1"
	// proofHeader holds the portal's proof.
	proofHeader = "Portal-Proof"
	// hashHeader holds the hash of the state the replica now has. It's a header because older portals expect only sessions
	// in the body.
	hashHeader = "State-Hash"
	// linkTimeout bounds one exchange, from dialling to the last byte.
	linkTimeout = 20 * time.Second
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

// binding returns the value that only the two ends of a connection share.
func binding(state tls.ConnectionState) ([]byte, error) {
	return state.ExportKeyingMaterial(bindingLabel, nil, 32)
}

// link is a connection to the replica, which has proven its key on it.
type link struct {
	conn   net.Conn
	reader *bufio.Reader
	bound  []byte
}

// dial connects to the replica, and fails unless it proves that it holds key. Nothing is sent before that but the
// request for the proof. The caller closes the link, which also ends with ctx.
func dial(ctx context.Context, address string, key *hybrid.PublicKey) (*link, error) {
	config := linkConfig()
	config.InsecureSkipVerify = true //nolint:gosec // the proof below replaces the certificate
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	// The replica may be hostile, so all it can ever send is bounded.
	l := &link{conn: conn, reader: bufio.NewReader(io.LimitReader(conn, 2*maxAnswer))}
	if l.bound, err = binding(conn.(*tls.Conn).ConnectionState()); err == nil {
		var proof []byte
		if proof, _, err = l.exchange(ctx, http.MethodGet, nil, nil); err == nil {
			err = key.Verify(replicaPurpose, l.bound, proof)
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

// exchange sends one request on the link, with the portal's proof if it has one, and returns the answer and its hashHeader.
// It never follows a redirect or uses a proxy.
func (l *link) exchange(ctx context.Context, method string, proof, body []byte) (answer []byte, hash string, err error) {
	defer context.AfterFunc(ctx, func() { _ = l.conn.Close() })()
	request, err := http.NewRequestWithContext(ctx, method, "https://replica/snapshot", bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	if proof != nil {
		request.Header.Set(proofHeader, base64.StdEncoding.EncodeToString(proof))
	}
	if err := request.Write(l.conn); err != nil {
		return nil, "", fmt.Errorf("%w: %w", errUnreachable, err)
	}
	response, err := http.ReadResponse(l.reader, request)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errUnreachable, err)
	}
	defer response.Body.Close() //nolint:errcheck // nothing is written
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%w: status %d", errRefused, response.StatusCode)
	}
	answer, err = io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errUnreachable, err)
	}
	return answer, response.Header.Get(hashHeader), nil
}
