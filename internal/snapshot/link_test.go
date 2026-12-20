package snapshot

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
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

// replicaSide returns a replica's handler and TLS configuration, and what was posted to it.
func replicaSide(t *testing.T, c *config.Config) (http.Handler, *tls.Config, *[][]byte) {
	t.Helper()
	receiver := &Receiver{c.Issuer, c.Replica, open(t, c.Database), &telemetry.Recorder{}}
	server, err := receiver.Server()
	if err != nil {
		t.Fatal(err)
	}
	posted := &[][]byte{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			*posted = append(*posted, body)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		server.Handler.ServeHTTP(w, r)
	}), server.TLSConfig, posted
}

// TestOnlyTheReplicaGetsASnapshot puts something else where the replica should be.
func TestOnlyTheReplicaGetsASnapshot(t *testing.T) {
	portal, replica, _ := testkit.Configs(t)
	home := open(t, portal.Database)
	testkit.Seed(t, func(a accounts.Account, line string) error {
		return home.SetAccount(t.Context(), a, store.Line{ID: line, Created: time.Now().Add(-time.Hour).UnixMilli()})
	})
	handler, secure, posted := replicaSide(t, replica)
	real := listen(t, secure, handler)
	stranger, _ := hybrid.GenerateKey()

	// The relay ends the portal's TLS itself, and passes every request on to the real replica.
	through := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	received := 0
	relay := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			received++
		}
		onward, _ := http.NewRequestWithContext(r.Context(), r.Method, "https://"+real+"/snapshot", r.Body)
		answer, err := through.Do(onward)
		if err != nil {
			t.Error(err)
			return
		}
		defer answer.Body.Close() //nolint:errcheck // a test
		w.WriteHeader(answer.StatusCode)
		_, _ = io.Copy(w, answer.Body)
	})
	classical := secure.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	old := secure.Clone()
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	silent := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			received++
		}
	})

	for name, tt := range map[string]struct {
		address string
		key     *hybrid.PublicKey
		want    error
	}{
		"another replica":      {real, stranger.Public(), hybrid.ErrSignature},
		"a relay":              {listen(t, secure, relay), portal.Portal.Target.ReplicaKey, hybrid.ErrSignature},
		"no proof":             {listen(t, secure, silent), portal.Portal.Target.ReplicaKey, hybrid.ErrSignature},
		"plain HTTP":           {listen(t, nil, silent), portal.Portal.Target.ReplicaKey, nil},
		"a classical exchange": {listen(t, classical, handler), portal.Portal.Target.ReplicaKey, nil},
		"TLS 1.2":              {listen(t, old, handler), portal.Portal.Target.ReplicaKey, nil},
	} {
		t.Run(name, func(t *testing.T) {
			target := *portal.Portal.Target
			target.Address, target.ReplicaKey = tt.address, tt.key
			err := NewSender(&target, home, &telemetry.Recorder{}).Send(t.Context())
			if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Errorf("got %v", err)
			}
			if len(*posted) != 0 || received != 0 {
				t.Error("it got a snapshot")
			}
		})
	}

	// The replica doesn't accept a classical exchange either.
	if conn, err := tls.Dial("tcp", real, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		_ = conn.Close()
		t.Error("the replica took a classical exchange")
	}
	// The same setup works with nothing in between.
	portal.Portal.Target.Address = real
	if err := NewSender(portal.Portal.Target, home, &telemetry.Recorder{}).Send(t.Context()); err != nil || len(*posted) != 1 {
		t.Errorf("sent %d: %v", len(*posted), err)
	}
}
