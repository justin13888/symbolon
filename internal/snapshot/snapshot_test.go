package snapshot

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

func open(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func hash(t *testing.T, s *store.Store) string {
	t.Helper()
	state, err := s.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return state.Hash()
}

func TestSend(t *testing.T) {
	portal, replica, keys := testkit.Configs(t)
	home, away := open(t, portal.Database), open(t, replica.Database)
	handler, secure, posted := replicaSide(t, replica)
	portal.Portal.Target.Address = listen(t, secure, handler)
	testkit.Seed(t, func(a accounts.Account, line string) error {
		return home.SetAccount(t.Context(), a, store.Line{ID: line, Created: time.Now().Add(-time.Hour).UnixMilli()})
	})
	sender := NewSender(portal.Portal.Target, home, &telemetry.Recorder{})

	lost := NewSender(portal.Portal.Target, open(t, portal.Database+".lost"), &telemetry.Recorder{})
	err := lost.Send(t.Context())
	if _, got := lost.Last(); err != nil || got != Empty || len(*posted) != 0 {
		t.Errorf("sent an empty state: %s, %v", got, err)
	}
	if err := home.AddPasskey(t.Context(), store.Passkey{ID: []byte("a"), Person: "1", Credential: "{}"}, store.Permit{Line: store.Line{ID: "line", Created: time.Now().UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // a copy counts only from the millisecond after a change
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, got := sender.Last(); got != Delivered {
		t.Errorf("got %s", got)
	}
	if hash(t, home) != hash(t, away) {
		t.Error("the copies differ")
	}
	status := func() Status {
		t.Helper()
		got, err := sender.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := status(); !got.Reachable || !got.InStep || got.Checked == 0 {
		t.Errorf("after a copy arrived: %+v", got)
	}
	if err := home.Block(t.Context(), "2"); err != nil {
		t.Fatal(err)
	}
	if got := status(); !got.Reachable || got.InStep {
		t.Errorf("with a change to send: %+v", got)
	}
	if _, err := away.CreateSession(t.Context(), "browser", "1", []byte("a"), "Firefox", false, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // a later snapshot needs a later millisecond
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := home.ReplicaSessions(t.Context()); err != nil || len(got) != 1 || got[0].Agent != "Firefox" {
		t.Errorf("got %+v, %v", got, err)
	}

	sign := func(key *hybrid.PrivateKey, m message) []byte {
		payload, _ := json.Marshal(m)
		signature, _ := key.Sign(purpose, payload)
		return append(signature, payload...)
	}
	now := time.Now().Add(time.Second).UnixMilli()
	sent := (*posted)[len(*posted)-1]
	altered := bytes.Clone(sent)
	altered[len(altered)-5] ^= 1
	before := hash(t, away)
	for name, body := range map[string][]byte{
		"replayed":         sent,
		"altered":          altered,
		"empty":            nil,
		"a new portal":     sign(keys.Sync, message{Audience: replica.Issuer, Issued: now}),
		"another key":      sign(keys.Line, message{Audience: replica.Issuer, Issued: now}),
		"another audience": sign(keys.Sync, message{Audience: portal.Issuer, Issued: now}),
		"old":              sign(keys.Sync, message{Audience: replica.Issuer, Issued: now - time.Hour.Milliseconds()}),
		"from the future":  sign(keys.Sync, message{Audience: replica.Issuer, Issued: now + time.Hour.Milliseconds()}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := post(t, portal.Portal.Target, keys.Sync, body); resultOf(err) != Refused || hash(t, away) != before {
				t.Errorf("got %v", err)
			}
		})
	}

	var m message
	if err := json.Unmarshal(sent[hybrid.SignatureSize:], &m); err != nil {
		t.Fatal(err)
	}
	m.Issued = now
	fresh := sign(keys.Sync, m)
	if err := post(t, portal.Portal.Target, keys.Line, fresh); err == nil {
		t.Error("took a snapshot from a stranger")
	}
	if err := post(t, portal.Portal.Target, nil, fresh); err == nil {
		t.Error("took a snapshot with another connection's proof")
	}
	if err := post(t, portal.Portal.Target, keys.Sync, fresh); err != nil {
		t.Errorf("refused the portal: %v", err)
	}
}

// post sends body on a new link with key's proof of it, or with another link's if key is nil.
func post(t *testing.T, target *config.Target, key *hybrid.PrivateKey, body []byte) error {
	t.Helper()
	link, err := dial(t.Context(), target.Address, target.ReplicaKey)
	if err != nil {
		t.Fatal(err)
	}
	defer link.conn.Close() //nolint:errcheck // a test
	bound := link.bound
	if key == nil {
		other, err := dial(t.Context(), target.Address, target.ReplicaKey)
		if err != nil {
			t.Fatal(err)
		}
		defer other.conn.Close() //nolint:errcheck // a test
		key, bound = target.Key, other.bound
	}
	proof, err := key.Sign(portalPurpose, bound)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = link.exchange(t.Context(), http.MethodPost, proof, body)
	return err
}

func TestReplicaIsNotTrusted(t *testing.T) {
	portal, replica, _ := testkit.Configs(t)
	home := open(t, portal.Database)
	proven, secure, _ := replicaSide(t, replica)
	answer := func(w http.ResponseWriter, _ *http.Request) {}
	touched := false
	mux := http.NewServeMux()
	mux.Handle("GET /snapshot", proven)
	mux.HandleFunc("POST /snapshot", func(w http.ResponseWriter, r *http.Request) { answer(w, r) })
	mux.HandleFunc("/inside", func(http.ResponseWriter, *http.Request) { touched = true })
	portal.Portal.Target.Address = listen(t, secure, mux)
	testkit.Seed(t, func(a accounts.Account, line string) error {
		return home.SetAccount(t.Context(), a, store.Line{ID: line, Created: time.Now().Add(-time.Hour).UnixMilli()})
	})
	sender := NewSender(portal.Portal.Target, home, &telemetry.Recorder{})

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		answer = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/inside", status) }
		if err := sender.Send(t.Context()); err == nil || touched {
			t.Errorf("followed a %d", status)
		}
	}
	answer = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte(" "), maxAnswer+1)) }
	if err := sender.Send(t.Context()); err == nil {
		t.Error("accepted an oversized answer")
	}
	later := time.Now().Add(time.Hour).UnixMilli()
	answer = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]store.Session{
			{ID: "good", Person: "1", Created: 1, Expires: later, Apps: slices.Repeat([]string{"an-app"}, 50)},
			{ID: "stranger", Person: "9", Created: 1, Expires: later},
			{ID: "long", Person: "1", Agent: strings.Repeat("x", maxField), Created: 1, Expires: later},
			{Person: "1", Created: 1, Expires: later},
			{ID: "a message", Person: "1", Passkey: "Call this number", Created: 1, Expires: later},
			{ID: "a message for an app", Person: "1", Created: 1, Expires: later, Apps: []string{"Call this number"}},
			{ID: "many apps", Person: "1", Created: 1, Expires: later, Apps: slices.Repeat([]string{"an-app"}, maxField+1)},
			{ID: "not a date", Person: "1", Created: 9e15, Expires: later},
		})
	}
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := home.ReplicaSessions(t.Context()); len(got) != 1 || got[0].ID != "good" {
		t.Errorf("kept %+v", got)
	}
	// 0.4.0-rc.5 and before answer without a hash.
	if got, err := sender.Status(t.Context()); err != nil || !got.Reachable || !got.InStep {
		t.Errorf("an older replica: %+v, %v", got, err)
	}
	time.Sleep(2 * time.Millisecond)
	answer = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(hashHeader, "another")
		_, _ = w.Write([]byte("[]"))
	}
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := sender.Status(t.Context()); err != nil || !got.Reachable || got.InStep {
		t.Errorf("a replica that holds something else: %+v, %v", got, err)
	}
	portal.Portal.Target.Address = "127.0.0.1:1"
	if err := sender.Send(t.Context()); err == nil {
		t.Error("reached nobody")
	}
	if got, err := sender.Status(t.Context()); err != nil || got.Reachable {
		t.Errorf("a replica that's gone: %+v, %v", got, err)
	}
}
