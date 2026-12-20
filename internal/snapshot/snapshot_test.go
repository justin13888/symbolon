package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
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
	var sent []byte
	receiver := &Receiver{replica.Issuer, replica.Replica.Key, away, &telemetry.Recorder{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(sent))
		receiver.ServeHTTP(w, r)
	}))
	defer server.Close()
	portal.Portal.Target.URL = server.URL
	testkit.Seed(t, func(a accounts.Account, line string) error {
		return home.SetAccount(t.Context(), a, store.Line{ID: line, Created: time.Now().Add(-time.Hour).UnixMilli()})
	})
	sender := NewSender(portal.Portal.Target, home, &telemetry.Recorder{})

	lost := open(t, portal.Database+".lost")
	if err := NewSender(portal.Portal.Target, lost, &telemetry.Recorder{}).Send(t.Context()); err != nil || sent != nil {
		t.Errorf("sent an empty state: %v", err)
	}
	if err := home.AddPasskey(t.Context(), store.Passkey{ID: []byte("a"), Person: "1", Credential: "{}"}, store.Permit{Line: store.Line{ID: "line", Created: time.Now().UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if hash(t, home) != hash(t, away) {
		t.Error("the copies differ")
	}
	if _, err := away.CreateSession(t.Context(), "browser", "1", []byte("a"), "Firefox", false, time.Hour); err != nil {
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
			w := httptest.NewRecorder()
			receiver.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", bytes.NewReader(body)))
			if w.Code != http.StatusForbidden || hash(t, away) != before {
				t.Errorf("accepted with %d", w.Code)
			}
		})
	}
}

func TestReplicaIsNotTrusted(t *testing.T) {
	portal, _, _ := testkit.Configs(t)
	home := open(t, portal.Database)
	answer := func(w http.ResponseWriter, _ *http.Request) {}
	touched := false
	mux := http.NewServeMux()
	mux.HandleFunc("/snapshot", func(w http.ResponseWriter, r *http.Request) { answer(w, r) })
	mux.HandleFunc("/inside", func(http.ResponseWriter, *http.Request) { touched = true })
	server := httptest.NewServer(mux)
	defer server.Close()
	portal.Portal.Target.URL = server.URL + "/snapshot"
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
			{ID: "not a date", Person: "1", Created: 9e15, Expires: later},
		})
	}
	if err := sender.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := home.ReplicaSessions(t.Context()); len(got) != 1 || got[0].ID != "good" {
		t.Errorf("kept %+v", got)
	}
}
