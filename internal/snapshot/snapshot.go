// Package snapshot copies passkeys and blocks one way, from the portal's server to its replica. The sender signs each
// snapshot, so whoever controls the replica or the path between can't change one.
package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

const (
	// purpose separates these signatures from every other use of a key.
	purpose = "symbolon-snapshot-v1"
	// interval is how often to send when nothing changes, so that a lost snapshot is soon replaced.
	interval = time.Minute
	// maxSize bounds a snapshot.
	maxSize = 4 << 20
	// The replica may be hostile, so its answer is small, and checked before it's kept.
	maxAnswer = 512 << 10
	// maxSessions bounds how many of the replica's sessions are kept.
	maxSessions = 500
	// maxField bounds each text in a session.
	maxField = 200
	// skew is how far apart the two clocks may be.
	skew = 2 * time.Minute
)

// message is signed as a whole. On the wire the signature comes first.
type message struct {
	Audience string      `json:"audience"`
	Issued   int64       `json:"issued"`
	State    store.State `json:"state"`
}

// Sender pushes snapshots to the replica.
type Sender struct {
	target  *config.Target
	store   *store.Store
	events  *telemetry.Recorder
	client  *http.Client
	changed chan struct{}
}

// NewSender returns a sender for target, which may be nil if there's no replica.
func NewSender(target *config.Target, s *store.Store, events *telemetry.Recorder) *Sender {
	client := &http.Client{
		Timeout: 20 * time.Second,
		// Following a redirect would let the replica aim requests at this server's own network.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Sender{target, s, events, client, make(chan struct{}, 1)}
}

// Changed sends a snapshot soon.
func (s *Sender) Changed() {
	select {
	case s.changed <- struct{}{}:
	default: // one is already due
	}
}

// Run sends a snapshot at the start, on every change and once a minute, until ctx ends.
func (s *Sender) Run(ctx context.Context) {
	if s.target == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := s.Send(ctx); err != nil && ctx.Err() == nil {
			s.events.Record(ctx, telemetry.SnapshotFailed, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.changed:
		}
	}
}

// Send sends one snapshot and stores the replica's sessions from its answer.
func (s *Sender) Send(ctx context.Context) error {
	// Issued is read first: a change made after it is always in a later snapshot.
	issued := time.Now().UnixMilli()
	state, err := s.store.State(ctx)
	if err != nil {
		return err
	}
	if state.Empty() {
		return nil // sending it would empty the replica
	}
	payload, err := json.Marshal(message{s.target.Issuer, issued, state})
	if err != nil {
		return err
	}
	signature, err := s.target.Key.Sign(purpose, payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.target.URL, bytes.NewReader(append(signature, payload...)))
	if err != nil {
		return err
	}
	response, err := s.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close() //nolint:errcheck // nothing is written
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("replica answered %d", response.StatusCode)
	}
	var sessions []store.Session
	if err := json.Unmarshal(body, &sessions); err != nil {
		return fmt.Errorf("replica's sessions: %w", err)
	}
	return s.store.Delivered(ctx, state, issued, plausible(sessions, state.Accounts))
}

// plausible drops sessions the replica can't really have.
func plausible(sessions []store.Session, known []accounts.Account) []store.Session {
	return slices.DeleteFunc(sessions[:min(len(sessions), maxSessions)], func(one store.Session) bool {
		return !slices.ContainsFunc(known, func(a accounts.Account) bool { return a.ID == one.Person }) || one.ID == "" || len(one.ID)+len(one.Agent) > maxField ||
			one.Created <= 0 || one.Created > time.Now().Add(time.Hour).UnixMilli()
	})
}

// Receiver is the replica's side: an HTTP handler for what Send posts.
type Receiver struct {
	Issuer string
	Key    *hybrid.PublicKey
	Store  *store.Store
	Events *telemetry.Recorder
}

// ServeHTTP applies a snapshot and answers with this server's sessions.
func (h *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSize))
	if err == nil {
		err = h.apply(ctx, body)
	}
	if err != nil {
		h.Events.Record(ctx, telemetry.SnapshotRefused, "error", err)
		http.Error(w, "snapshot refused", http.StatusForbidden)
		return
	}
	sessions, err := h.Store.Sessions(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "reading sessions", "error", err)
		http.Error(w, "can't read sessions", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(sessions[:min(len(sessions), maxSessions)]); err != nil {
		slog.WarnContext(ctx, "answering a snapshot", "error", err)
	}
}

// apply checks who signed the snapshot, for whom and when, then stores it.
func (h *Receiver) apply(ctx context.Context, body []byte) error {
	if len(body) < hybrid.SignatureSize {
		return hybrid.ErrSignature
	}
	signature, payload := body[:hybrid.SignatureSize], body[hybrid.SignatureSize:]
	if err := h.Key.Verify(purpose, payload, signature); err != nil {
		return err
	}
	var m message
	if err := json.Unmarshal(payload, &m); err != nil {
		return err
	}
	if m.Audience != h.Issuer {
		return errors.New("snapshot is for another server")
	}
	if age := time.Since(time.UnixMilli(m.Issued)); age.Abs() > skew {
		return fmt.Errorf("snapshot is %s old", age.Round(time.Second))
	}
	if m.State.Empty() {
		return errors.New("snapshot has no accounts")
	}
	return h.Store.Apply(ctx, m.State, m.Issued)
}
