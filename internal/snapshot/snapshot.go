// Package snapshot copies passkeys and blocks one way, from the portal's server to its replica. The sender signs each
// snapshot, so whoever controls the replica or the path between can't change one. The replica proves itself on each
// connection first, so nobody else gets one.
package snapshot

import (
	"context"
	"encoding/base64"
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
	changed chan struct{}
}

// NewSender returns a sender for target, which may be nil if there's no replica.
func NewSender(target *config.Target, s *store.Store, events *telemetry.Recorder) *Sender {
	return &Sender{target, s, events, make(chan struct{}, 1)}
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

// Send sends one snapshot, once the replica has proven itself, and stores the replica's sessions from its answer.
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
	ctx, cancel := context.WithTimeout(ctx, linkTimeout)
	defer cancel()
	link, err := dial(ctx, s.target.Address, s.target.ReplicaKey)
	if err != nil {
		return err
	}
	defer link.conn.Close() //nolint:errcheck // the answer is complete, or already an error
	proof, err := s.target.Key.Sign(portalPurpose, link.bound)
	if err != nil {
		return err
	}
	body, err := link.exchange(ctx, http.MethodPost, proof, append(signature, payload...))
	if err != nil {
		return err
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

// Receiver is the replica's side.
type Receiver struct {
	Issuer string
	Config *config.Replica
	Store  *store.Store
	Events *telemetry.Recorder
}

// Server returns the server that Send talks to, with its TLS ready.
func (h *Receiver) Server() (*http.Server, error) {
	secure, err := listenConfig()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /snapshot", h.prove)
	mux.HandleFunc("POST /snapshot", h.receive)
	var plain http.Protocols // HTTP/2 would let one connection send many requests at once
	plain.SetHTTP1(true)
	return &http.Server{Protocols: &plain, Addr: h.Config.Listen, Handler: mux, TLSConfig: secure, ReadHeaderTimeout: linkTimeout}, err
}

// prove signs the connection, so that the portal knows who is at this end.
func (h *Receiver) prove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	bound, err := binding(*r.TLS)
	if err == nil {
		var proof []byte
		if proof, err = h.Config.Key.Sign(replicaPurpose, bound); err == nil {
			_, err = w.Write(proof) //nolint:gosec // a signature, never a page
		}
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "proving this server", "error", err)
		http.Error(w, "can't prove this server", http.StatusInternalServerError)
	}
}

// receive applies a snapshot and answers with this server's sessions.
func (h *Receiver) receive(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	err := h.checkPortal(r)
	if err == nil {
		var body []byte
		if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxSize)); err == nil {
			err = h.apply(ctx, body)
		}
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

// checkPortal fails unless the portal is at the other end, so that a stranger can't make this server hold its requests.
func (h *Receiver) checkPortal(r *http.Request) error {
	bound, err := binding(*r.TLS)
	if err != nil {
		return err
	}
	proof, err := base64.StdEncoding.DecodeString(r.Header.Get(proofHeader))
	if err != nil {
		return err
	}
	return h.Config.PortalKey.Verify(portalPurpose, bound, proof)
}

// apply checks who signed the snapshot, for whom and when, then stores it.
func (h *Receiver) apply(ctx context.Context, body []byte) error {
	if len(body) < hybrid.SignatureSize {
		return hybrid.ErrSignature
	}
	signature, payload := body[:hybrid.SignatureSize], body[hybrid.SignatureSize:]
	if err := h.Config.PortalKey.Verify(purpose, payload, signature); err != nil {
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
