// Package snapshot copies passkeys and blocks one way, from the portal's server to its replica. The sender signs each
// snapshot, so whoever controls the replica or the path between can't change one. The replica proves itself on each
// connection first, so nobody else gets one.
package snapshot

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sync"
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
	// maxField bounds each text in a session, and how many apps it names.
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

	mu        sync.Mutex
	attempted int64
	result    Result
}

// Result is how sending a snapshot went, so that a monitor can tell a server that can't be reached from one that's wrong.
type Result string

// The results of sending a snapshot.
const (
	// Delivered means the replica took it.
	Delivered Result = "delivered"
	// Unreachable means no link, or one that broke: a server, firewall or network is down.
	Unreachable Result = "unreachable"
	// Unproven means that what answered doesn't hold the replica's key.
	Unproven Result = "unproven"
	// Refused means the replica proved itself but didn't take the snapshot. Its log says why.
	Refused Result = "refused"
	// Empty means nothing was sent, since this server has no accounts. Its database may be new by mistake.
	Empty Result = "empty"
	// Failed is anything else, such as this server's database or an answer without sense.
	Failed Result = "failed"
)

// Results lists every result.
var Results = []Result{Delivered, Unreachable, Unproven, Refused, Empty, Failed}

// errUnreachable marks the network's errors, errUnproven those of whoever answers, and errRefused the replica's once it's
// proven. errEmpty is no fault.
var (
	errEmpty       = errors.New("no accounts")
	errUnreachable = errors.New("no working link")
	errUnproven    = errors.New("replica's proof")
	errRefused     = errors.New("refused")
)

// resultOf sorts an error of send.
func resultOf(err error) Result {
	switch {
	case err == nil:
		return Delivered
	case errors.Is(err, errUnreachable):
		return Unreachable
	case errors.Is(err, errUnproven):
		return Unproven
	case errors.Is(err, errRefused):
		return Refused
	case errors.Is(err, errEmpty):
		return Empty
	}
	return Failed
}

// Last returns when this process last tried to send a snapshot, in Unix milliseconds, and how that went.
func (s *Sender) Last() (attempted int64, result Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempted, s.result
}

// NewSender returns a sender for target, which may be nil if there's no replica.
func NewSender(target *config.Target, s *store.Store, events *telemetry.Recorder) *Sender {
	return &Sender{target: target, store: s, events: events, changed: make(chan struct{}, 1)}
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
	err := s.send(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempted, s.result = time.Now().UnixMilli(), resultOf(err)
	if errors.Is(err, errEmpty) {
		return nil
	}
	return err
}

// send is Send without the record of how it went.
func (s *Sender) send(ctx context.Context) error {
	// Issued is read first: a change made after it is always in a later snapshot.
	issued := time.Now().UnixMilli()
	state, err := s.store.State(ctx)
	if err != nil {
		return err
	}
	if state.Empty() {
		return errEmpty // sending it would empty the replica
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
	body, held, err := link.exchange(ctx, http.MethodPost, proof, append(signature, payload...))
	if err != nil {
		return err
	}
	var sessions []store.Session
	if err := json.Unmarshal(body, &sessions); err != nil {
		return fmt.Errorf("replica's sessions: %w", err)
	}
	// A replica of an older version doesn't say what it holds. It took the copy, so assume it holds that.
	return s.store.Delivered(ctx, state, issued, cmp.Or(held, state.Hash()), plausible(sessions, state.Accounts))
}

// Status is what the portal tells people about the replica.
type Status struct {
	// Reachable means that the replica answered the last try, and proved who it is.
	Reachable bool
	// InStep means that it has every change, as of its last answer.
	InStep bool
	// Checked is when this process last tried, in Unix milliseconds, or 0.
	Checked int64
}

// fresh is how old the last try may be before Status asks for another.
const fresh = 10 * time.Second

// Status returns how the replica is, and tries again soon if that's not known from just now. However many ask, only one
// try is under way at a time.
func (s *Sender) Status(ctx context.Context) (Status, error) {
	attempted, result := s.Last()
	if time.Since(time.UnixMilli(attempted)) > fresh {
		s.Changed()
	}
	inStep, err := s.store.InStep(ctx)
	return Status{result == Delivered || result == Refused, inStep, attempted}, err
}

// passkeyHash matches a store.PasskeyHash, or nothing, which is what older versions send. A replica can't make people read
// text of its own there.
var passkeyHash = regexp.MustCompile(`^([0-9a-f]{16})?$`)

// plausible drops sessions the replica can't really have.
func plausible(sessions []store.Session, known []accounts.Account) []store.Session {
	return slices.DeleteFunc(sessions[:min(len(sessions), maxSessions)], func(one store.Session) bool {
		return !slices.ContainsFunc(known, func(a accounts.Account) bool { return a.ID == one.Person }) || one.ID == "" || len(one.ID)+len(one.Agent) > maxField ||
			!passkeyHash.MatchString(one.Passkey) || len(one.Apps) > maxField || slices.ContainsFunc(one.Apps, func(app string) bool { return !accounts.Identifier.MatchString(app) }) ||
			one.Created <= 0 || max(one.Created, one.Used) > time.Now().Add(time.Hour).UnixMilli()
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

// receive applies a snapshot and answers with this server's sessions, and the hash of what it now holds.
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
	var state store.State
	if err == nil {
		state, err = h.Store.State(ctx)
	}
	if err != nil {
		slog.ErrorContext(ctx, "reading what to answer", "error", err)
		http.Error(w, "can't read the database", http.StatusInternalServerError)
		return
	}
	w.Header().Set(hashHeader, state.Hash())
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
