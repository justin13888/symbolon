// Package telemetry logs security events and serves them as Prometheus metrics.
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sync"
)

// Event is something an operator may want an alert on.
type Event string

// Every event the server reports.
const (
	SignedIn        Event = "signed_in"
	SignInFailed    Event = "sign_in_failed"
	AppOpened       Event = "app_opened"
	AppRefused      Event = "app_refused"
	CodeReplayed    Event = "code_replayed"
	RefreshReused   Event = "refresh_reused"
	PasskeyAdded    Event = "passkey_added"
	PasskeyRemoved  Event = "passkey_removed"
	SessionEnded    Event = "session_ended"
	PersonBlocked   Event = "person_blocked"
	PersonUnblocked Event = "person_unblocked"
	AccountSaved    Event = "account_saved"
	AccountRemoved  Event = "account_removed"
	MachineRefused  Event = "machine_refused"
	LineUsed        Event = "line_used"
	LineRefused     Event = "line_refused"
	LineMalformed   Event = "line_malformed"
	SnapshotRefused Event = "snapshot_refused"
	SnapshotFailed  Event = "snapshot_failed"
	StaleReplica    Event = "stale_replica"
	InternalError   Event = "internal_error"
)

// events are listed at zero from the start, so an alert sees the first one as an increase.
var events = []Event{
	SignedIn, SignInFailed, AppOpened, AppRefused, CodeReplayed, RefreshReused, PasskeyAdded, PasskeyRemoved, SessionEnded,
	PersonBlocked, PersonUnblocked, AccountSaved, AccountRemoved, MachineRefused, LineUsed, LineRefused, LineMalformed, SnapshotRefused, SnapshotFailed, StaleReplica, InternalError,
}

// Recorder counts events. The zero value is ready to use.
type Recorder struct {
	mu     sync.Mutex
	counts map[Event]int
}

// Record logs the event with its details and the client's address, and counts it. Accounts are named by ID only.
func (r *Recorder) Record(ctx context.Context, event Event, details ...any) {
	if client, ok := ctx.Value(clientKey{}).(string); ok {
		details = append(details, "client", client)
	}
	slog.InfoContext(ctx, string(event), append([]any{"event", event}, details...)...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts == nil {
		r.counts = map[Event]int{}
	}
	r.counts[event]++
}

// Write writes the counts, then the gauges, in Prometheus's text format.
func (r *Recorder) Write(w io.Writer, gauges map[string]float64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := "# TYPE symbolon_events_total counter\n"
	for _, event := range events {
		out += fmt.Sprintf("symbolon_events_total{event=%q} %d\n", event, r.counts[event])
	}
	for _, name := range slices.Sorted(maps.Keys(gauges)) {
		out += fmt.Sprintf("%s %v\n", name, gauges[name])
	}
	_, err := io.WriteString(w, out)
	return err
}
