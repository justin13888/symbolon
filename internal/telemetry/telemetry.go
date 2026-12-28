// Package telemetry logs security events and serves them as Prometheus metrics.
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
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
	ProofReplayed   Event = "proof_replayed"
	PasskeyAdded    Event = "passkey_added"
	PasskeyRemoved  Event = "passkey_removed"
	SessionEnded    Event = "session_ended"
	DeviceJoined    Event = "device_joined"
	LogoutTaken     Event = "logout_taken"
	LogoutMissed    Event = "logout_missed"
	PersonBlocked   Event = "person_blocked"
	PersonUnblocked Event = "person_unblocked"
	AccountSaved    Event = "account_saved"
	AccountRemoved  Event = "account_removed"
	MachineRefused  Event = "machine_refused"
	MachineUnknown  Event = "machine_unknown"
	LineUsed        Event = "line_used"
	LineRefused     Event = "line_refused"
	LineMalformed   Event = "line_malformed"
	ChangeAsked     Event = "change_asked"
	ApproverRefused Event = "approver_refused"
	PeerRefused     Event = "peer_refused"
	PeerFailed      Event = "peer_failed"
	PeerOutdated    Event = "peer_outdated"
	InternalError   Event = "internal_error"
)

// events are listed at zero from the start, so an alert sees the first one as an increase.
var events = []Event{
	SignedIn, SignInFailed, AppOpened, AppRefused, CodeReplayed, RefreshReused, ProofReplayed, PasskeyAdded, PasskeyRemoved, SessionEnded, DeviceJoined, LogoutTaken, LogoutMissed,
	PersonBlocked, PersonUnblocked, AccountSaved, AccountRemoved, MachineRefused, MachineUnknown, LineUsed, LineRefused, LineMalformed, ChangeAsked, ApproverRefused, PeerRefused, PeerFailed, PeerOutdated, InternalError,
}

// Recorder counts events, and how often each way of doing something was used. The zero value is ready to use.
type Recorder struct {
	mu     sync.Mutex
	counts map[Event]int
	uses   map[string]float64
}

// Series names a metric with its labels, given in pairs.
func Series(name string, labels ...string) string {
	pairs := make([]string, 0, len(labels)/2)
	for i := 0; i < len(labels); i += 2 {
		pairs = append(pairs, fmt.Sprintf("%s=%q", labels[i], labels[i+1]))
	}
	return name + "{" + strings.Join(pairs, ",") + "}"
}

// Declare lists series at zero. Only these can be counted, so nothing that someone sends can ever become a label.
func (r *Recorder) Declare(series ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.uses == nil {
		r.uses = map[string]float64{}
	}
	for _, one := range series {
		r.uses[one] = 0
	}
}

// Use counts one use of a declared series.
func (r *Recorder) Use(series string) {
	r.change(series, func(count float64) float64 { return count + 1 })
}

// Now sets a declared series to the time.
func (r *Recorder) Now(series string) {
	r.change(series, func(float64) float64 { return float64(time.Now().Unix()) })
}

// change changes a declared series.
func (r *Recorder) change(series string, to func(float64) float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, declared := r.uses[series]; !declared {
		slog.Error("a metric that nobody declared", "series", series)
		return
	}
	r.uses[series] = to(r.uses[series])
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
	for _, all := range []map[string]float64{r.uses, gauges} {
		for _, name := range slices.Sorted(maps.Keys(all)) {
			out += fmt.Sprintf("%s %v\n", name, all[name])
		}
	}
	_, err := io.WriteString(w, out)
	return err
}
