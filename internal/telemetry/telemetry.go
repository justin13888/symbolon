// Package telemetry logs security events, serves them as Prometheus metrics, and passes them on to the audit trail.
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/justin13888/symbolon/internal/trail"
)

// Event is something an operator may want an alert on.
type Event string

// Every event the server reports.
const (
	SignedIn         Event = "signed_in"
	SignInFailed     Event = "sign_in_failed"
	AppOpened        Event = "app_opened"
	AppRefused       Event = "app_refused"
	CodeReplayed     Event = "code_replayed"
	RefreshReused    Event = "refresh_reused"
	ProofReplayed    Event = "proof_replayed"
	PasskeyAdded     Event = "passkey_added"
	PasskeyRemoved   Event = "passkey_removed"
	SessionEnded     Event = "session_ended"
	DeviceJoined     Event = "device_joined"
	LogoutTaken      Event = "logout_taken"
	LogoutMissed     Event = "logout_missed"
	PersonBlocked    Event = "person_blocked"
	PersonUnblocked  Event = "person_unblocked"
	AccountSaved     Event = "account_saved"
	AccountRemoved   Event = "account_removed"
	MachineRefused   Event = "machine_refused"
	MachineUnknown   Event = "machine_unknown"
	LineUsed         Event = "line_used"
	LineRefused      Event = "line_refused"
	LineMalformed    Event = "line_malformed"
	ChangeAsked      Event = "change_asked"
	ApproverRefused  Event = "approver_refused"
	PeerRefused      Event = "peer_refused"
	PeerFailed       Event = "peer_failed"
	PeerOutdated     Event = "peer_outdated"
	PeerSilent       Event = "peer_silent"
	PeerTrailFull    Event = "peer_trail_full"
	PeerTrailChanged Event = "peer_trail_changed"
	InternalError    Event = "internal_error"
	TrailFull        Event = trail.Full
	TrailFailed      Event = "trail_failed"
)

// What's in the trail only. Most of it is no reason for an alert, and some happens all the time.
const (
	PasskeyAsked      Event = "passkey_asked"
	SignInCanceled    Event = "sign_in_canceled"
	PortalUsed        Event = "portal_used"
	PortalRefused     Event = "portal_refused"
	TokenIssued       Event = "token_issued"
	TokenRenewed      Event = "token_renewed"
	TokenUsed         Event = "token_used"
	TokenRevoked      Event = "token_revoked"
	AppRequestRefused Event = "app_request_refused"
	PasskeyRenamed    Event = "passkey_renamed"
	DeviceRenamed     Event = "device_renamed"
	ChangeCanceled    Event = "change_canceled"
	ServerStarted     Event = "server_started"
	ServerStopped     Event = "server_stopped"
)

// events are listed at zero from the start, so an alert sees the first one as an increase.
var events = []Event{
	SignedIn, SignInFailed, AppOpened, AppRefused, CodeReplayed, RefreshReused, ProofReplayed, PasskeyAdded, PasskeyRemoved, SessionEnded, DeviceJoined, LogoutTaken, LogoutMissed,
	PersonBlocked, PersonUnblocked, AccountSaved, AccountRemoved, MachineRefused, MachineUnknown, LineUsed, LineRefused, LineMalformed, ChangeAsked, ApproverRefused, PeerRefused, PeerFailed, PeerOutdated, PeerSilent, PeerTrailFull, PeerTrailChanged, InternalError, TrailFull, TrailFailed,
}

// Recorder counts events, and how often each way of doing something was used. The zero value is ready to use.
type Recorder struct {
	// Trail takes every event, unless it's nil.
	Trail *trail.Log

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
	r.Trace(ctx, event, details...)
	if from, ok := ctx.Value(originKey{}).(*origin); ok {
		details = append(details, "client", from.client)
	}
	slog.InfoContext(ctx, string(event), append([]any{"event", event}, details...)...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts == nil {
		r.counts = map[Event]int{}
	}
	r.counts[event]++
}

// Trace is Record for the trail alone. The entry also has what was noted of the request.
func (r *Recorder) Trace(ctx context.Context, event Event, details ...any) {
	if r.Trail == nil {
		return
	}
	from, ok := ctx.Value(originKey{}).(*origin)
	if !ok {
		from = &origin{}
	}
	from.mu.Lock()
	defer from.mu.Unlock()
	e := entry(append(slices.Clone(from.noted), details...))
	e.ID, e.Event, e.Time, e.Cause = rand.Text(), string(event), time.Now().UTC().Truncate(time.Millisecond), from.first
	e.Client, e.Agent = from.client, cut(from.agent, maxText)
	id := r.Trail.Add(e)
	if from.traced = true; from.first == "" {
		from.first = id
	}
}

const (
	// maxText bounds each text in an entry, in bytes, since strangers send some.
	maxText = 200
	// maxSide does the same for what an account was and is.
	maxSide = 2000
)

// entry makes one of a log line's details. The struct decides what may be in it: the log has more, such as errors.
func entry(details []any) (e trail.Entry) {
	all := map[string]any{}
	for i := 0; i+1 < len(details); i += 2 {
		name := details[i].(string)
		switch value := details[i+1].(type) {
		case bool, int:
			all[name] = value
		case error:
		default:
			most := maxText
			if name == "was" || name == "is" {
				most = maxSide
			}
			all[name] = cut(fmt.Sprint(value), most)
		}
	}
	raw, err := json.Marshal(all)
	if err := errors.Join(err, json.Unmarshal(raw, &e)); err != nil {
		slog.Error("an event that doesn't fit in the trail", "error", err)
	}
	return e
}

// cut shortens a text that's too long.
func cut(text string, most int) string {
	if len(text) > most {
		text = text[:most] + "…"
	}
	return strings.ToValidUTF8(text, "")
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
