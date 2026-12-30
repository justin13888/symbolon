// Package server puts the parts together and runs them.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/trail"
	"github.com/justin13888/symbolon/internal/web"
)

// Version is what this build is called. The linker sets it.
var Version = "dev"

// drain is how long to keep answering after being told to stop, while the new version takes over.
const drain = 5 * time.Second

// heap is from how much memory on Go collects garbage at once, not at twice what's in use, unless GOMEMLIMIT says otherwise. In use are
// about 10 MiB, and the rest is what requests leave behind.
const heap = 64 << 20

// Server is one configured server.
type Server struct {
	// Public is for browsers and apps. Internal is for the operator.
	Public, Internal http.Handler
	// Link is for the other servers, if there are any.
	Link *http.Server

	config *config.Config
	store  *store.Store
	peers  *peers.Peers
	apps   *provider.Provider
	events *telemetry.Recorder
	// failed is what kept the trail from taking anything the last time, so that the log says each once.
	failed telemetry.Event
}

// New opens the database and prepares the handlers.
func New(ctx context.Context, c *config.Config) (*Server, error) {
	db, err := store.Open(ctx, c.Database)
	if err != nil {
		return nil, err
	}
	s := &Server{config: c, store: db, events: &telemetry.Recorder{Trail: &trail.Log{Server: c.Name()}}}
	if err := errors.Join(db.Trust(ctx, c.LineKey, c.RPID), s.prepare()); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	warnings, err := db.Warnings(ctx)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	for _, warning := range warnings {
		slog.WarnContext(ctx, "weaker than the default", "setting", warning)
	}
	return s, nil
}

// prepare builds the handlers.
func (s *Server) prepare() error {
	s.peers = peers.New(s.config, s.store, s.events)
	s.peers.Version = Version
	passkeys, err := passkey.New(s.config, s.store, s.events)
	if err != nil {
		return err
	}
	s.apps = provider.New(s.config, s.store, s.events)
	pages := &web.Server{Config: s.config, Store: s.store, Passkeys: passkeys, Provider: s.apps, Peers: s.peers, Events: s.events, Version: Version}
	if s.Public, err = pages.Handler(); err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.store.Ping(r.Context()); err != nil {
			slog.ErrorContext(r.Context(), "health", "error", err)
			http.Error(w, "database doesn't answer", http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)
	if s.config.Link != nil {
		if s.Link, err = s.peers.Server(); err != nil {
			return err
		}
		s.Link.Handler = telemetry.Clients(nil, s.Link.Handler)
	}
	s.Internal = mux
	return nil
}

// ready says whether traffic may be switched here, or every reason against it. It's for whoever swaps versions: another server can cause
// a reason, so nothing may take a server out of use for one.
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	var why []string
	wait, err := s.store.Wait(r.Context())
	var links []peers.Status
	if err == nil {
		links, err = s.peers.Status(r.Context())
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "readiness", "error", err)
		why = append(why, "the database doesn't answer. The log says why")
	}
	if wait != "" {
		why = append(why, "this server waits for symbolon approve --baseline")
	}
	for _, p := range links {
		if p.Barred {
			why = append(why, p.Name+" refuses this server. The log there says why")
		}
	}
	if len(why) > 0 {
		http.Error(w, "no: "+strings.Join(why, "\nno: "), http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ready\n") // who asked is gone if it fails
}

// metrics serves the event counts, what runs here, and how every other server is.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	known, held, wait, err := s.store.Facts(ctx)
	var links []peers.Status
	if err == nil {
		links, err = s.peers.Status(ctx)
	}
	var uses map[store.SecretUse]int64
	if err == nil {
		uses, err = s.store.SecretUses(ctx)
	}
	var entries int64
	if err == nil {
		entries, err = s.store.TrailSize(ctx)
	}
	if err == nil {
		gauges := map[string]float64{
			"symbolon_trail_entries":                                      float64(entries),
			"symbolon_trail_entries_limit":                                float64(s.config.Trail.Entries),
			fmt.Sprintf("symbolon_state_info{hash=%q}", known.Hash()):     1,
			fmt.Sprintf("symbolon_build_info{version=%q}", Version):       1,
			fmt.Sprintf("symbolon_config_info{sha256=%q}", s.config.Hash): 1,
			"symbolon_waiting":                                            flag(wait != ""),
			"symbolon_clashes":                                            float64(len(known.State().Clashes)),
			"symbolon_later_lines":                                        float64(len(known.Later)),
			"symbolon_outdated":                                           flag(known.Partial()),
		}
		for _, a := range held.Accounts {
			var last time.Time // a machine works until its last secret for this server ends
			for _, secret := range a.Secrets {
				if !secret.WorksAt(s.config.Name()) {
					continue
				}
				last = later(last, secret.Expires)
				used := float64(uses[store.SecretUse{Account: a.ID, Secret: secret.Hash}]) / 1000
				gauges[telemetry.Series("symbolon_machine_secret_used_timestamp_seconds", "account", a.ID, "secret", secret.Name())] = used
			}
			for _, key := range a.Keys {
				used := float64(uses[store.SecretUse{Account: a.ID, Secret: string(key)}]) / 1000
				gauges[telemetry.Series("symbolon_machine_key_used_timestamp_seconds", "account", a.ID, "key", key.Name())] = used
			}
			if a.Machine && len(a.Keys) == 0 && (!last.IsZero() || len(a.Secrets) == 0) { // others may be for other servers alone, and a key has no end
				gauges[fmt.Sprintf("symbolon_machine_secret_expires_timestamp_seconds{account=%q}", a.ID)] = float64(max(last.Unix(), 0))
			}
		}
		for algorithm, count := range passkey.Count(held.Passkeys) {
			gauges[telemetry.Series("symbolon_passkeys", "alg", algorithm)] = float64(count)
		}
		for _, key := range s.config.SigningKeys {
			gauges[telemetry.Series("symbolon_signing_key_info", "kid", key.ID, "alg", string(key.Algorithm))] = 1
		}
		for _, p := range links {
			_, heard, _ := s.store.Followed(ctx, p.Name) // all of this was read just now, so that can be too
			gauges[telemetry.Series("symbolon_peer_attempt_timestamp_seconds", "peer", p.Name)] = float64(p.Checked) / 1000
			gauges[telemetry.Series("symbolon_peer_info", "peer", p.Name, "version", p.Version)] = 1
			gauges[telemetry.Series("symbolon_peer_in_step", "peer", p.Name)] = flag(p.InStep)
			gauges[telemetry.Series("symbolon_peer_waiting", "peer", p.Name)] = flag(p.Waits)
			gauges[telemetry.Series("symbolon_peer_trail_timestamp_seconds", "peer", p.Name)] = float64(heard) / 1000
			for _, result := range peers.Results {
				gauges[telemetry.Series("symbolon_peer_result", "peer", p.Name, "result", string(result))] = flag(p.Result == result)
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		err = s.events.Write(w, gauges)
	}
	if err != nil {
		slog.ErrorContext(ctx, "metrics", "error", err)
		http.Error(w, "can't read the database", http.StatusInternalServerError)
	}
}

// flag is how a metric says yes or no.
func flag(yes bool) float64 {
	if yes {
		return 1
	}
	return 0
}

// later returns the later of two times.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Run serves until ctx ends, then finishes what's in progress.
func (s *Server) Run(ctx context.Context) error {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(heap)
	}
	work, stop := context.WithCancel(context.WithoutCancel(ctx))
	var wait sync.WaitGroup
	s.peers.First(ctx) // before anyone can sign in who was kept out meanwhile
	wait.Go(func() { s.peers.Run(work) })
	wait.Go(func() { s.purge(work) })
	s.events.Trace(ctx, telemetry.ServerStarted, "version", Version)
	wait.Go(func() { s.record(work) })
	wait.Go(func() { s.apps.Announce(work) })

	servers := []*http.Server{
		{Addr: s.config.Listen, Handler: s.Public},
		{Addr: s.config.InternalListen, Handler: s.Internal},
	}
	if s.Link != nil {
		servers = append(servers, s.Link)
	}
	failed := make(chan error, len(servers))
	for _, server := range servers {
		server.ReadHeaderTimeout, server.ReadTimeout = 5*time.Second, 15*time.Second
		server.WriteTimeout, server.IdleTimeout = 30*time.Second, 2*time.Minute
		server.MaxHeaderBytes = 32 << 10
		listener, err := new(net.ListenConfig).Listen(ctx, "tcp", server.Addr)
		if err != nil {
			failed <- err
			break
		}
		slog.InfoContext(ctx, "listening", "address", server.Addr)
		go func() {
			if server.TLSConfig != nil {
				failed <- server.ServeTLS(listener, "", "")
			} else {
				failed <- server.Serve(listener)
			}
		}()
	}

	var result error
	select {
	case result = <-failed:
	case <-ctx.Done():
		time.Sleep(drain)
	}
	deadline, cancel := context.WithTimeout(work, 10*time.Second)
	defer cancel()
	for _, server := range servers {
		result = errors.Join(result, server.Shutdown(deadline))
	}
	stop()
	wait.Wait()
	s.events.Trace(ctx, telemetry.ServerStopped, "version", Version)
	s.write(context.WithoutCancel(ctx), true)
	return errors.Join(result, s.store.Close())
}

// record writes the trail, every second. No request waits for it, so neither a slow disk nor a full one keeps anyone out by it.
func (s *Server) record(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.write(ctx, false)
		}
	}
}

// write writes what waits for the trail. What fails waits for the next time.
func (s *Server) write(ctx context.Context, last bool) {
	log := s.events.Trail
	noted, err := s.store.Noted(ctx)
	for _, e := range noted {
		log.Add(e)
	}
	entries := log.Take(last)
	if len(entries) > 0 {
		took, failed := s.store.Record(ctx, entries, s.config.Trail.Entries)
		if failed != nil {
			log.Return(entries[took:], !errors.Is(failed, store.ErrTrailFull))
		}
		err = errors.Join(err, failed)
		s.peers.Written()
		if size, failed := s.store.TrailSize(ctx); failed == nil {
			log.Crowded.Store(size > s.config.Trail.Entries/2)
		}
	}
	if ctx.Err() != nil {
		return
	}
	var event telemetry.Event
	switch {
	case errors.Is(err, store.ErrTrailFull):
		event = telemetry.TrailFull
	case err != nil:
		event = telemetry.TrailFailed
	case len(entries) == 0:
		return // which says nothing about the next
	}
	if event != "" && event != s.failed {
		s.events.Record(ctx, event, "error", err)
	}
	s.failed = event
}

// purge deletes what has expired, every minute. What's left of a part of the beta that's off goes at once, and again each minute, since a
// server with it on may share the database during an upgrade.
func (s *Server) purge(ctx context.Context) {
	ticker, inspected := time.NewTicker(time.Minute), time.Time{}
	defer ticker.Stop()
	for {
		if time.Since(inspected) > time.Hour && len(s.config.Peers) > 0 { // who hear of it
			inspected = time.Now()
			if err := s.store.Inspect(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "checking the audit trail", "error", err)
			}
		}
		if err := s.store.ForgetJoins(ctx, !s.config.Beta.DeviceJoin, s.config.Beta.DeviceHeader == ""); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "forgetting what a beta that's off left", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.expire(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "purging", "error", err)
			}
		}
	}
}

// expire is what purge does every minute. If trail.keep is another one now, the other servers must hear that before anything goes by it.
func (s *Server) expire(ctx context.Context) error {
	keep := time.Duration(s.config.Trail.Keep)
	expired := time.Now().Add(-keep)
	settled, err := s.store.Settled(ctx, keep)
	if settled {
		err = s.store.Shorten(ctx, s.config.Name(), expired)
	}
	return errors.Join(err, s.store.Purge(ctx), s.store.Forget(ctx, expired))
}
