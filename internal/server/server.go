// Package server puts the parts together and runs them.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/snapshot"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/web"
)

// Version is what this build is called. The linker sets it.
var Version = "dev"

// drain is how long to keep answering after being told to stop, while the new version takes over.
const drain = 5 * time.Second

// Server is one configured server.
type Server struct {
	// Public is for browsers and apps. Internal is for the operator.
	Public, Internal http.Handler
	// Sync is for the portal's snapshots, on a replica only.
	Sync *http.Server

	config *config.Config
	store  *store.Store
	sender *snapshot.Sender
	events *telemetry.Recorder
}

// New opens the database and prepares the handlers.
func New(ctx context.Context, c *config.Config) (*Server, error) {
	db, err := store.Open(ctx, c.Database)
	if err != nil {
		return nil, err
	}
	s := &Server{config: c, store: db, events: &telemetry.Recorder{}}
	if err := s.prepare(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

// prepare builds the handlers.
func (s *Server) prepare() error {
	var target *config.Target
	if s.config.Portal != nil {
		target = s.config.Portal.Target
	}
	s.sender = snapshot.NewSender(target, s.store, s.events)
	passkeys, err := passkey.New(s.config, s.store, s.events)
	if err != nil {
		return err
	}
	apps, err := provider.New(s.config, s.store, s.events)
	if err != nil {
		return err
	}
	pages := &web.Server{Config: s.config, Store: s.store, Passkeys: passkeys, Provider: apps, Sender: s.sender, Events: s.events}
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
	mux.HandleFunc("GET /metrics", s.metrics)
	if s.config.Replica != nil {
		receiver := &snapshot.Receiver{Issuer: s.config.Issuer, Config: s.config.Replica, Store: s.store, Events: s.events}
		if s.Sync, err = receiver.Server(); err != nil {
			return err
		}
		s.Sync.Handler = telemetry.Clients(nil, s.Sync.Handler)
	}
	s.Internal = mux
	return nil
}

// metrics serves the event counts, what runs here, and the times that show whether snapshots arrive.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	state, err := s.store.StateNow(ctx)
	if err == nil {
		var changed, delivered, applied int64
		changed, delivered, applied, err = s.store.Times(ctx)
		gauges := map[string]float64{
			fmt.Sprintf("symbolon_state_info{hash=%q}", state.Hash()):     1,
			fmt.Sprintf("symbolon_build_info{version=%q}", Version):       1,
			fmt.Sprintf("symbolon_config_info{sha256=%q}", s.config.Hash): 1,
			"symbolon_state_changed_timestamp_seconds":                    float64(changed) / 1000,
			"symbolon_state_delivered_timestamp_seconds":                  float64(delivered) / 1000,
			"symbolon_state_applied_timestamp_seconds":                    float64(applied) / 1000,
		}
		for _, a := range state.Accounts {
			var last time.Time // a machine works until its last secret ends
			for _, secret := range a.Secrets {
				last = later(last, secret.Expires)
			}
			if a.Machine {
				gauges[fmt.Sprintf("symbolon_machine_secret_expires_timestamp_seconds{account=%q}", a.ID)] = float64(max(last.Unix(), 0))
			}
		}
		for algorithm, count := range passkey.Count(state.Passkeys) {
			gauges[telemetry.Series("symbolon_passkeys", "alg", algorithm)] = float64(count)
		}
		for _, key := range s.config.SigningKeys {
			gauges[telemetry.Series("symbolon_signing_key_info", "kid", key.ID, "alg", string(key.Algorithm))] = 1
		}
		if s.config.Portal != nil && s.config.Portal.Target != nil {
			attempted, last := s.sender.Last()
			gauges["symbolon_delivery_attempt_timestamp_seconds"] = float64(attempted) / 1000
			for _, result := range snapshot.Results {
				gauges[fmt.Sprintf("symbolon_delivery_result{result=%q}", result)] = 0
			}
			if last != "" {
				gauges[fmt.Sprintf("symbolon_delivery_result{result=%q}", last)] = 1
			}
		}
		if err == nil {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			err = s.events.Write(w, gauges)
		}
	}
	if err != nil {
		slog.ErrorContext(ctx, "metrics", "error", err)
		http.Error(w, "can't read the database", http.StatusInternalServerError)
	}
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
	work, stop := context.WithCancel(context.WithoutCancel(ctx))
	var wait sync.WaitGroup
	wait.Go(func() { s.sender.Run(work) })
	wait.Go(func() { s.purge(work) })

	servers := []*http.Server{
		{Addr: s.config.Listen, Handler: s.Public},
		{Addr: s.config.InternalListen, Handler: s.Internal},
	}
	if s.Sync != nil {
		servers = append(servers, s.Sync)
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
	return errors.Join(result, s.store.Close())
}

// purge deletes what has expired, every minute.
func (s *Server) purge(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.store.Purge(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "purging", "error", err)
			}
		}
	}
}
