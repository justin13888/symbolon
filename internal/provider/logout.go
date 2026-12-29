package provider

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

const (
	// logoutType is what a logout token says it is (OpenID Connect Back-Channel Logout section 2.4).
	logoutType = "logout+jwt"
	// logoutEvent is the claim that no ID token has.
	logoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	// logoutLifetime is how long an app may take one. Each attempt gets its own.
	logoutLifetime = 2 * time.Minute
	// logoutTimeout is how long an app has to answer, in all. The store waits longer than that before it gives out the same again.
	logoutTimeout = 5 * time.Second
	// logoutEvery is how often to look for someone to tell an app about. Another process or an older version may have ended the session.
	logoutEvery = time.Second
)

// outward reaches apps, at addresses from the configuration alone. It follows no redirect, takes no proxy from the environment, and never
// reads an answer's body.
var outward = &http.Client{
	Timeout:       logoutTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
}

// logouts counts what came of telling an app: taken, failed for an attempt, or missed once it's too late for another.
func logouts(app *config.App, result string) string {
	return telemetry.Series("symbolon_logouts_total", "app", app.ID, "result", result)
}

// Announce tells apps that a person's sessions have ended (OpenID Connect Back-Channel Logout), until ctx ends. Each app has its own turn,
// so that one that doesn't answer holds up no other.
func (p *Provider) Announce(ctx context.Context) {
	var all sync.WaitGroup
	for _, app := range p.config.Apps {
		if app.BackchannelLogoutURI == "" {
			continue
		}
		all.Go(func() {
			ticker := time.NewTicker(logoutEvery)
			defer ticker.Stop()
			for ctx.Err() == nil {
				if err := p.announce(ctx, app); err != nil && ctx.Err() == nil {
					slog.ErrorContext(ctx, "telling an app of ended sessions", "app", app.ID, "error", err)
				}
				select {
				case <-ctx.Done():
				case <-ticker.C:
				}
			}
		})
	}
	all.Wait()
}

// announce tells an app all that's due, and gives up on what's too old. An error is this server's.
func (p *Provider) announce(ctx context.Context, app *config.App) error {
	missed, err := p.store.MissedLogouts(ctx, app.ID)
	if err != nil {
		return err
	}
	for _, l := range missed {
		p.events.Use(logouts(app, "missed"))
		p.events.Record(ctx, telemetry.LogoutMissed, about(&l)...)
	}
	for ctx.Err() == nil {
		l, err := p.store.DueLogout(ctx, app.ID)
		if err != nil || l == nil {
			return err
		}
		token, err := p.logoutToken(app, l)
		if err != nil {
			return err
		}
		if err := send(ctx, app.BackchannelLogoutURI, token); err != nil {
			p.events.Use(logouts(app, "failed"))
			if l.Tries == 1 { // the metric counts the rest
				slog.WarnContext(ctx, "an app didn't take a logout token, and gets it again", append(about(l), "error", err)...)
			}
			continue
		}
		if err := p.store.EndLogout(ctx, l); err != nil {
			return err
		}
		p.events.Use(logouts(app, "taken"))
		p.events.Record(ctx, telemetry.LogoutTaken, about(l)...)
	}
	return nil
}

// about is what the log says of one. Without a sid, it's about all of the person's sessions.
func about(l *store.Logout) []any {
	all := []any{"person", l.Person, "app", l.App}
	if l.Session != "" {
		all = append(all, "sid", store.SID(l.Session, l.App))
	}
	return append(all, "by", l.App)
}

// logoutToken says that one session ended, or all of the person's. It has no nonce, which would let it pass for an ID token.
func (p *Provider) logoutToken(app *config.App, l *store.Logout) (string, error) {
	now := time.Now()
	all := map[string]any{
		"iss": p.config.Issuer, "aud": []string{app.ID}, "sub": l.Person, "jti": rand.Text(),
		"iat": now.Unix(), "exp": now.Add(logoutLifetime).Unix(), "events": map[string]any{logoutEvent: map[string]any{}},
	}
	if l.Session != "" {
		all["sid"] = store.SID(l.Session, app.ID)
	}
	return p.sign(app, logoutType, all)
}

// send posts a logout token to an app. Only 200 and 204 mean that the app took it.
func send(ctx context.Context, to, token string) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, to, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := outward.Do(r)
	if err != nil {
		return err
	}
	_ = response.Body.Close() // unread
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the app answered %d", response.StatusCode)
	}
	return nil
}
