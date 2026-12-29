package provider

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// noteGrant notes for the trail what an app's code or token belongs to, and that the app does what follows, or whoever has it.
func noteGrant(ctx context.Context, g *store.Grant) {
	telemetry.Note(ctx, "person", g.Person, "by", g.App, "app", g.App, "sid", store.SID(g.Session, g.App), "session", g.Session, "device", g.Device, "passkey", g.Passkey)
}

// person returns who a grant is for, unless their access has since been taken away.
func (p *Provider) person(ctx context.Context, g *store.Grant) (*accounts.Account, error) {
	person, err := p.store.Account(ctx, g.Person)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, p.fault(ctx, err)
	}
	if err != nil || p.config.App(g.App) == nil || !person.CanUse(g.App) {
		return nil, refusal(accessDenied, "no access to this app")
	}
	return person, nil
}

// fault logs an error that's this server's, and returns one that says no more than that. Other errors stay as they are: what isn't
// there, or a client that left.
func (p *Provider) fault(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUsed) {
		return err
	}
	slog.ErrorContext(ctx, "answering an app", "error", err)
	return errFault
}

// ended is fault for what can also fail because the grant has ended since.
func (p *Provider) ended(ctx context.Context, err error) error {
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUsed) {
		return refusal(invalidGrant, "")
	}
	return p.fault(ctx, err)
}

// request returns a request, if this browser brought it.
func (p *Provider) request(ctx context.Context, id string) (*Request, error) {
	raw, grant, err := p.store.Request(ctx, Browser(ctx), id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, refusal(invalidRequest, "this sign-in has expired, or began in another browser")
	}
	if err != nil {
		return nil, p.fault(ctx, err)
	}
	return parse(id, raw, grant)
}

// parse rebuilds a request from what the store kept.
func parse(id, raw string, grant *store.Grant) (*Request, error) {
	r := &Request{ID: id, grant: grant}
	return r, json.Unmarshal([]byte(raw), r)
}

// byCode uses the app's code up, whatever comes next, and returns the request it answers.
func (p *Provider) byCode(ctx context.Context, code string, app *config.App) (*Request, error) {
	id, raw, grant, err := p.store.Redeem(ctx, code, app.ID)
	if errors.Is(err, store.ErrUsed) {
		noteGrant(ctx, grant)
		p.events.Record(ctx, telemetry.CodeReplayed)
	}
	if err != nil {
		return nil, p.ended(ctx, err)
	}
	noteGrant(ctx, grant)
	person, err := p.person(ctx, grant)
	if err != nil {
		return nil, err
	}
	request, err := parse(id, raw, grant)
	request.person = person
	return request, err
}

// expiry is when an access token given out now ends: no later than its grant.
func expiry(g *store.Grant) time.Time {
	expires := time.Now().Add(tokenLifetime)
	if end := time.UnixMilli(g.Expires); end.Before(expires) {
		return end
	}
	return expires
}

// reused ends what a refresh token that was already used gave out: either the app or someone who copied it has the next
// one, and nothing tells them apart. RFC 9700 section 4.14.2 asks for this.
func (p *Provider) reused(ctx context.Context, token string, app *config.App) error {
	g, err := p.store.EndReused(ctx, token, app.ID)
	if err == nil {
		noteGrant(ctx, g)
		p.events.Record(ctx, telemetry.RefreshReused, "person", g.Person, "app", app.ID)
		return refusal(invalidGrant, "")
	}
	return p.ended(ctx, err)
}

// byRefresh returns what a refresh token grants the app, if its person still has access.
func (p *Provider) byRefresh(ctx context.Context, token string, app *config.App) (*store.Grant, *accounts.Account, error) {
	g, err := p.store.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, p.reused(ctx, token, app)
	}
	if err != nil {
		return nil, nil, p.fault(ctx, err)
	}
	if g.App != app.ID {
		return nil, nil, refusal(invalidGrant, "")
	}
	noteGrant(ctx, g)
	person, err := p.person(ctx, g)
	return g, person, err
}
