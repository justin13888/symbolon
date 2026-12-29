package provider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// revocation is where an app gives up its access (RFC 7009).
const revocation = "/oauth/revoke"

// introspectPerson says what a person's access token is worth to app, or returns ErrNotFound.
func (p *Provider) introspectPerson(ctx context.Context, token, app string) (about Introspection, err error) {
	g, err := p.store.ByToken(ctx, token)
	if err != nil {
		return about, err
	}
	client := p.config.App(g.App)
	person, err := p.store.Account(ctx, g.Person)
	if err != nil {
		return about, err
	}
	if client == nil {
		return about, store.ErrNotFound
	}
	told := tells(person, client, app, g.Scopes)
	if told == nil {
		return about, store.ErrNotFound
	}
	noteGrant(ctx, g.Grant)
	p.events.Trace(ctx, telemetry.TokenUsed, "by", app)
	about = Introspection{
		Active: true, App: app, Issuer: p.config.Issuer, Told: *told, Expires: g.Expires / 1000, Client: client.ID, Scope: strings.Join(g.Scopes, " "),
	}
	if g.Key != "" {
		about.Type, about.Bound = "DPoP", &Bound{g.Key}
	}
	return about, nil
}

// tells returns what app learns about someone from a token of client's with these scopes, or nil if it may not ask.
func tells(person *accounts.Account, client *config.App, app string, scopes []string) *Told {
	// Access to the one app doesn't give access to the other.
	if !slices.Contains(client.Audience, app) || !person.CanUse(client.ID) || !person.CanUse(app) {
		return nil
	}
	told := &Told{Subject: person.ID, Username: person.Username, Groups: person.Apps[app]}
	if slices.Contains(scopes, scopeProfile) {
		told.Name, told.Attributes = person.Name, person.Attributes
	}
	if slices.Contains(scopes, scopeEmail) {
		told.Email = person.Email
	}
	return told
}

// revoke ends what a person's access or refresh token belongs to, if it's this app's. As RFC 7009 asks, the answer is the
// same for a token that's worth nothing. A machine ends its own tokens, which end nothing else.
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	ctx, db := r.Context(), p.store
	if err := readForm(r); err != nil {
		p.refuse(w, r, err)
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	app, err := p.authenticate(r)
	if err != nil {
		by, bad := p.machine(r)
		if bad == nil && by.why == "" && by.assertion != nil {
			var why reason
			if used := p.useOnce(ctx, by.assertion.ID, by.assertion.Expires, by.assertion.Used); errors.As(used, &why) {
				by.why = string(why)
			} else {
				bad = used
			}
		}
		switch {
		case IsFault(bad):
			p.refuse(w, r, bad)
		case bad != nil || by.ID == "":
			p.refuse(w, r, err)
		case by.why != "":
			p.refuseMachine(w, r, by)
		default:
			if err := db.EndMachineToken(ctx, token, by.ID); err == nil {
				p.events.Trace(ctx, telemetry.TokenRevoked, "person", by.ID, by.kind, by.name)
			} else if !errors.Is(err, store.ErrNotFound) {
				p.refuse(w, r, failure(err))
			}
		}
		return
	}
	g, err := db.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		var access *store.Access
		if access, err = db.ByToken(ctx, token); err == nil {
			g = access.Grant
		}
	}
	if err == nil && g.App == app.ID {
		if err = db.EndGrant(ctx, g.ID); err == nil {
			noteGrant(ctx, g)
			p.events.Trace(ctx, telemetry.TokenRevoked)
		}
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		p.refuse(w, r, failure(err))
	}
}
