package provider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/store"
)

// revocation is where an app gives up its access (RFC 7009).
const revocation = "/oauth/revoke"

// introspectPerson says what a person's access token is worth to app, or returns ErrNotFound.
func (p *Provider) introspectPerson(ctx context.Context, token, app string) (about Introspection, err error) {
	g, err := p.storage.store.ByToken(ctx, token)
	if err != nil {
		return about, err
	}
	client := p.storage.config.App(g.App)
	person, err := p.storage.store.Account(ctx, g.Person)
	if err != nil {
		return about, err
	}
	// Access to the one app doesn't give access to the other.
	if client == nil || !slices.Contains(client.Audience, app) || !person.CanUse(client.ID) || !person.CanUse(app) {
		return about, store.ErrNotFound
	}
	about = Introspection{
		Active: true, App: app, Issuer: p.storage.config.Issuer, Subject: person.ID, Username: person.Username,
		Groups: person.Apps[app], Expires: g.Expires / 1000, Client: client.ID, Scope: strings.Join(g.Scopes, " "),
	}
	if g.Key != "" {
		about.Type, about.Bound = "DPoP", &Bound{g.Key}
	}
	if slices.Contains(g.Scopes, oidc.ScopeProfile) {
		about.Name, about.Attributes = person.Name, person.Attributes
	}
	if slices.Contains(g.Scopes, oidc.ScopeEmail) {
		about.Email = person.Email
	}
	return about, nil
}

// revoke ends what a person's access or refresh token belongs to, if it's this app's. As RFC 7009 asks, the answer is the
// same for a token that's worth nothing. A machine's token only lasts minutes, so it's left to end.
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	ctx, db := r.Context(), p.storage.store
	if err := readForm(r); err != nil {
		p.refuse(w, r, err)
		return
	}
	app, err := p.authenticate(r)
	if err != nil {
		p.refuse(w, r, err)
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	g, err := db.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		var access *store.Access
		if access, err = db.ByToken(ctx, token); err == nil {
			g = access.Grant
		}
	}
	if err == nil && g.App == app.ID {
		err = db.EndGrant(ctx, g.ID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		p.refuse(w, r, oidc.ErrServerError().WithParent(err))
	}
}
