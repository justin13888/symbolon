package provider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/store"
)

// revocation is where an app gives up its access (RFC 7009).
const revocation = "/oauth/revoke"

// introspectPerson says what a person's access token is worth to app, or returns ErrNotFound.
func (p *Provider) introspectPerson(ctx context.Context, token, app string) (about Introspection, err error) {
	id, err := p.tokenID(token)
	if err != nil {
		return about, err
	}
	g, err := p.storage.store.ByToken(ctx, id)
	if err != nil {
		return about, err
	}
	expires, err := p.storage.store.TokenExpiry(ctx, id)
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
		Groups: person.Apps[app], Expires: expires / 1000, Client: client.ID, Scope: strings.Join(g.Scopes, " "),
	}
	if slices.Contains(g.Scopes, oidc.ScopeProfile) {
		about.Name, about.Attributes = person.Name, person.Attributes
	}
	if slices.Contains(g.Scopes, oidc.ScopeEmail) {
		about.Email = person.Email
	}
	return about, nil
}

// tokenID returns the ID inside a person's access token, or ErrNotFound if it's something else.
func (p *Provider) tokenID(token string) (string, error) {
	text, err := p.op.Crypto().Decrypt(token)
	id, _, ok := strings.Cut(text, ":")
	if err != nil || !ok {
		return "", store.ErrNotFound
	}
	return id, nil
}

// revoke ends what a person's access or refresh token belongs to, if it's this app's. As RFC 7009 asks, the answer is the
// same for a token that's worth nothing. A machine's token only lasts minutes, so it's left to end.
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	ctx, db := r.Context(), p.storage.store
	id, secret, err := credentials(r)
	if app := p.storage.config.App(id); err == nil && (app == nil || !app.Public || secret != "") {
		err = p.storage.AuthorizeClientIDSecret(ctx, id, secret)
	}
	if err != nil {
		op.RequestError(w, r, oidc.ErrInvalidClient().WithParent(err), nil)
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	g, err := db.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		var access string
		if access, err = p.tokenID(token); err == nil {
			g, err = db.ByToken(ctx, access)
		}
	}
	if err == nil && g.App == id {
		err = db.EndGrant(ctx, g.ID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		op.RequestError(w, r, oidc.ErrServerError().WithParent(err), nil)
	}
}
