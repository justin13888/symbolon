package provider

import (
	"context"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/store"
)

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
