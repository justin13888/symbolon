package provider

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// trade gives an app tokens for a code or a refresh token. The app proves itself first, so nobody else can use up either.
func (p *Provider) trade(r *http.Request, grant oidc.GrantType) (*oidc.AccessTokenResponse, error) {
	app, err := p.authenticate(r)
	if err != nil {
		return nil, err
	}
	sent, err := p.readProof(r, "")
	if err != nil {
		return nil, err
	}
	if sent == nil && app.MustProve() {
		return nil, badProof(proofMissing, "this app must send a proof")
	}
	if grant == oidc.GrantTypeCode {
		return p.tradeCode(r, app, sent)
	}
	return p.renew(r, app, sent)
}

// verifier is what an app may answer its PKCE challenge with (RFC 7636 section 4.1). The browser sees the challenge, so a short
// answer could be guessed from it.
var verifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// tradeCode is trade for a code.
func (p *Provider) tradeCode(r *http.Request, app *config.App, sent *proof) (*oidc.AccessTokenResponse, error) {
	ctx, db := r.Context(), p.storage.store
	code := r.PostFormValue("code")
	if code == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("code is required")
	}
	request, err := p.storage.byCode(ctx, code, app)
	switch {
	case err != nil:
		return nil, err
	case request.RedirectURI != r.PostFormValue("redirect_uri"):
		return nil, oidc.ErrInvalidGrant().WithDescription("redirect_uri isn't the one the code went to")
	case request.Key != "" && request.Key != sent.thumbprint():
		return nil, because(proofWrongKey, oidc.ErrInvalidGrant().WithDescription("the code belongs to another key"))
	}
	// The library calls a missing verifier invalid_request, but it's as wrong an answer to the challenge as any other. It takes
	// one of any form.
	if request.GetCodeChallenge() != nil && !verifier.MatchString(r.PostFormValue("code_verifier")) {
		return nil, oidc.ErrInvalidGrant().WithDescription("code_verifier must be 43 to 128 letters, digits or any of -._~")
	}
	if err := op.AuthorizeCodeChallenge(r.PostFormValue("code_verifier"), request.GetCodeChallenge()); err != nil {
		return nil, err
	}
	if err := p.use(ctx, app, sent); err != nil {
		return nil, err
	}
	expires := expiry(request.grant)
	access, err := db.CreateToken(ctx, request.grant.ID, sent.thumbprint(), expires)
	if err != nil {
		return nil, p.storage.ended(ctx, err)
	}
	next := ""
	if slices.Contains(request.Scopes, oidc.ScopeOfflineAccess) {
		// An app that proves itself needs its own key or secret to renew, so it may change the key its tokens are bound to. A
		// public app has nothing else (RFC 9449 section 5).
		key := ""
		if app.Public {
			key = sent.thumbprint()
		}
		if next, err = db.CreateRefresh(ctx, request.grant.ID, key); err != nil {
			return nil, p.storage.ended(ctx, err)
		}
	}
	tokens, err := p.respond(ctx, app, request, sent, code, access, next, expires)
	if err == nil {
		p.signedIn(app, request, sent)
	}
	return tokens, err
}

// renew is trade for a refresh token. An app that must bind its tokens keeps the one it has: a copy is worth nothing without the
// app's key, and FAPI 2.0 forbids replacing it, since an app that misses the answer would be locked out. Any other app gets a new one
// each time, so that a copy that's used shows.
func (p *Provider) renew(r *http.Request, app *config.App, sent *proof) (*oidc.AccessTokenResponse, error) {
	ctx := r.Context()
	token := r.PostFormValue("refresh_token")
	if token == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("refresh_token is required")
	}
	request, err := p.storage.byRefresh(ctx, token, app)
	if err != nil {
		return nil, err
	}
	if request.Key != "" && request.Key != sent.thumbprint() || app.Public && app.MustProve() && request.Key == "" {
		return nil, because(proofWrongKey, oidc.ErrInvalidGrant().WithDescription("the refresh token belongs to another key, or to none"))
	}
	if err := op.ValidateRefreshTokenScopes(strings.Fields(r.PostFormValue("scope")), request); err != nil {
		return nil, err
	}
	expires := expiry(request.Grant)
	var access, next string
	renew := func() (err error) {
		if err := p.use(ctx, app, sent); err != nil {
			return err
		}
		access, next, err = p.storage.store.Renew(ctx, token, sent.thumbprint(), expires, !app.MustProve())
		if errors.Is(err, store.ErrNotFound) { // used by another request since this one began
			return p.storage.reused(ctx, token, app)
		}
		return p.storage.fault(ctx, err)
	}
	if sent != nil {
		err = p.proving.take(request.Person, renew)
	} else {
		err = renew() // its token works once, so nobody can repeat this
	}
	if err != nil {
		return nil, err
	}
	return p.respond(ctx, app, request, sent, "", access, next, expires)
}

// respond adds an ID token to what the app gets.
func (p *Provider) respond(ctx context.Context, app *config.App, request op.IDTokenRequest, sent *proof, code, access, next string, expires time.Time) (*oidc.AccessTokenResponse, error) {
	signing := context.WithValue(ctx, signingFor{}, app)
	id, err := op.CreateIDToken(signing, p.storage.config.Issuer, request, tokenLifetime, access, code, p.storage, client{app})
	if err != nil {
		return nil, p.storage.fault(ctx, err)
	}
	p.storage.events.Use(idTokens(app))
	p.storage.events.Use(accessTokens(app, sent != nil))
	if app.Algorithm() == jose.RS256 {
		p.weaker(app, olderAlgorithm)
	}
	kind := "DPoP"
	if sent == nil {
		p.weaker(app, withoutDPoP)
		kind = oidc.BearerToken
	}
	return &oidc.AccessTokenResponse{
		AccessToken: access, TokenType: kind, RefreshToken: next, IDToken: id, Scope: request.GetScopes(),
		ExpiresIn: uint64(max(time.Until(expires), 0) / time.Second), //nolint:gosec // not negative
	}, nil
}
