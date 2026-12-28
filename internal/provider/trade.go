package provider

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// trade gives an app tokens for a code or a refresh token. The app proves itself first, so nobody else can use up either.
func (p *Provider) trade(r *http.Request, grant string) (*tokens, error) {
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
	if grant == grantCode {
		return p.tradeCode(r, app, sent)
	}
	return p.renew(r, app, sent)
}

// verifier is what an app may answer its PKCE challenge with (RFC 7636 section 4.1). The browser sees the challenge, so a short
// answer could be guessed from it.
var verifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// tradeCode is trade for a code.
func (p *Provider) tradeCode(r *http.Request, app *config.App, sent *proof) (*tokens, error) {
	ctx, db := r.Context(), p.store
	code := r.PostFormValue("code")
	if code == "" {
		return nil, refusal(invalidRequest, "code is required")
	}
	request, err := p.byCode(ctx, code, app)
	switch {
	case err != nil:
		return nil, err
	case request.RedirectURI != r.PostFormValue("redirect_uri"):
		return nil, refusal(invalidGrant, "redirect_uri isn't the one the code went to")
	case request.Key != "" && request.Key != sent.thumbprint():
		return nil, because(proofWrongKey, refusal(invalidGrant, "the code belongs to another key"))
	}
	answer := r.PostFormValue("code_verifier")
	switch sum := sha256.Sum256([]byte(answer)); {
	case request.Challenge == "" && answer == "": // only an app with legacy_without_pkce gets a code without a challenge
	case request.Challenge == "":
		return nil, refusal(invalidRequest, "code_verifier unexpectedly provided")
	case !verifier.MatchString(answer):
		return nil, refusal(invalidGrant, "code_verifier must be 43 to 128 letters, digits or any of -._~")
	case base64.RawURLEncoding.EncodeToString(sum[:]) != request.Challenge:
		return nil, refusal(invalidGrant, "invalid code_verifier")
	}
	if err := p.use(ctx, app, sent); err != nil {
		return nil, err
	}
	expires := expiry(request.grant)
	access, err := db.CreateToken(ctx, request.grant.ID, sent.thumbprint(), expires)
	if err != nil {
		return nil, p.ended(ctx, err)
	}
	next := ""
	if slices.Contains(request.Scopes, scopeOffline) {
		// An app that proves itself needs its own key or secret to renew, so it may change the key its tokens are bound to. A
		// public app has nothing else (RFC 9449 section 5).
		key := ""
		if app.Public {
			key = sent.thumbprint()
		}
		if next, err = db.CreateRefresh(ctx, request.grant.ID, key); err != nil {
			return nil, p.ended(ctx, err)
		}
	}
	id, err := p.idToken(app, request.grant, request.person, access, code, request.Nonce)
	if err != nil {
		return nil, p.fault(ctx, err)
	}
	p.signedIn(app, request, sent)
	p.events.Trace(ctx, telemetry.TokenIssued, "request", request.ID)
	return p.respond(app, request.grant, sent, id, access, next, expires), nil
}

// renew is trade for a refresh token. An app that must bind its tokens keeps the one it has: a copy is worth nothing without the
// app's key, and FAPI 2.0 forbids replacing it, since an app that misses the answer would be locked out. Any other app gets a new one
// each time, so that a copy that's used shows.
func (p *Provider) renew(r *http.Request, app *config.App, sent *proof) (*tokens, error) {
	ctx := r.Context()
	token := r.PostFormValue("refresh_token")
	if token == "" {
		return nil, refusal(invalidRequest, "refresh_token is required")
	}
	g, person, err := p.byRefresh(ctx, token, app)
	if err != nil {
		return nil, err
	}
	if g.Key != "" && g.Key != sent.thumbprint() || app.Public && app.MustProve() && g.Key == "" {
		return nil, because(proofWrongKey, refusal(invalidGrant, "the refresh token belongs to another key, or to none"))
	}
	// Asking for less changes nothing, as RFC 6749 allows: tokens carry their grant's scopes, and the answer names them.
	for _, scope := range strings.Fields(r.PostFormValue("scope")) {
		if !slices.Contains(g.Scopes, scope) {
			return nil, refusal(invalidScope, "")
		}
	}
	expires := expiry(g)
	var access, next string
	renew := func() (err error) {
		if err := p.use(ctx, app, sent); err != nil {
			return err
		}
		access, next, err = p.store.Renew(ctx, token, sent.thumbprint(), expires, !app.MustProve())
		if errors.Is(err, store.ErrNotFound) { // used by another request since this one began
			return p.reused(ctx, token, app)
		}
		return p.fault(ctx, err)
	}
	if sent != nil {
		err = p.proving.take(g.Person, renew)
	} else {
		err = renew() // its token works once, so nobody can repeat this
	}
	if err != nil {
		return nil, err
	}
	id, err := p.idToken(app, g, person, access, "", "")
	if err != nil {
		return nil, p.fault(ctx, err)
	}
	p.events.Trace(ctx, telemetry.TokenRenewed)
	return p.respond(app, g, sent, id, access, next, expires), nil
}

// tokens is what an app or a machine gets (RFC 6749 section 5.1).
type tokens struct {
	Access  string `json:"access_token"`
	Type    string `json:"token_type"`
	Refresh string `json:"refresh_token,omitempty"`
	Lasts   int64  `json:"expires_in,omitempty"`
	ID      string `json:"id_token,omitempty"`
	Scope   string `json:"scope,omitempty"`
}

// respond counts the tokens that an app gets, and says what they are.
func (p *Provider) respond(app *config.App, g *store.Grant, sent *proof, id, access, next string, expires time.Time) *tokens {
	p.events.Use(idTokens(app))
	p.events.Use(accessTokens(app, sent != nil))
	if app.Algorithm() == jose.RS256 {
		p.weaker(app, olderAlgorithm)
	}
	kind := "DPoP"
	if sent == nil {
		p.weaker(app, withoutDPoP)
		kind = "Bearer"
	}
	return &tokens{access, kind, next, int64(max(time.Until(expires), 0) / time.Second), id, strings.Join(g.Scopes, " ")}
}
