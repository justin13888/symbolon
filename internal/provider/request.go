package provider

import (
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// Request is an app's sign-in request.
type Request struct {
	ID          string   `json:"-"`
	App         string   `json:"app"`
	RedirectURI string   `json:"redirect_uri"`
	State       string   `json:"state"`
	Nonce       string   `json:"nonce"`
	Scopes      []string `json:"scopes"`
	Challenge   string   `json:"challenge"`
	// Pushed and Key are asked's.
	Pushed string `json:"pushed,omitempty"`
	Key    string `json:"key,omitempty"`
	// Silent means the app wants an answer without showing a page.
	Silent bool `json:"silent"`
	// Created is when the request arrived, in Unix milliseconds. Only version 0.4 and older read it: without it, they'd take
	// any sign-in for a fresh one, during a swap or after a rollback.
	Created int64 `json:"created"`
	// MaxAge is how many seconds ago the passkey may have been used, unless it was for this very request. The library makes
	// it 0 for prompt=login.
	MaxAge *uint `json:"max_age"`
	// Person is the only one the app accepts, if it named someone.
	Person string `json:"person"`

	grant  *store.Grant
	person *accounts.Account
}

// ownPrompt is how long the answer to a request's own prompt counts as fresh for it. It's time to press Continue, not to
// leave the browser and have someone else press it.
const ownPrompt = 2 * time.Minute

// accepts reports whether a session can answer the request without another passkey prompt. With a MaxAge, the passkey must
// have answered this request's own prompt within ownPrompt of now, or have been used within MaxAge of now, whatever for.
// So a MaxAge of 0 leaves only its own prompt. That a passkey was used since the request began proves nothing: someone
// else may have left the request waiting in this browser, for its owner to sign in to another app.
func (r *Request) accepts(app *config.App, s store.Session) bool {
	age := time.Now().UnixMilli() - s.Created
	recent := r.MaxAge == nil || age >= 0 &&
		(s.Request == r.ID && age < ownPrompt.Milliseconds() || age/1000 < int64(min(*r.MaxAge, 1<<31))) //nolint:gosec // bounded
	return recent && age < app.SessionLength().Milliseconds() && (r.Person == "" || r.Person == s.Person)
}

// The methods below are op.AuthRequest.

// GetID returns the request's ID.
func (r *Request) GetID() string { return r.ID }

// GetClientID returns the app that asks.
func (r *Request) GetClientID() string { return r.App }

// GetRedirectURI returns where the code goes.
func (r *Request) GetRedirectURI() string { return r.RedirectURI }

// GetState returns the app's own value, to send back.
func (r *Request) GetState() string { return r.State }

// GetNonce returns the value the ID token must repeat.
func (r *Request) GetNonce() string { return r.Nonce }

// GetScopes returns what the app asked for.
func (r *Request) GetScopes() []string { return r.Scopes }

// GetACR returns nothing: there is only one way to sign in.
func (r *Request) GetACR() string { return "" }

// GetAMR returns how the person signed in.
func (r *Request) GetAMR() []string { return methods }

// GetAudience returns the one app the tokens are for.
func (r *Request) GetAudience() []string { return []string{r.App} }

// GetResponseType is always a code.
func (r *Request) GetResponseType() oidc.ResponseType { return oidc.ResponseTypeCode }

// GetResponseMode puts the code in the address's query.
func (r *Request) GetResponseMode() oidc.ResponseMode { return oidc.ResponseModeQuery }

// GetSubject returns the person's ID, once someone has continued.
func (r *Request) GetSubject() string {
	if r.grant == nil {
		return ""
	}
	return r.grant.Person
}

// GetAuthTime returns when the passkey was used.
func (r *Request) GetAuthTime() time.Time {
	if r.grant == nil {
		return time.Time{}
	}
	return time.UnixMilli(r.grant.Created)
}

// GetCodeChallenge returns the PKCE challenge, or nil.
func (r *Request) GetCodeChallenge() *oidc.CodeChallenge {
	if r.Challenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: r.Challenge, Method: oidc.CodeChallengeMethodS256}
}

// Done reports whether someone has continued.
func (r *Request) Done() bool { return r.grant != nil }

// methods says how people sign in (RFC 8176): a key, unlocked by a fingerprint, face or PIN.
var methods = []string{"pop", "mfa"}

// refresh is op.RefreshTokenRequest.
type refresh struct {
	*store.Grant
	person *accounts.Account
}

// GetAMR returns how the person signed in.
func (r *refresh) GetAMR() []string { return methods }

// GetAudience returns the one app the tokens are for.
func (r *refresh) GetAudience() []string { return []string{r.App} }

// GetAuthTime returns when the passkey was used, not when the token was refreshed.
func (r *refresh) GetAuthTime() time.Time { return time.UnixMilli(r.Created) }

// GetClientID returns the app's ID.
func (r *refresh) GetClientID() string { return r.App }

// GetScopes returns what was granted, which the answer names.
func (r *refresh) GetScopes() []string { return slices.Clone(r.Scopes) }

// GetSubject returns the person's ID.
func (r *refresh) GetSubject() string { return r.Person }

// SetCurrentScopes ignores what one refresh asks for, as RFC 6749 allows: tokens carry their grant's scopes.
func (r *refresh) SetCurrentScopes([]string) {}
