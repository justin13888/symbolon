package provider

import (
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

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
	// Silent means the app wants an answer without showing a page.
	Silent bool `json:"silent"`
	// Created is when the request arrived, in Unix milliseconds.
	Created int64 `json:"created"`
	// MaxAge is how many seconds ago the passkey may have been used, if it was before the request.
	MaxAge *uint `json:"max_age"`
	// Person is the only one the app accepts, if it named someone.
	Person string `json:"person"`

	grant *store.Grant
}

// accepts reports whether a session can answer the request without another passkey prompt.
func (r *Request) accepts(app *config.App, s store.Session) bool {
	age := time.Now().UnixMilli() - s.Created
	recent := r.MaxAge == nil || s.Created >= r.Created || age/1000 < int64(min(*r.MaxAge, 1<<31)) //nolint:gosec // bounded
	return recent && age < app.SessionLength().Milliseconds() && (r.Person == "" || r.Person == s.Person)
}

// The methods below are op.AuthRequest.

// GetID implements op.AuthRequest.
func (r *Request) GetID() string { return r.ID }

// GetClientID implements op.AuthRequest.
func (r *Request) GetClientID() string { return r.App }

// GetRedirectURI implements op.AuthRequest.
func (r *Request) GetRedirectURI() string { return r.RedirectURI }

// GetState implements op.AuthRequest.
func (r *Request) GetState() string { return r.State }

// GetNonce implements op.AuthRequest.
func (r *Request) GetNonce() string { return r.Nonce }

// GetScopes implements op.AuthRequest.
func (r *Request) GetScopes() []string { return r.Scopes }

// GetACR implements op.AuthRequest.
func (r *Request) GetACR() string { return "" }

// GetAMR implements op.AuthRequest.
func (r *Request) GetAMR() []string { return methods }

// GetAudience implements op.AuthRequest.
func (r *Request) GetAudience() []string { return []string{r.App} }

// GetResponseType implements op.AuthRequest.
func (r *Request) GetResponseType() oidc.ResponseType { return oidc.ResponseTypeCode }

// GetResponseMode implements op.AuthRequest.
func (r *Request) GetResponseMode() oidc.ResponseMode { return oidc.ResponseModeQuery }

// GetSubject implements op.AuthRequest.
func (r *Request) GetSubject() string {
	if r.grant == nil {
		return ""
	}
	return r.grant.Person
}

// GetAuthTime implements op.AuthRequest.
func (r *Request) GetAuthTime() time.Time {
	if r.grant == nil {
		return time.Time{}
	}
	return time.UnixMilli(r.grant.Created)
}

// GetCodeChallenge implements op.AuthRequest.
func (r *Request) GetCodeChallenge() *oidc.CodeChallenge {
	if r.Challenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: r.Challenge, Method: oidc.CodeChallengeMethodS256}
}

// Done implements op.AuthRequest.
func (r *Request) Done() bool { return r.grant != nil }

// methods says how people sign in (RFC 8176): a key, unlocked by a fingerprint, face or PIN.
var methods = []string{"pop", "mfa"}

// refresh is op.RefreshTokenRequest.
type refresh struct {
	*store.Grant
	scopes []string
}

func (r *refresh) GetAMR() []string            { return methods }
func (r *refresh) GetAudience() []string       { return []string{r.App} }
func (r *refresh) GetAuthTime() time.Time      { return time.UnixMilli(r.Created) }
func (r *refresh) GetClientID() string         { return r.App }
func (r *refresh) GetScopes() []string         { return slices.Clone(r.scopes) }
func (r *refresh) GetSubject() string          { return r.Person }
func (r *refresh) SetCurrentScopes(s []string) { r.scopes = s }
