// Package provider is the OpenID Connect side of the server: the authorization code flow for apps, tokens for
// machines, and nothing else.
package provider

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// Provider answers apps.
type Provider struct {
	op      *op.Provider
	storage *storage
}

// browserKey is where a context keeps the browser's ID.
type browserKey struct{}

// WithBrowser ties what a request does to the browser that sent it.
func WithBrowser(ctx context.Context, browser string) context.Context {
	return context.WithValue(ctx, browserKey{}, browser)
}

// Browser returns the ID WithBrowser set.
func Browser(ctx context.Context) string {
	id, _ := ctx.Value(browserKey{}).(string)
	return id
}

// New returns the provider for the configured issuer and apps.
func New(c *config.Config, s *store.Store, events *telemetry.Recorder) (*Provider, error) {
	// Access tokens are encrypted only to make their ID unguessable, so their key needs no separate secret.
	secret, err := hkdf.Key(sha256.New, x509.MarshalPKCS1PrivateKey(c.SigningKeys[0]), nil, "symbolon access token", 32)
	if err != nil {
		return nil, err
	}
	var options []op.Option
	if c.Insecure() {
		options = append(options, op.WithAllowInsecure())
	}
	storage := &storage{c, s, events}
	provider, err := op.NewProvider(&op.Config{
		CryptoKey:                [32]byte(secret),
		CryptoKeyId:              config.KeyID(c.SigningKeys[0]),
		DefaultLogoutRedirectURI: c.Issuer + "/",
		CodeMethodS256:           true,
		AuthMethodPost:           true,
		GrantTypeRefreshToken:    true,
		SupportedScopes:          []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
		SupportedClaims:          []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "name", "preferred_username", "email", "email_verified", "groups", "attributes", "apps"},

		AuthorizationResponseIssParameterSupported: true,
	}, storage, op.StaticIssuer(c.Issuer), options...)
	return &Provider{provider, storage}, err
}

// Handle adds the protocol's endpoints to mux. The library's own router also serves flows this server doesn't have.
func (p *Provider) Handle(mux *http.ServeMux) {
	handle := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, p.answering(func(w http.ResponseWriter, r *http.Request) {
			handler(w, r.WithContext(op.ContextWithIssuer(r.Context(), p.storage.config.Issuer)))
		}))
	}
	authorize := func(w http.ResponseWriter, r *http.Request) { op.Authorize(w, r, p.op) }
	endSession := func(w http.ResponseWriter, r *http.Request) { op.EndSession(w, r, p.op) }
	userinfo := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("access_token") {
			http.Error(w, "send the token in the header", http.StatusBadRequest) // an address ends up in logs
			return
		}
		op.Userinfo(w, r, p.op)
	}

	handle("GET "+oidc.DiscoveryEndpoint, p.discovery)
	handle("GET /keys", func(w http.ResponseWriter, r *http.Request) { op.Keys(w, r, p.storage) })
	handle("GET /authorize", authorize)
	handle("POST /authorize", asGet)
	handle("GET /authorize/callback", func(w http.ResponseWriter, r *http.Request) { op.AuthorizeCallback(w, r, p.op) })
	handle("POST /oauth/token", p.token)
	handle("POST "+introspection, p.introspect)
	handle("POST "+revocation, p.revoke)
	handle("GET /userinfo", userinfo)
	handle("POST /userinfo", userinfo)
	handle("GET /end_session", endSession)
	handle("POST /end_session", asGet)
}

// asGet repeats a form post from an app's page as a GET, which the browser sends its cookie with.
func asGet(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "can't read the form", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, r.URL.Path+"?"+r.Form.Encode(), http.StatusSeeOther) //nolint:gosec // the mux matched this exact path
}

// discovery describes this server to apps. It leaves out what the library could do but this server doesn't.
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	d := op.CreateDiscoveryConfig(r.Context(), p.op, p.storage)
	d.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
	d.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeClientCredentials}
	d.DeviceAuthorizationEndpoint = ""
	d.RevocationEndpoint = p.storage.config.Issuer + revocation
	d.RevocationEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost, oidc.AuthMethodNone}
	d.IntrospectionEndpoint = p.storage.config.Issuer + introspection
	d.IntrospectionEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost}
	d.IntrospectionEndpointAuthSigningAlgValuesSupported, d.RevocationEndpointAuthSigningAlgValuesSupported = nil, nil
	d.TokenEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost, oidc.AuthMethodNone}
	answer(w, r, d)
}

// asking is the context key of a *string: the app that a token request is from, once the library has asked for it. The
// library looks a refresh token up before it compares the two, and it alone knows how it read the app's ID.
type asking struct{}

// token trades a code, a refresh token or a machine's secret for tokens, and refuses every other grant.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	// An address ends up in logs, and the library fails on an assertion it has no key for.
	if r.URL.RawQuery != "" || r.PostFormValue("client_assertion_type") != "" {
		op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("send the client's ID and secret in the header or the form"), nil)
		return
	}
	grant := oidc.GrantType(r.FormValue("grant_type"))
	if grant == oidc.GrantTypeRefreshToken || grant == oidc.GrantTypeClientCredentials {
		err := p.Fresh(r.Context())
		if errors.Is(err, ErrStale) {
			http.Error(w, err.Error(), http.StatusServiceUnavailable) // invalid_grant would end the app's session
			return
		}
		if err != nil {
			op.RequestError(w, r, oidc.ErrServerError().WithParent(err), nil)
			return
		}
	}
	switch grant {
	case oidc.GrantTypeRefreshToken, oidc.GrantTypeCode:
		op.Exchange(w, r.WithContext(context.WithValue(r.Context(), asking{}, new(string))), p.op)
	case oidc.GrantTypeClientCredentials:
		p.machineToken(w, r)
	default:
		op.RequestError(w, r, oidc.ErrUnsupportedGrantType().WithDescription("%s not supported", grant), nil)
	}
}

// Request returns a request this browser brought, and the app that made it.
func (p *Provider) Request(ctx context.Context, id string) (*Request, *config.App, error) {
	r, err := p.storage.request(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	app := p.storage.config.App(r.App)
	if app == nil {
		return nil, nil, oidc.ErrInvalidClient()
	}
	return r, app, nil
}

// Usable returns the sessions that can answer the request without another passkey prompt.
func (p *Provider) Usable(r *Request, app *config.App, sessions []store.Session) []store.Session {
	var usable []store.Session
	for _, s := range sessions {
		if r.accepts(app, s) {
			usable = append(usable, s)
		}
	}
	return usable
}

// Errors Continue returns.
var (
	ErrNoAccess = errors.New("no access to this app")
	ErrTooOld   = errors.New("the app wants a newer sign-in")
	// ErrStale is also what Fresh returns.
	ErrStale = errors.New("this replica's copy of the accounts is too old")
)

// clockSkew is how far ahead a copy may seem. One that's further ahead came while a clock was wrong, so its age is unknown.
const clockSkew = 2 * time.Minute

// Fresh returns ErrStale if this is a replica whose copy is older than it may be, so that nobody gets in who may have been
// blocked since.
func (p *Provider) Fresh(ctx context.Context) error {
	replica := p.storage.config.Replica
	if replica == nil || replica.MaxStaleness == 0 {
		return nil
	}
	_, _, applied, err := p.storage.store.Times(ctx)
	if err != nil {
		return err
	}
	if age := time.Since(time.UnixMilli(applied)); age > time.Duration(replica.MaxStaleness) || age < -clockSkew {
		p.storage.events.Record(ctx, telemetry.StaleReplica, "age", age.Round(time.Second).String())
		return ErrStale
	}
	return nil
}

// Continue signs a session in to the app that made the request, and returns where to send the browser.
func (p *Provider) Continue(ctx context.Context, r *Request, app *config.App, s store.Session) (string, error) {
	if err := p.Fresh(ctx); err != nil {
		return "", err
	}
	person, err := p.storage.store.Account(ctx, s.Person)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if err != nil || !person.CanUse(app.ID) {
		p.storage.events.Record(ctx, telemetry.AppRefused, "person", s.Person, "app", app.ID)
		return "", ErrNoAccess
	}
	if !r.accepts(app, s) {
		return "", ErrTooOld
	}
	if err := p.storage.store.Continue(ctx, Browser(ctx), r.ID, s, app.ID, r.Scopes, app.SessionLength()); err != nil {
		return "", err
	}
	p.storage.events.Record(ctx, telemetry.AppOpened, "person", s.Person, "app", app.ID)
	return "/authorize/callback?id=" + r.ID, nil
}

// Silent answers a request that allows no page. Only a session that already opened the app will do, and never for a public
// app: another program could be asking in its name, so a person must see it (RFC 8252 section 8.6).
func (p *Provider) Silent(w http.ResponseWriter, req *http.Request, r *Request, app *config.App, sessions []store.Session) {
	ctx := op.ContextWithIssuer(req.Context(), p.storage.config.Issuer)
	if app.Public {
		sessions = nil
	}
	for _, s := range p.Usable(r, app, sessions) {
		if opened, err := p.storage.store.HasGrant(ctx, s.ID, app.ID); err != nil || !opened {
			continue
		}
		if next, err := p.Continue(ctx, r, app, s); err == nil {
			http.Redirect(w, req, next, http.StatusFound)
			return
		}
	}
	op.AuthRequestError(w, req.WithContext(ctx), r, oidc.ErrLoginRequired(), p.op)
}
