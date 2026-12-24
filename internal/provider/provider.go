// Package provider is the OpenID Connect side of the server: the authorization code flow for apps, tokens for
// machines, and nothing else.
package provider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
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
	proving queue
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
	storage := &storage{c, s, events}
	options := []op.Option{op.WithCrypto(unguessable{}), op.WithIDTokenHintVerifierOpts(op.WithSupportedIDTokenHintSigningAlgorithms(storage.algorithms()...))}
	if c.Insecure() {
		options = append(options, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(&op.Config{
		DefaultLogoutRedirectURI: c.Issuer + "/",
		CodeMethodS256:           true,
		SupportedScopes:          []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
		SupportedClaims:          []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "name", "preferred_username", "email", "email_verified", "groups", "attributes", "apps"},

		AuthorizationResponseIssParameterSupported: true,
	}, storage, op.StaticIssuer(c.Issuer), options...)
	p := &Provider{op: provider, storage: storage}
	p.declare()
	return p, err
}

// unguessable makes codes for the library. The store finds a code by its hash, so there's nothing in it to encrypt, and no key
// whose rotation would end it.
type unguessable struct{}

// Encrypt returns a random text, whatever it's for.
func (unguessable) Encrypt(string) (string, error) { return store.NewToken(), nil }

// Decrypt has nothing to find in a random text.
func (unguessable) Decrypt(string) (string, error) { return "", errUnsupported }

// Handle adds the protocol's endpoints to mux. The library's own router also serves flows this server doesn't have.
func (p *Provider) Handle(mux *http.ServeMux) {
	handle := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, p.answering(func(w http.ResponseWriter, r *http.Request) {
			handler(w, r.WithContext(op.ContextWithIssuer(r.Context(), p.storage.config.Issuer)))
		}))
	}
	endSession := func(w http.ResponseWriter, r *http.Request) {
		if err := once(r.URL.Query()); err != nil {
			p.refuse(w, r, err)
			return
		}
		op.EndSession(w, r, p.op)
	}
	handle("GET "+oidc.DiscoveryEndpoint, p.discovery)
	handle("GET /.well-known/oauth-authorization-server", p.discovery) // the same, where RFC 8414 looks for it
	handle("GET /keys", func(w http.ResponseWriter, r *http.Request) { op.Keys(w, r, p.storage) })
	handle("GET /authorize", p.authorize)
	handle("POST /authorize", asGet)
	handle("GET /authorize/callback", func(w http.ResponseWriter, r *http.Request) { op.AuthorizeCallback(w, r, p.op) })
	handle("POST "+pushing, p.push)
	handle("POST /oauth/token", p.token)
	handle("POST "+introspection, p.introspect)
	handle("POST "+revocation, p.revoke)
	handle("GET /userinfo", p.userinfo)
	handle("POST /userinfo", p.userinfo)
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

// metadata is what the library's description of a server leaves out.
type metadata struct {
	*oidc.DiscoveryConfiguration
	Pushing     string                    `json:"pushed_authorization_request_endpoint"`
	MustPush    bool                      `json:"require_pushed_authorization_requests"`
	ProofSigned []jose.SignatureAlgorithm `json:"dpop_signing_alg_values_supported"`
}

// discovery describes this server to apps. It leaves out what the library could do but this server doesn't.
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	d := op.CreateDiscoveryConfig(r.Context(), p.op, p.storage)
	d.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
	d.ResponseModesSupported = []string{string(oidc.ResponseModeQuery)}
	d.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeClientCredentials}
	d.DeviceAuthorizationEndpoint = ""
	d.RevocationEndpoint = p.storage.config.Issuer + revocation
	d.IntrospectionEndpoint = p.storage.config.Issuer + introspection
	proving := []oidc.AuthMethod{oidc.AuthMethodPrivateKeyJWT, oidc.AuthMethodBasic, oidc.AuthMethodPost}
	d.IntrospectionEndpointAuthMethodsSupported = proving
	d.TokenEndpointAuthMethodsSupported = append(slices.Clone(proving), oidc.AuthMethodNone)
	d.RevocationEndpointAuthMethodsSupported = d.TokenEndpointAuthMethodsSupported
	signed := []string{string(jose.EdDSA)}
	d.TokenEndpointAuthSigningAlgValuesSupported = signed
	d.IntrospectionEndpointAuthSigningAlgValuesSupported, d.RevocationEndpointAuthSigningAlgValuesSupported = signed, signed
	exempt := slices.ContainsFunc(p.storage.config.Apps, func(app *config.App) bool { return !app.MustPush() })
	answer(w, r, metadata{d, p.storage.config.Issuer + pushing, !exempt, algorithms})
}

// token trades a code, a refresh token or a machine's secret for tokens, and refuses every other grant.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := readForm(r); err != nil {
		p.refuse(w, r, err)
		return
	}
	grant := oidc.GrantType(r.PostFormValue("grant_type"))
	if grant == oidc.GrantTypeRefreshToken || grant == oidc.GrantTypeClientCredentials {
		err := p.Fresh(r.Context())
		if errors.Is(err, ErrStale) {
			http.Error(w, err.Error(), http.StatusServiceUnavailable) // invalid_grant would end the app's session
			return
		}
		if err != nil {
			p.refuse(w, r, oidc.ErrServerError().WithParent(err))
			return
		}
	}
	switch grant {
	case oidc.GrantTypeCode, oidc.GrantTypeRefreshToken:
		tokens, err := p.trade(r, grant)
		if err != nil {
			p.refuse(w, r, err)
			return
		}
		answer(w, r, tokens)
	case oidc.GrantTypeClientCredentials:
		p.machineToken(w, r)
	case "":
		p.refuse(w, r, oidc.ErrInvalidRequest().WithDescription("grant_type is required"))
	default:
		p.refuse(w, r, oidc.ErrUnsupportedGrantType().WithDescription("%s not supported", grant))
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
	if err := p.storage.store.Continue(ctx, Browser(ctx), r.ID, r.Pushed, s, app.ID, r.Scopes, app.SessionLength()); err != nil {
		return "", err
	}
	p.storage.events.Record(ctx, telemetry.AppOpened, "person", s.Person, "app", app.ID)
	return "/authorize/callback?id=" + r.ID, nil
}

// Cancel ends a request that nobody has answered, and returns the app's own address, with access_denied. The address was checked
// when the request came, and is again, in case the configuration has changed.
func (p *Provider) Cancel(ctx context.Context, r *Request, app *config.App) (string, error) {
	ctx = op.ContextWithIssuer(ctx, p.storage.config.Issuer)
	if err := op.ValidateAuthReqRedirectURI(client{app}, r.RedirectURI, r.GetResponseType()); err != nil {
		return "", store.ErrNotFound
	}
	if err := p.storage.store.Cancel(ctx, Browser(ctx), r.ID, r.Pushed); err != nil {
		return "", err
	}
	denied := oidc.ErrAccessDenied()
	denied.State = r.State
	return op.AuthResponseURLWithIssuer(r.RedirectURI, r.GetResponseType(), r.GetResponseMode(), denied, p.op.Encoder(), p.storage.config.Issuer)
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
