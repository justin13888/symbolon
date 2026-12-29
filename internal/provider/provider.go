// Package provider is the OpenID Connect side of the server: the authorization code flow for apps, tokens for
// machines, and nothing else.
package provider

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// Provider answers apps.
type Provider struct {
	config  *config.Config
	store   *store.Store
	events  *telemetry.Recorder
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
func New(c *config.Config, s *store.Store, events *telemetry.Recorder) *Provider {
	p := &Provider{config: c, store: s, events: events}
	p.declare()
	return p
}

// Handle adds the protocol's endpoints to mux.
func (p *Provider) Handle(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", p.discovery) // the same, where RFC 8414 looks for it
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /authorize", asGet)
	mux.HandleFunc("GET /authorize/callback", p.finish)
	mux.HandleFunc("POST "+pushing, p.push)
	mux.HandleFunc("POST /oauth/token", p.token)
	mux.HandleFunc("POST "+introspection, p.introspect)
	mux.HandleFunc("POST "+revocation, p.revoke)
	mux.HandleFunc("GET /userinfo", p.userinfo)
	mux.HandleFunc("POST /userinfo", p.userinfo)
	mux.HandleFunc("GET /end_session", p.endSession)
	mux.HandleFunc("POST /end_session", asGet)
}

// asGet repeats a form post from an app's page as a GET, which the browser sends its cookie with.
func asGet(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "can't read the form", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, r.URL.Path+"?"+r.Form.Encode(), http.StatusSeeOther) //nolint:gosec // the mux matched this exact path
}

// discovery describes this server to apps (OpenID Connect Discovery and RFC 8414).
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	issuer, signed := p.config.Issuer, algorithms
	proving := []string{"private_key_jwt", "client_secret_basic", "client_secret_post"}
	orNot := append(slices.Clone(proving), "none")
	answer(w, r, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"introspection_endpoint":                issuer + introspection,
		"userinfo_endpoint":                     issuer + "/userinfo",
		"revocation_endpoint":                   issuer + revocation,
		"end_session_endpoint":                  issuer + "/end_session",
		"jwks_uri":                              issuer + "/keys",
		"pushed_authorization_request_endpoint": issuer + pushing,
		"require_pushed_authorization_requests": !slices.ContainsFunc(p.config.Apps, func(app *config.App) bool { return !app.MustPush() }),

		"scopes_supported":         telling,
		"claims_supported":         []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "name", "preferred_username", "email", "email_verified", "groups", "attributes", "apps", "sid"},
		"response_types_supported": []string{"code"},
		"response_modes_supported": []string{"query"},
		"grant_types_supported":    []string{grantCode, grantRefresh, grantMachine},
		"subject_types_supported":  []string{"public"},

		"id_token_signing_alg_values_supported":                    p.algorithms(),
		"dpop_signing_alg_values_supported":                        signed,
		"token_endpoint_auth_methods_supported":                    orNot,
		"token_endpoint_auth_signing_alg_values_supported":         signed,
		"introspection_endpoint_auth_methods_supported":            proving,
		"introspection_endpoint_auth_signing_alg_values_supported": signed,
		"revocation_endpoint_auth_methods_supported":               orNot,
		"revocation_endpoint_auth_signing_alg_values_supported":    signed,

		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"backchannel_logout_supported":                   true,
		"backchannel_logout_session_supported":           true,
		"request_uri_parameter_supported":                false, // but for pushed ones; true is what leaving it out means
	})
}

// The grants that the token endpoint knows.
const (
	grantCode    = "authorization_code"
	grantRefresh = "refresh_token"
	grantMachine = "client_credentials"
)

// token trades a code, a refresh token or a machine's secret for tokens, and refuses every other grant.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := readForm(r); err != nil {
		p.refuse(w, r, err)
		return
	}
	grant := r.PostFormValue("grant_type")
	switch grant {
	case grantCode, grantRefresh:
		tokens, err := p.trade(r, grant)
		if err != nil {
			p.refuse(w, r, err)
			return
		}
		answer(w, r, tokens)
	case grantMachine:
		p.machineToken(w, r)
	case "":
		p.refuse(w, r, refusal(invalidRequest, "grant_type is required"))
	default:
		p.refuse(w, r, refusal(unsupportedGrant, "%.40q is not supported", grant))
	}
}

// Request returns a request this browser brought, and the app that made it.
func (p *Provider) Request(ctx context.Context, id string) (*Request, *config.App, error) {
	r, err := p.request(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	app := p.config.App(r.App)
	if app == nil {
		return nil, nil, refusal(invalidClient, "")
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
)

// Continue signs a session in to the app that made the request, and returns where to send the browser.
func (p *Provider) Continue(ctx context.Context, r *Request, app *config.App, s store.Session) (string, error) {
	telemetry.Note(ctx, "device", s.Device, "request", r.ID, "redirect", r.RedirectURI)
	person, err := p.store.Account(ctx, s.Person)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if err != nil || !person.CanUse(app.ID) {
		p.events.Record(ctx, telemetry.AppRefused, "person", s.Person, "app", app.ID, "session", s.ID, "passkey", s.Passkey)
		return "", ErrNoAccess
	}
	if !r.accepts(app, s) {
		return "", ErrTooOld
	}
	if err := p.store.Continue(ctx, Browser(ctx), r.ID, r.Pushed, s, app.ID, r.Scopes, app.SessionLength()); err != nil {
		return "", err
	}
	// The app knows the sign-in by its sid alone. This line leads from there to the rest.
	p.events.Record(ctx, telemetry.AppOpened, "person", s.Person, "app", app.ID, "sid", store.SID(s.ID, app.ID), "session", s.ID, "passkey", s.Passkey, "device", s.Device)
	return "/authorize/callback?id=" + r.ID, nil
}

// Cancel ends a request that nobody has answered, and returns the app's own address, with access_denied. The address was checked
// when the request came, and is again, in case the configuration has changed.
func (p *Provider) Cancel(ctx context.Context, r *Request, app *config.App) (string, error) {
	if !leads(app, app.RedirectURIs, r.RedirectURI) {
		return "", store.ErrNotFound
	}
	if err := p.store.Cancel(ctx, Browser(ctx), r.ID, r.Pushed); err != nil {
		return "", err
	}
	return p.reply(r, url.Values{"error": {accessDenied}, "error_description": {"The authorization request was denied."}}), nil
}

// silentTries is how many of a person's sign-ins that opened the app Silent looks at, since each costs a read of all that it gave out.
const silentTries = 5

// Silent answers a request that allows no page. Only a session that already opened the app will do, if its own pages have shown all that the
// app asks for now. If the app names nobody, the newest that opened it says whose sign-ins count, so that it never gets someone else because
// their page showed more. No session will do for a public app: another program could be asking in its name, so a person must see it (RFC 8252
// section 8.6).
func (p *Provider) Silent(w http.ResponseWriter, req *http.Request, r *Request, app *config.App, sessions []store.Session) {
	ctx := req.Context()
	if app.Public {
		sessions = nil
	}
	tells := slices.DeleteFunc(slices.Clone(telling), func(scope string) bool { return !slices.Contains(r.Scopes, scope) })
	person, tried := "", 0
	for _, s := range p.Usable(r, app, sessions) {
		if tried == silentTries {
			break
		}
		if person != "" && s.Person != person {
			continue
		}
		shown, opened, err := p.store.Granted(ctx, s.ID, app.ID, tells)
		if err != nil {
			slog.ErrorContext(ctx, "silent sign-in", "error", err)
			break // it may have been the one that says whose sign-ins count
		}
		if !opened {
			continue
		}
		person = s.Person // also if the app has revoked its token since, or it would get the next person instead
		tried++
		if !shown {
			continue
		}
		telemetry.Note(ctx, "by", app.ID) // no page asked the person
		next, err := p.Continue(ctx, r, app, s)
		switch {
		case err == nil:
			http.Redirect(w, req, next, http.StatusSeeOther)
			return
		case errors.Is(err, store.ErrNotFound):
			continue // an older one may still do, and if not, trying it changes nothing
		case !errors.Is(err, ErrNoAccess) && !errors.Is(err, ErrTooOld):
			slog.ErrorContext(ctx, "silent sign-in", "error", err)
		}
		break // the person's others have no access either, or are older still
	}
	p.tellApp(w, req, r, refusal(loginRequired, ""))
}
