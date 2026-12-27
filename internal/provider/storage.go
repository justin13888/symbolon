package provider

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// errUnsupported answers for flows this server doesn't have. No request reaches them.
var errUnsupported = errors.New("not supported")

// storage is op.Storage.
type storage struct {
	config *config.Config
	store  *store.Store
	events *telemetry.Recorder
}

// Health reports whether the database answers.
func (s *storage) Health(ctx context.Context) error { return s.store.Ping(ctx) }

// GetClientByClientID looks an app up in the configuration.
func (s *storage) GetClientByClientID(_ context.Context, id string) (op.Client, error) {
	if app := s.config.App(id); app != nil {
		return client{app}, nil
	}
	return nil, oidc.ErrInvalidClient().WithDescription("unknown client")
}

// person returns who a grant is for, unless their access has since been taken away.
func (s *storage) person(ctx context.Context, g *store.Grant) (*accounts.Account, error) {
	person, err := s.store.Account(ctx, g.Person)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, s.fault(ctx, err)
	}
	if err != nil || s.config.App(g.App) == nil || !person.CanUse(g.App) {
		return nil, oidc.ErrAccessDenied().WithDescription("no access to this app")
	}
	return person, nil
}

// CreateAuthRequest takes a request the library has checked, and adds this server's own rules.
func (s *storage) CreateAuthRequest(ctx context.Context, r *oidc.AuthRequest, hint string) (op.AuthRequest, error) {
	app := s.config.App(r.ClientID)
	if app == nil {
		return nil, oidc.ErrInvalidClient()
	}
	about, _ := ctx.Value(askedKey{}).(*asked)
	if about.why = allowed(app, r); about.why == nil && about.Pushed == "" && app.MustPush() {
		about.why = because(notPushed, oidc.ErrInvalidRequest().WithDescription("this app must push its requests"))
	}
	if about.why != nil {
		return nil, about.why
	}
	request := &Request{
		App:         r.ClientID,
		RedirectURI: r.RedirectURI,
		State:       r.State,
		Nonce:       r.Nonce,
		Scopes:      r.Scopes,
		Challenge:   r.CodeChallenge,
		Silent:      slices.Contains(r.Prompt, oidc.PromptNone),
		Person:      hint,
		Created:     time.Now().UnixMilli(),
		MaxAge:      r.MaxAge,
		Pushed:      about.Pushed,
		Key:         about.Key,
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	request.ID, err = s.store.CreateRequest(ctx, Browser(ctx), string(raw))
	if errors.Is(err, store.ErrTooLong) {
		return nil, oidc.ErrInvalidRequest().WithDescription("the request is too long")
	}
	if errors.Is(err, store.ErrBusy) {
		return nil, oidc.ErrServerError().WithDescription("too many sign-ins at once")
	}
	return request, s.fault(ctx, err)
}

// allowed applies this server's own rules to a request that the library has checked.
func allowed(app *config.App, r *oidc.AuthRequest) error {
	switch {
	case !slices.Contains(r.Scopes, oidc.ScopeOpenID):
		return oidc.ErrInvalidScope().WithDescription("openid is required")
	case r.ResponseMode != "" && r.ResponseMode != oidc.ResponseModeQuery:
		return oidc.ErrInvalidRequest().WithDescription("only response_mode=query is supported")
	case r.CodeChallenge == "" && !app.LegacyWithoutPKCE:
		return because(noPKCE, oidc.ErrInvalidRequest().WithDescription("code_challenge is required"))
	case r.CodeChallenge != "" && r.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
		return oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	return nil
}

// fault logs an error that's this server's and makes answering say no more than that, whatever the library would answer.
// Other errors stay as they are: what isn't there, or a client that left.
func (s *storage) fault(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUsed) {
		return err
	}
	slog.ErrorContext(ctx, "answering an app", "error", err)
	if failed, ok := ctx.Value(failedKey{}).(*bool); ok {
		*failed = true
	}
	return oidc.ErrServerError() // without err, which the library may repeat
}

// ended is fault for what can also fail because the grant has ended since.
func (s *storage) ended(ctx context.Context, err error) error {
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUsed) {
		return oidc.ErrInvalidGrant()
	}
	return s.fault(ctx, err)
}

// AuthRequestByID returns a request, if this browser brought it.
func (s *storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	return s.request(ctx, id)
}

// request is AuthRequestByID with this server's own type.
func (s *storage) request(ctx context.Context, id string) (*Request, error) {
	raw, grant, err := s.store.Request(ctx, Browser(ctx), id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, oidc.ErrInvalidRequest().WithDescription("this sign-in has expired, or began in another browser")
	}
	if err != nil {
		return nil, s.fault(ctx, err)
	}
	return parse(id, raw, grant)
}

// parse rebuilds a request from what the store kept.
func parse(id, raw string, grant *store.Grant) (*Request, error) {
	r := &Request{ID: id, grant: grant}
	return r, json.Unmarshal([]byte(raw), r)
}

// SaveAuthCode ties a code to its request, once.
func (s *storage) SaveAuthCode(ctx context.Context, id, code string) error {
	return s.fault(ctx, s.store.SaveCode(ctx, id, code))
}

// byCode uses the app's code up, whatever comes next, and returns the request it answers.
func (s *storage) byCode(ctx context.Context, code string, app *config.App) (*Request, error) {
	id, raw, grant, err := s.store.Redeem(ctx, code, app.ID)
	if errors.Is(err, store.ErrUsed) {
		s.events.Record(ctx, telemetry.CodeReplayed)
	}
	if err != nil {
		return nil, s.ended(ctx, err)
	}
	person, err := s.person(ctx, grant)
	if err != nil {
		return nil, err
	}
	request, err := parse(id, raw, grant)
	request.person = person
	return request, err
}

// grantOf returns the grant behind a code or refresh token, and whose it is. Both were read when it was looked up, so that
// nothing can fail once a refresh token is used up.
func grantOf(r op.TokenRequest) (*store.Grant, *accounts.Account, error) {
	switch r := r.(type) {
	case *Request:
		return r.grant, r.person, nil
	case *refresh:
		return r.Grant, r.person, nil
	}
	return nil, nil, errUnsupported
}

// expiry is when an access token given out now ends: no later than its grant.
func expiry(g *store.Grant) time.Time {
	expires := time.Now().Add(tokenLifetime)
	if end := time.UnixMilli(g.Expires); end.Before(expires) {
		return end
	}
	return expires
}

// reused ends what a refresh token that was already used gave out: either the app or someone who copied it has the next
// one, and nothing tells them apart. RFC 9700 section 4.14.2 asks for this.
func (s *storage) reused(ctx context.Context, token string, app *config.App) error {
	person, err := s.store.EndReused(ctx, token, app.ID)
	if err == nil {
		s.events.Record(ctx, telemetry.RefreshReused, "person", person, "app", app.ID)
		return oidc.ErrInvalidGrant()
	}
	return s.ended(ctx, err)
}

// byRefresh returns what a refresh token grants the app, if its person still has access.
func (s *storage) byRefresh(ctx context.Context, token string, app *config.App) (*refresh, error) {
	g, err := s.store.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return nil, s.reused(ctx, token, app)
	}
	if err != nil {
		return nil, s.fault(ctx, err)
	}
	if g.App != app.ID {
		return nil, oidc.ErrInvalidGrant()
	}
	person, err := s.person(ctx, g)
	if err != nil {
		return nil, err
	}
	return &refresh{g, person}, nil
}

// SetUserinfoFromScopes is empty, as the library asks; SetUserinfoFromRequest does the work.
func (s *storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromRequest fills in the ID token's claims.
func (s *storage) SetUserinfoFromRequest(_ context.Context, info *oidc.UserInfo, r op.IDTokenRequest, scopes []string) error {
	g, person, err := grantOf(r)
	if err != nil {
		return err
	}
	app := s.config.App(g.App)
	claims(info, person, app, scopes)
	if app.TellApps { // only here: whoever holds an access token can read the userinfo answer
		info.AppendClaims("apps", slices.Sorted(maps.Keys(person.Apps)))
	}
	return nil
}

// claims fills in what the scopes allow the app to know.
func claims(info *oidc.UserInfo, person *accounts.Account, app *config.App, scopes []string) {
	info.Subject = person.ID
	if slices.Contains(scopes, oidc.ScopeProfile) {
		info.Name = person.Name
		info.PreferredUsername = person.Username
		if len(person.Attributes) > 0 {
			info.AppendClaims("attributes", person.Attributes)
		}
	}
	if slices.Contains(scopes, oidc.ScopeEmail) {
		info.Email = person.Email
		info.EmailVerified = true
	}
	if groups := person.Apps[app.ID]; len(groups) > 0 {
		info.AppendClaims("groups", groups)
	}
}

// TerminateSessionFromRequest signs the person out of this browser, if the app proved who they are. Otherwise they choose
// on the page of signed-in accounts, rather than think they're signed out.
func (s *storage) TerminateSessionFromRequest(ctx context.Context, r *op.EndSessionRequest) (string, error) {
	leaving, _ := ctx.Value(leavingKey{}).(string)
	if app := s.config.App(r.ClientID); app != nil && leaving != "" && !onlyPort(app.PostLogoutRedirectURIs, leaving) {
		return "", oidc.ErrInvalidRequest().WithDescription("post_logout_redirect_uri invalid")
	}
	if r.UserID == "" {
		sessions, err := s.store.BrowserSessions(ctx, Browser(ctx), false)
		if len(sessions) > 0 {
			return s.config.Issuer + "/", nil
		}
		return r.RedirectURI, err
	}
	err := s.store.EndBrowserSessions(ctx, Browser(ctx), r.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return r.RedirectURI, nil
	}
	if err == nil {
		s.events.Record(ctx, telemetry.SessionEnded, "person", r.UserID, "by", r.ClientID)
	}
	return r.RedirectURI, err
}

// TerminateSession is replaced by TerminateSessionFromRequest.
func (s *storage) TerminateSession(context.Context, string, string) error { return errUnsupported }

// key is the private key that signs ID tokens.
type key struct{ *config.SigningKey }

// SignatureAlgorithm returns the key's algorithm.
func (k key) SignatureAlgorithm() jose.SignatureAlgorithm { return k.Algorithm }

// Key returns the private key.
func (k key) Key() any { return k.Signer }

// ID returns the name ID tokens give for the key.
func (k key) ID() string { return k.SigningKey.ID }

// publicKey is a key apps check ID tokens with.
type publicKey struct{ *config.SigningKey }

// ID returns the name ID tokens give for the key.
func (k publicKey) ID() string { return k.SigningKey.ID }

// Algorithm returns the key's algorithm.
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return k.SigningKey.Algorithm }

// Use says the key is for signatures.
func (k publicKey) Use() string { return "sig" }

// Key returns the public half.
func (k publicKey) Key() any { return k.Public() }

// signingFor is where a context keeps the *config.App that an ID token is for.
type signingFor struct{}

// SigningKey returns the key that signs for the app in ctx.
func (s *storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	app, ok := ctx.Value(signingFor{}).(*config.App)
	if !ok {
		return nil, errUnsupported
	}
	return key{s.config.SigningKey(app.Algorithm())}, nil
}

// SignatureAlgorithms returns those that some app's ID tokens may have.
func (s *storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	var all []jose.SignatureAlgorithm
	for _, key := range s.config.SigningKeys {
		if !slices.Contains(all, key.Algorithm) {
			all = append(all, key.Algorithm)
		}
	}
	return all, nil
}

// algorithms is SignatureAlgorithms as text.
func (s *storage) algorithms() []string {
	known, _ := s.SignatureAlgorithms(context.Background())
	all := make([]string, len(known))
	for i, algorithm := range known {
		all[i] = string(algorithm)
	}
	return all
}

// KeySet returns every configured key, so that tokens outlive a rotation.
func (s *storage) KeySet(context.Context) ([]op.Key, error) {
	keys := make([]op.Key, len(s.config.SigningKeys))
	for i, k := range s.config.SigningKeys {
		keys[i] = publicKey{k}
	}
	return keys, nil
}

// The rest belongs to flows this server doesn't have, or does itself.

// AuthorizeClientIDSecret belongs to the library's token endpoint.
func (s *storage) AuthorizeClientIDSecret(context.Context, string, string) error {
	return errUnsupported
}

// AuthRequestByCode belongs to the library's token endpoint.
func (s *storage) AuthRequestByCode(context.Context, string) (op.AuthRequest, error) {
	return nil, errUnsupported
}

// DeleteAuthRequest belongs to the library's token endpoint. A redeemed request is kept until it expires, to notice a replayed code.
func (s *storage) DeleteAuthRequest(context.Context, string) error { return errUnsupported }

// CreateAccessToken belongs to the library's token endpoint.
func (s *storage) CreateAccessToken(context.Context, op.TokenRequest) (string, time.Time, error) {
	return "", time.Time{}, errUnsupported
}

// CreateAccessAndRefreshTokens belongs to the library's token endpoint.
func (s *storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errUnsupported
}

// TokenRequestByRefreshToken belongs to the library's token endpoint.
func (s *storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, errUnsupported
}

// SetUserinfoFromToken belongs to the library's userinfo endpoint.
func (s *storage) SetUserinfoFromToken(context.Context, *oidc.UserInfo, string, string, string) error {
	return errUnsupported
}

// RevokeToken belongs to the library's token revocation. This server has its own.
func (s *storage) RevokeToken(context.Context, string, string, string) *oidc.Error {
	return oidc.ErrServerError().WithParent(errUnsupported)
}

// GetRefreshTokenInfo belongs to token revocation.
func (s *storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}

// SetIntrospectionFromToken belongs to token introspection.
func (s *storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return errUnsupported
}

// GetPrivateClaimsFromScopes belongs to JWT access tokens.
func (s *storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, errUnsupported
}

// GetKeyByIDAndClientID belongs to JWT client authentication.
func (s *storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errUnsupported
}

// ValidateJWTProfileScopes belongs to the JWT bearer grant.
func (s *storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errUnsupported
}
