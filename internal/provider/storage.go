package provider

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
func (s *storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	if asking, ok := ctx.Value(asking{}).(*string); ok {
		*asking = id
	}
	if app := s.config.App(id); app != nil {
		return client{app}, nil
	}
	return nil, oidc.ErrInvalidClient().WithDescription("unknown client")
}

// AuthorizeClientIDSecret checks an app's secret in constant time.
func (s *storage) AuthorizeClientIDSecret(_ context.Context, id, secret string) error {
	sum := sha256.Sum256([]byte(secret))
	app := s.config.App(id)
	if app == nil || app.Public || subtle.ConstantTimeCompare(sum[:], app.SecretHash[:]) != 1 {
		return oidc.ErrInvalidClient().WithDescription("wrong client ID or secret")
	}
	return nil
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
	switch {
	case app == nil:
		return nil, oidc.ErrInvalidClient()
	case !slices.Contains(r.Scopes, oidc.ScopeOpenID):
		return nil, oidc.ErrInvalidScope().WithDescription("openid is required")
	case r.ResponseMode != "" && r.ResponseMode != oidc.ResponseModeQuery:
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_mode=query is supported")
	case r.CodeChallenge == "" && !app.LegacyWithoutPKCE:
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge is required")
	case r.CodeChallenge != "" && r.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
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
	if errors.Is(err, store.ErrNotFound) {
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

// AuthRequestByCode uses the code up, whatever the library decides next.
func (s *storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	id, raw, grant, err := s.store.Redeem(ctx, code)
	if errors.Is(err, store.ErrUsed) {
		s.events.Record(ctx, telemetry.CodeReplayed)
	}
	if err != nil {
		return nil, s.fault(ctx, err)
	}
	person, err := s.person(ctx, grant)
	if err != nil {
		return nil, err
	}
	request, err := parse(id, raw, grant)
	request.person = person
	return request, err
}

// DeleteAuthRequest does nothing: a redeemed request is kept until it expires, to notice a replayed code.
func (s *storage) DeleteAuthRequest(context.Context, string) error { return nil }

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

// CreateAccessToken records a token that ends no later than its grant.
func (s *storage) CreateAccessToken(ctx context.Context, r op.TokenRequest) (string, time.Time, error) {
	g, _, err := grantOf(r)
	if err != nil {
		return "", time.Time{}, err
	}
	expires := expiry(g)
	id, err := s.store.CreateToken(ctx, g.ID, expires)
	return id, expires, s.ended(ctx, err)
}

// CreateAccessAndRefreshTokens gives a grant its first refresh token, or a new one for the one just used.
func (s *storage) CreateAccessAndRefreshTokens(ctx context.Context, r op.TokenRequest, current string) (string, string, time.Time, error) {
	g, _, err := grantOf(r)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if current == "" {
		id, expires, err := s.CreateAccessToken(ctx, r)
		if err != nil {
			return "", "", time.Time{}, err
		}
		token, err := s.store.CreateRefresh(ctx, g.ID)
		return id, token, expires, s.ended(ctx, err)
	}
	expires := expiry(g)
	id, next, err := s.store.Renew(ctx, current, expires)
	if errors.Is(err, store.ErrNotFound) { // used by another request since this one began
		return "", "", time.Time{}, s.reused(ctx, current)
	}
	return id, next, expires, s.fault(ctx, err)
}

// reused ends what a refresh token that was already used gave out: either the app or someone who copied it has the next
// one, and nothing tells them apart. RFC 9700 section 4.14.2 asks for this.
func (s *storage) reused(ctx context.Context, token string) error {
	asking, ok := ctx.Value(asking{}).(*string)
	if !ok {
		return oidc.ErrInvalidGrant()
	}
	app := *asking
	person, err := s.store.EndReused(ctx, token, app)
	if err == nil {
		s.events.Record(ctx, telemetry.RefreshReused, "person", person, "app", app)
		return oidc.ErrInvalidGrant()
	}
	return s.ended(ctx, err)
}

// TokenRequestByRefreshToken returns what a refresh token grants, if its person still has access.
func (s *storage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	g, err := s.store.ByRefresh(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return nil, s.reused(ctx, token)
	}
	if err != nil {
		return nil, s.fault(ctx, err)
	}
	person, err := s.person(ctx, g)
	if err != nil {
		return nil, err
	}
	return &refresh{g, g.Scopes, person}, nil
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

// SetUserinfoFromToken fills in the userinfo answer, if the token still holds.
func (s *storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, id, _, _ string) error {
	g, err := s.store.ByToken(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return oidc.ErrAccessDenied().WithDescription("access token has ended")
	}
	if err != nil {
		return s.fault(ctx, err)
	}
	person, err := s.person(ctx, g)
	if err != nil {
		return err
	}
	claims(info, person, s.config.App(g.App), g.Scopes)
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
type key struct{ config *config.Config }

// SignatureAlgorithm returns the key's algorithm.
func (k key) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }

// Key returns the private key.
func (k key) Key() any { return k.config.SigningKeys[0] }

// ID returns the name ID tokens give for the key.
func (k key) ID() string { return config.KeyID(k.config.SigningKeys[0]) }

// publicKey is a key apps check ID tokens with.
type publicKey struct {
	id  string
	key any
}

// ID returns the name ID tokens give for the key.
func (k publicKey) ID() string { return k.id }

// Algorithm returns the key's algorithm.
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }

// Use says the key is for signatures.
func (k publicKey) Use() string { return "sig" }

// Key returns the public half.
func (k publicKey) Key() any { return k.key }

// SigningKey returns the first configured key.
func (s *storage) SigningKey(context.Context) (op.SigningKey, error) { return key{s.config}, nil }

// SignatureAlgorithms returns the one algorithm every OpenID Connect app supports.
func (s *storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet returns every configured key, so that tokens outlive a rotation.
func (s *storage) KeySet(context.Context) ([]op.Key, error) {
	keys := make([]op.Key, len(s.config.SigningKeys))
	for i, k := range s.config.SigningKeys {
		keys[i] = publicKey{config.KeyID(k), &k.PublicKey}
	}
	return keys, nil
}

// The rest belongs to flows this server doesn't have.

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
