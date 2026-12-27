package provider

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// algorithms are what apps may sign with.
var algorithms = []jose.SignatureAlgorithm{jose.EdDSA}

const (
	// ahead is how far in the future something may be signed, since an app's clock may be fast. FAPI 2.0 asks for at least
	// 10 seconds and at most 60.
	ahead = 30 * time.Second
	// longestAssertion is how long an app's proof of who it is may last. Each works once, and is remembered for as long.
	longestAssertion = 10 * time.Minute
)

// refuse answers an app that asked for something it doesn't get.
func (p *Provider) refuse(w http.ResponseWriter, r *http.Request, err error) {
	id, _, basic := r.BasicAuth()
	if !basic {
		id = r.PostFormValue("client_id")
	}
	p.count(id, err)
	var known *oidc.Error
	if errors.Is(err, store.ErrBusy) {
		tooMany(w)
		return
	}
	if errors.As(err, &known) && known.ErrorType == oidc.InvalidClient && r.Header.Get("Authorization") != "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="apps"`) // RFC 6749 section 5.2
	}
	op.RequestError(w, r, err, nil)
}

// tooMany asks an app to try again, with the same proof if it likes.
func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, store.ErrBusy.Error(), http.StatusTooManyRequests)
}

// readForm parses a form that an app posted. A parameter that's there twice could mean one thing here and another elsewhere,
// and one in the address ends up in logs.
func readForm(r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return oidc.ErrInvalidRequest().WithDescription("can't read the form")
	}
	if r.URL.RawQuery != "" {
		return oidc.ErrInvalidRequest().WithDescription("send everything in the form, not in the address")
	}
	return once(r.PostForm)
}

// once refuses a parameter that's there twice (RFC 6749 section 3.1), also in another case, since the library ignores that.
func once(sent url.Values) error {
	seen := map[string]bool{}
	for name, values := range sent {
		if len(values) > 1 || seen[lower(name)] {
			return because(repeated, oidc.ErrInvalidRequest().WithDescription("%.40q is there more than once", name))
		}
		seen[lower(name)] = true
	}
	return nil
}

// lower returns the name that the library takes a parameter's for.
func lower(name string) string {
	return strings.ToLower(strings.ToUpper(name)) // both, since the library takes ſ for s
}

// known returns parameters that once let through, by the names that the library takes theirs for.
func known(sent url.Values) url.Values {
	all := url.Values{}
	for name, values := range sent {
		all[lower(name)] = values
	}
	return all
}

// credentials returns the ID and secret a client sent, in the header or the form but not both.
func credentials(r *http.Request) (id, secret string, err error) {
	id, secret, basic := r.BasicAuth()
	if !basic {
		return r.PostFormValue("client_id"), r.PostFormValue("client_secret"), nil
	}
	if r.PostFormValue("client_secret") != "" {
		return "", "", errTwoMethods
	}
	// RFC 6749 section 2.3.1 has both encoded as in a form.
	id, idErr := url.QueryUnescape(id)
	secret, secretErr := url.QueryUnescape(secret)
	if errors.Join(idErr, secretErr) != nil {
		return "", "", oidc.ErrInvalidClient().WithDescription("the header isn't encoded as in a form")
	}
	return id, secret, nil
}

// errTwoMethods refuses an app that proves itself twice: only one of the two would be checked.
var errTwoMethods = because(twoMethods, oidc.ErrInvalidRequest().WithDescription("client authentication must not use more than one method"))

// authenticate returns the app that sent a request, once it has proved itself in the one way it's configured for. A public app
// can't, so the caller decides whether its word will do.
func (p *Provider) authenticate(r *http.Request) (*config.App, error) {
	if r.PostFormValue("client_assertion") != "" || r.PostFormValue("client_assertion_type") != "" {
		return p.checkAssertion(r)
	}
	id, secret, err := credentials(r)
	if err != nil {
		return nil, err
	}
	app := p.storage.config.App(id)
	sum := sha256.Sum256([]byte(secret))
	switch {
	case app == nil || len(app.Keys) > 0:
	case app.Public && secret == "":
		p.weaker(app, public)
		p.storage.events.Use(authentications(app, "none", ""))
		return app, nil
	case !app.Public && subtle.ConstantTimeCompare(sum[:], app.SecretHash[:]) == 1:
		p.weaker(app, withSecret)
		p.storage.events.Use(authentications(app, "secret", ""))
		return app, nil
	}
	return nil, because(wrongCredentials, oidc.ErrInvalidClient().WithDescription("unknown app, or the wrong proof of it"))
}

// assertion is what an app signs to prove itself (RFC 7523).
type assertion struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	// Audience can't be a list: FAPI 2.0 takes only this server's issuer, alone.
	Audience  string           `json:"aud"`
	ID        string           `json:"jti"`
	Expires   *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	Issued    *jwt.NumericDate `json:"iat"`
}

// checkAssertion returns the app that signed the request's client assertion.
func (p *Provider) checkAssertion(r *http.Request) (*config.App, error) {
	wrong := func(why reason, text string) error {
		return because(why, oidc.ErrInvalidClient().WithDescription("client_assertion: %s", text))
	}
	if r.Header.Get("Authorization") != "" || r.PostFormValue("client_secret") != "" {
		return nil, errTwoMethods
	}
	if r.PostFormValue("client_assertion_type") != oidc.ClientAssertionTypeJWTAssertion {
		return nil, wrong(assertionMalformed, "unknown type")
	}
	token, err := jwt.ParseSigned(r.PostFormValue("client_assertion"), algorithms)
	if err != nil {
		return nil, wrong(assertionMalformed, "must be a JWT signed with EdDSA")
	}
	var claims assertion
	if err := token.UnsafeClaimsWithoutVerification(&claims); err != nil { // only to find the app whose keys to check it with
		return nil, wrong(assertionMalformed, "can't read the claims; aud must be one string")
	}
	app := p.storage.config.App(claims.Subject)
	if app == nil || !signedBy(token, app) {
		return nil, wrong(assertionWrongKey, "no such app, or not signed with its key")
	}
	now := time.Now()
	switch id := r.PostFormValue("client_id"); {
	case claims.Issuer != app.ID || id != "" && id != app.ID:
		return nil, wrong(assertionClaims, "iss, sub and client_id must be the same")
	case claims.Audience != p.storage.config.Issuer:
		return nil, wrong(assertionClaims, "aud must be the issuer")
	case claims.ID == "":
		return nil, wrong(assertionClaims, "jti is required")
	case claims.Expires == nil || !now.Before(claims.Expires.Time()):
		return nil, wrong(assertionTime, "expired, or without exp")
	case claims.Expires.Time().After(now.Add(longestAssertion + ahead)):
		return nil, wrong(assertionTime, "exp is too far away")
	case claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(ahead)), claims.Issued != nil && claims.Issued.Time().After(now.Add(ahead)):
		return nil, wrong(assertionTime, "from the future")
	}
	if err := p.useOnce(r.Context(), "assertion "+app.ID+" "+claims.ID, claims.Expires.Time(), wrong(assertionReplayed, "already used")); err != nil {
		return nil, err
	}
	p.storage.events.Use(authentications(app, "key", token.Headers[0].Algorithm))
	return app, nil
}

// signedBy reports whether one of the app's keys signed the token.
func signedBy(token *jwt.JSONWebToken, app *config.App) bool {
	for _, key := range app.Keys {
		if token.Claims(key) == nil {
			return true
		}
	}
	return false
}

// useOnce returns the error used if this was used before. It must be refused for its age from expires on.
func (p *Provider) useOnce(ctx context.Context, id string, expires time.Time, used error) error {
	err := p.storage.store.UseProof(ctx, id, expires)
	if errors.Is(err, store.ErrUsed) {
		p.storage.events.Record(ctx, telemetry.ProofReplayed)
		return used
	}
	return p.storage.fault(ctx, err)
}
