package provider

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// algorithms are what apps may sign with.
var algorithms = []jose.SignatureAlgorithm{jose.EdDSA}

const (
	// assertionType is the only kind of proof with a signature (RFC 7523 section 2.2).
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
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
	p.count(r.Context(), id, err)
	var known *Error
	if errors.Is(err, store.ErrBusy) {
		tooMany(w)
		return
	}
	if errors.As(err, &known) && known.Code == invalidClient && r.Header.Get("Authorization") != "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="apps"`) // RFC 6749 section 5.2
	}
	tell(w, r, err)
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
		return refusal(invalidRequest, "can't read the form")
	}
	if r.URL.RawQuery != "" {
		return refusal(invalidRequest, "send everything in the form, not in the address")
	}
	return once(r.PostForm)
}

// once refuses a parameter that's there twice (RFC 6749 section 3.1), also in another case: which of the two counts is anyone's guess.
func once(sent url.Values) error {
	seen := map[string]bool{}
	for name, values := range sent {
		if len(values) > 1 || seen[lower(name)] {
			return because(repeated, refusal(invalidRequest, "%.40q is there more than once", name))
		}
		seen[lower(name)] = true
	}
	return nil
}

// lower returns the name that a parameter's is taken for.
func lower(name string) string {
	return strings.ToLower(strings.ToUpper(name)) // both, so that ſ is s
}

// known returns parameters that once let through, by the names that theirs are taken for.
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
		return "", "", refusal(invalidClient, "the header isn't encoded as in a form")
	}
	return id, secret, nil
}

// errTwoMethods refuses an app that proves itself twice: only one of the two would be checked.
var errTwoMethods = because(twoMethods, refusal(invalidRequest, "client authentication must not use more than one method"))

// authenticate returns the app that sent a request, once it has proved itself in the one way it's configured for. A public app
// can't, so the caller decides whether its word will do.
func (p *Provider) authenticate(r *http.Request) (*config.App, error) {
	if asserts(r) {
		return p.appByAssertion(r)
	}
	id, secret, err := credentials(r)
	if err != nil {
		return nil, err
	}
	app := p.config.App(id)
	sum := sha256.Sum256([]byte(secret))
	switch {
	case app == nil || len(app.Keys) > 0:
	case app.Public && secret == "":
		p.weaker(app, public)
		p.events.Use(authentications(app, "none", ""))
		return app, nil
	case !app.Public && subtle.ConstantTimeCompare(sum[:], app.SecretHash[:]) == 1:
		telemetry.Note(r.Context(), "app", app.ID, "by", app.ID)
		p.weaker(app, withSecret)
		p.events.Use(authentications(app, "secret", ""))
		return app, nil
	}
	return nil, because(wrongCredentials, refusal(invalidClient, "unknown app, or the wrong proof of it"))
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

// asserts reports whether a request comes with a client assertion.
func asserts(r *http.Request) bool {
	return r.PostFormValue("client_assertion") != "" || r.PostFormValue("client_assertion_type") != ""
}

// badAssertion is the error for a client assertion that proves nothing.
func badAssertion(why reason, text string) error {
	return because(why, refusal(invalidClient, "client_assertion: %s", text))
}

// readAssertion reads the request's client assertion. What it claims, such as whose keys to check it with, is worth nothing before
// checkAssertion.
func readAssertion(r *http.Request) (*jwt.JSONWebToken, *assertion, error) {
	if r.Header.Get("Authorization") != "" || r.PostFormValue("client_secret") != "" {
		return nil, nil, errTwoMethods
	}
	if r.PostFormValue("client_assertion_type") != assertionType {
		return nil, nil, badAssertion(assertionMalformed, "unknown type")
	}
	token, err := jwt.ParseSigned(r.PostFormValue("client_assertion"), algorithms)
	if err != nil {
		return nil, nil, badAssertion(assertionMalformed, "must be a JWT signed with EdDSA")
	}
	claims := &assertion{}
	if err := token.UnsafeClaimsWithoutVerification(claims); err != nil {
		return nil, nil, badAssertion(assertionMalformed, "can't read the claims; aud must be one string")
	}
	return token, claims, nil
}

// checkAssertion returns which of the keys, all of the claims' subject, signed a client assertion that counts here and now. Whoever takes it
// must still see to it that it counts once.
func (p *Provider) checkAssertion(r *http.Request, token *jwt.JSONWebToken, claims *assertion, keys []ed25519.PublicKey) (int, error) {
	signer := slices.IndexFunc(keys, func(key ed25519.PublicKey) bool { return token.Claims(key) == nil })
	now := time.Now()
	switch id := r.PostFormValue("client_id"); {
	case signer < 0:
		return 0, badAssertion(assertionWrongKey, "no such app, or not signed with its key")
	case claims.Issuer != claims.Subject || id != "" && id != claims.Subject:
		return 0, badAssertion(assertionClaims, "iss, sub and client_id must be the same")
	case claims.Audience != p.config.Issuer:
		return 0, badAssertion(assertionClaims, "aud must be the issuer")
	case claims.ID == "":
		return 0, badAssertion(assertionClaims, "jti is required")
	case claims.Expires == nil || !now.Before(claims.Expires.Time()):
		return 0, badAssertion(assertionTime, "expired, or without exp")
	case claims.Expires.Time().After(now.Add(longestAssertion + ahead)):
		return 0, badAssertion(assertionTime, "exp is too far away")
	case claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(ahead)), claims.Issued != nil && claims.Issued.Time().After(now.Add(ahead)):
		return 0, badAssertion(assertionTime, "from the future")
	}
	return signer, nil
}

// appByAssertion returns the app that signed the request's client assertion, which it uses up.
func (p *Provider) appByAssertion(r *http.Request) (*config.App, error) {
	token, claims, err := readAssertion(r)
	if err != nil {
		return nil, err
	}
	app := p.config.App(claims.Subject)
	if app == nil {
		app = &config.App{} // without a key
	}
	if _, err := p.checkAssertion(r, token, claims, app.Keys); err != nil {
		return nil, err
	}
	telemetry.Note(r.Context(), "app", app.ID, "by", app.ID)
	if err := p.useOnce(r.Context(), "assertion "+app.ID+" "+claims.ID, claims.Expires.Time(), badAssertion(assertionReplayed, "already used")); err != nil {
		return nil, err
	}
	p.events.Use(authentications(app, "key", token.Headers[0].Algorithm))
	return app, nil
}

// useOnce returns the error used if this was used before. It must be refused for its age from expires on.
func (p *Provider) useOnce(ctx context.Context, id string, expires time.Time, used error) error {
	err := p.store.UseProof(ctx, id, expires)
	if errors.Is(err, store.ErrUsed) {
		p.events.Record(ctx, telemetry.ProofReplayed)
		return used
	}
	return p.fault(ctx, err)
}
