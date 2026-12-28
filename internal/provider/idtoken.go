package provider

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// tokenLifetime is how long ID and access tokens last. Access tokens are also checked against the store on use.
// Some apps renew five minutes early, so it must be longer than that.
const tokenLifetime = 10 * time.Minute

// methods says how people sign in (RFC 8176): a key, unlocked by a fingerprint, face or PIN.
var methods = []string{"pop", "mfa"}

// claims returns what the scopes allow the app to know.
func claims(person *accounts.Account, app *config.App, scopes []string) map[string]any {
	all := map[string]any{"sub": person.ID}
	if slices.Contains(scopes, scopeProfile) {
		all["name"], all["preferred_username"] = person.Name, person.Username
		if len(person.Attributes) > 0 {
			all["attributes"] = person.Attributes
		}
	}
	if slices.Contains(scopes, scopeEmail) {
		all["email"], all["email_verified"] = person.Email, true
	}
	if groups := person.Apps[app.ID]; len(groups) > 0 {
		all["groups"] = groups
	}
	return all
}

// Learned is what continuing to an app tells it about someone, and other apps through it. Both are empty for someone without access.
type Learned struct {
	// Learns is what the app's ID token says, by claim. No answer at /userinfo says more.
	Learns map[string]any `json:"learns,omitempty"`
	// Through is what the apps in its audience are told when they ask about its access tokens.
	Through []Through `json:"through,omitempty"`
}

// Through is an app that takes another's access tokens.
type Through struct {
	App    string `json:"app"`
	Learns Told   `json:"learns"`
}

// Learned returns what the page shows someone before they continue, from the functions that tell the apps.
func (p *Provider) Learned(person *accounts.Account, app *config.App, scopes []string) (all Learned) {
	if person.CanUse(app.ID) {
		all.Learns = learns(person, app, scopes)
	}
	for _, id := range app.Audience {
		if told := tells(person, app, id, scopes); told != nil {
			all.Through = append(all.Through, Through{p.config.App(id).Name, *told})
		}
	}
	return all
}

// learns returns what an ID token tells an app about someone.
func learns(person *accounts.Account, app *config.App, scopes []string) map[string]any {
	all := claims(person, app, scopes)
	if app.TellApps { // not at /userinfo, whose answer anyone with an access token can read
		all["apps"] = slices.Sorted(maps.Keys(person.Apps))
	}
	return all
}

// idToken says who signed in to the app, and when (OpenID Connect Core section 2). It holds the claims too, since some apps read only
// that. code and nonce are empty when the app renews.
func (p *Provider) idToken(app *config.App, g *store.Grant, person *accounts.Account, access, code, nonce string) (string, error) {
	algorithm, now := app.Algorithm(), time.Now()
	all := learns(person, app, g.Scopes)
	maps.Copy(all, map[string]any{
		"iss": p.config.Issuer, "aud": []string{app.ID}, "azp": app.ID, "client_id": app.ID, "amr": methods,
		"iat": now.Unix(), "exp": now.Add(tokenLifetime).Unix(), "auth_time": g.Created / 1000, // when the passkey was used
		"at_hash": half(algorithm, access), "sid": store.SID(g.Session, app.ID),
	})
	if code != "" {
		all["c_hash"] = half(algorithm, code)
	}
	if nonce != "" {
		all["nonce"] = nonce
	}
	return p.sign(app, "JWT", all)
}

// sign makes a token for an app, with the key for its algorithm. kind is the header's typ, which tells one sort of token from another.
func (p *Provider) sign(app *config.App, kind jose.ContentType, claims map[string]any) (string, error) {
	key := p.config.SigningKey(app.Algorithm())
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: key.Algorithm, Key: jose.JSONWebKey{Key: key.Signer, KeyID: key.ID}}, new(jose.SignerOptions).WithType(kind))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// half returns the first half of a text's hash, by which an ID token names a code or access token (OpenID Connect Core section
// 3.1.3.6). The hash is the one that the signature uses.
func half(algorithm jose.SignatureAlgorithm, text string) string {
	if algorithm == jose.EdDSA {
		sum := sha512.Sum512([]byte(text))
		return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
	}
	sum := sha256.Sum256([]byte(text)) // for RS256, the only other
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// hint is what counts in an ID token that an app sends back.
type hint struct {
	Issuer string `json:"iss"`
	Person string `json:"sub"`
	App    string `json:"azp"`
	// Events is there only in a logout token, which proves nothing about who is signed in.
	Events any `json:"events"`
}

// readHint checks that this server signed an ID token. An expired one will do: it only says whom the app means.
func (p *Provider) readHint(text string) (hint, error) {
	token, err := jwt.ParseSigned(text, p.algorithms())
	if err != nil {
		return hint{}, err
	}
	for _, key := range p.config.SigningKeys {
		var said hint
		if token.Claims(key.Public(), &said) == nil && said.Issuer == p.config.Issuer && said.Events == nil {
			return said, nil
		}
	}
	return hint{}, errors.New("not an ID token of this server's")
}

// algorithms returns those that some app's ID tokens may have.
func (p *Provider) algorithms() []jose.SignatureAlgorithm {
	var all []jose.SignatureAlgorithm
	for _, key := range p.config.SigningKeys {
		if !slices.Contains(all, key.Algorithm) {
			all = append(all, key.Algorithm)
		}
	}
	return all
}

// keys publishes every configured key, so that tokens outlive a rotation.
func (p *Provider) keys(w http.ResponseWriter, r *http.Request) {
	all := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, key := range p.config.SigningKeys {
		all.Keys = append(all.Keys, jose.JSONWebKey{Key: key.Public(), KeyID: key.ID, Algorithm: string(key.Algorithm), Use: "sig"})
	}
	answer(w, r, all)
}
