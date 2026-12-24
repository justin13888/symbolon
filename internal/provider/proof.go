package provider

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// proofAge is how old a proof may be. Someone who takes one before it gets here can use it for that long, and ahead on top if
// the app's clock is fast. This server has no nonces, which would shorten that at the price of a second request each time.
const proofAge = time.Minute

// proof is a valid DPoP proof (RFC 9449): whoever sent the request holds a key. It counts once use has said so.
type proof struct {
	// Key is the key's thumbprint, which tokens are bound to.
	Key string

	algorithm string
	id        string
	expires   time.Time
}

// proofClaims are what a DPoP proof says.
type proofClaims struct {
	ID     string           `json:"jti"`
	Method string           `json:"htm"`
	URL    string           `json:"htu"`
	Issued *jwt.NumericDate `json:"iat"`
	// Token is the hash of the access token beside it.
	Token string `json:"ath"`
}

// badProof is the error for a proof that proves nothing.
func badProof(why reason, text string) error {
	return because(why, &oidc.Error{ErrorType: "invalid_dpop_proof", Description: "DPoP: " + text})
}

// readProof checks the request's DPoP proof, and returns nil if it has none. It must name the access token that came with it, if any.
func (p *Provider) readProof(r *http.Request, token string) (*proof, error) {
	sent := r.Header.Values("DPoP")
	if len(sent) == 0 {
		return nil, nil //nolint:nilnil // the caller decides whether it's needed
	}
	if len(sent) > 1 {
		return nil, badProof(proofMalformed, "send one proof")
	}
	parsed, err := jwt.ParseSigned(sent[0], algorithms)
	if err != nil {
		return nil, badProof(proofMalformed, "must be a JWT signed with EdDSA")
	}
	header := parsed.Headers[0]
	if header.ExtraHeaders[jose.HeaderType] != "dpop+jwt" || header.JSONWebKey == nil || !header.JSONWebKey.IsPublic() {
		return nil, badProof(proofMalformed, "typ must be dpop+jwt, and jwk a public key")
	}
	var claims proofClaims
	if err := parsed.Claims(header.JSONWebKey.Key, &claims); err != nil {
		return nil, badProof(proofMalformed, "not signed with the key in it")
	}
	hash := sha256.Sum256([]byte(token))
	now := time.Now()
	switch {
	case claims.ID == "":
		return nil, badProof(proofMalformed, "jti is required")
	case claims.Method != r.Method:
		return nil, badProof(proofElsewhere, "htm is another method")
	case !sameURL(claims.URL, p.storage.config.Issuer+r.URL.Path):
		return nil, badProof(proofElsewhere, "htu is another address")
	case claims.Issued == nil || now.Sub(claims.Issued.Time()) >= proofAge || claims.Issued.Time().Sub(now) > ahead:
		return nil, badProof(proofTime, "iat is too far from this server's time")
	case token != "" && claims.Token != base64.RawURLEncoding.EncodeToString(hash[:]):
		return nil, badProof(proofElsewhere, "ath is another access token")
	}
	thumbprint, err := header.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, badProof(proofMalformed, "jwk is unusable")
	}
	key := base64.RawURLEncoding.EncodeToString(thumbprint)
	return &proof{key, header.Algorithm, "proof " + key + " " + claims.ID, claims.Issued.Time().Add(proofAge)}, nil
}

// use uses up a proof for app. Do it once the request is known to be good otherwise, so that a stranger's writes nothing.
func (p *Provider) use(ctx context.Context, app *config.App, sent *proof) error {
	if sent == nil {
		return nil
	}
	if err := p.useOnce(ctx, sent.id, sent.expires, badProof(proofReplayed, "already used")); err != nil {
		return err
	}
	p.storage.events.Use(proofs(app, sent.algorithm))
	return nil
}

// Of the requests that someone can repeat for as long as they hold a token, so many may wait to write at once, and so many of
// one person's. They share the writer with sign-ins and with blocking someone.
const (
	mostProving = 8
	eachProving = 2
)

// queue lets a few requests wait, and turns the rest away.
type queue struct {
	mu      sync.Mutex
	waiting map[string]int
	all     int
}

// take does the work for who, or returns ErrBusy at once.
func (q *queue) take(who string, do func() error) error {
	q.mu.Lock()
	if q.all >= mostProving || q.waiting[who] >= eachProving {
		q.mu.Unlock()
		return store.ErrBusy
	}
	if q.waiting == nil {
		q.waiting = map[string]int{}
	}
	q.waiting[who]++
	q.all++
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.all--
		if q.waiting[who]--; q.waiting[who] == 0 {
			delete(q.waiting, who)
		}
	}()
	return do()
}

// thumbprint returns the key that a proof binds a token to, or nothing.
func (sent *proof) thumbprint() string {
	if sent == nil {
		return ""
	}
	return sent.Key
}

// sameURL reports whether a proof's address is this one, leaving out the query and what RFC 3986 calls equal.
func sameURL(claimed, own string) bool {
	u, err := url.Parse(claimed)
	if err != nil {
		return false
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, map[string]string{"https": ":443", "http": ":80"}[scheme])
	return u.User == nil && scheme+"://"+host+u.EscapedPath() == own
}
