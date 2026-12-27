package provider

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

// fuzzed returns a provider on an empty database.
func fuzzed(f *testing.F) *Provider {
	f.Helper()
	c := testkit.Servers(f, 1)[0]
	s, err := store.Open(f.Context(), c.Database)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = s.Close() })
	p, err := New(c, s, &telemetry.Recorder{})
	if err != nil {
		f.Fatal(err)
	}
	return p
}

// sealed signs a JWT whose header is any text. In the claims NOW is the time, LATER a minute after it, and ONCE is never the same.
func sealed(key ed25519.PrivateKey, header, claims string) string {
	now := time.Now().Unix()
	claims = strings.NewReplacer("NOW", fmt.Sprint(now), "LATER", fmt.Sprint(now+60), "ONCE", rand.Text()).Replace(claims)
	text := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	return text + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(text)))
}

// FuzzProof has someone with a key of their own write any header and claims in a DPoP proof. What's accepted names that key.
func FuzzProof(f *testing.F) {
	p := fuzzed(f)
	mine := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	jwk := testkit.JWK(mine.Public().(ed25519.PublicKey))
	theirs := testkit.JWK(testkit.AppKey.Public().(ed25519.PublicKey))
	print, err := (&jose.JSONWebKey{Key: mine.Public()}).Thumbprint(crypto.SHA256)
	if err != nil {
		f.Fatal(err)
	}
	thumbprint := base64.RawURLEncoding.EncodeToString(print)
	header := `{"alg":"EdDSA","typ":"dpop+jwt","jwk":` + jwk + `}`
	claims := `{"jti":"x","htm":"POST","htu":"` + testkit.Issuer + `/oauth/token","iat":NOW}`
	f.Add(header, claims)
	f.Add(strings.Replace(header, jwk, theirs, 1), claims)
	f.Add(strings.Replace(header, "EdDSA", "none", 1), claims)
	f.Add(`{"alg":"EdDSA","typ":"dpop+jwt","crit":["exp"],"jwk":`+jwk+`}`, claims)
	f.Add(header, strings.Replace(claims, "NOW", "1", 1))
	f.Add(header, strings.Replace(claims, "https://", "HTTPS://", 1))
	f.Fuzz(func(t *testing.T, header, claims string) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token", nil)
		r.Header["Dpop"] = []string{sealed(mine, header, claims)}
		sent, err := p.readProof(r, "")
		if err != nil {
			return
		}
		if left := time.Until(sent.expires); sent.Key != thumbprint || left <= 0 || left > proofAge+ahead {
			t.Fatalf("got %+v", sent)
		}
		// Nor does it count beside an access token that it doesn't name, or anywhere else.
		var said struct{ Ath any }
		if _, err := p.readProof(r, "token"); err == nil && (json.Unmarshal([]byte(strings.ReplaceAll(claims, "NOW", "1")), &said) != nil || said.Ath == nil) {
			t.Fatal("it needs no ath")
		}
		r.Method = http.MethodGet
		if _, err := p.readProof(r, ""); err == nil {
			t.Fatal("it counts for another method")
		}
		r.Method, r.URL.Path = http.MethodPost, "/oauth/par"
		if _, err := p.readProof(r, ""); err == nil {
			t.Fatal("it counts at another address")
		}
	})
}

// FuzzAssertion has an app write any header and claims in its proof of who it is, and a stranger the same.
func FuzzAssertion(f *testing.F) {
	p := fuzzed(f)
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	const header = `{"alg":"EdDSA"}`
	claims := `{"iss":"ledger","sub":"ledger","aud":"` + testkit.Issuer + `","jti":"ONCE","exp":LATER}`
	f.Add(header, claims)
	f.Add(header, strings.Replace(claims, `"sub":"ledger"`, `"sub":"notes"`, 1))
	f.Add(header, strings.Replace(claims, `"jti"`, `"nbf":NOW,"iat":NOW,"jti"`, 1))
	f.Add(header, strings.Replace(claims, `"`+testkit.Issuer+`"`, `["`+testkit.Issuer+`"]`, 1))
	f.Add(`{"alg":"HS256"}`, claims)
	f.Add(`{"alg":"EdDSA","jwk":`+testkit.JWK(stranger.Public().(ed25519.PublicKey))+`}`, claims)
	f.Fuzz(func(t *testing.T, header, claims string) {
		check := func(assertion string) (string, error) {
			form := url.Values{"client_assertion_type": {oidc.ClientAssertionTypeJWTAssertion}, "client_assertion": {assertion}}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testkit.Issuer+"/oauth/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			app, err := p.authenticate(r)
			if err != nil {
				return "", err
			}
			return app.ID, nil
		}
		if app, err := check(sealed(stranger, header, claims)); err == nil {
			t.Fatalf("a stranger is %s", app)
		}
		signed := sealed(testkit.AppKey, header, claims)
		app, err := check(signed)
		if err != nil {
			return
		}
		if app != "ledger" {
			t.Fatalf("ledger is %s", app)
		}
		if _, err := check(signed); err == nil {
			t.Fatal("it counts twice")
		}
	})
}
