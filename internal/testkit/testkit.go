// Package testkit gives tests a working configuration and a software passkey.
package testkit

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
)

// The servers, app and people in the configuration.
const (
	Portal  = "https://account.example.com"
	Other   = "https://auth2.example.com"
	Portal2 = "https://account2.example.com"
	Third   = "https://auth3.example.com"
	Portal3 = "https://account3.example.com"
	Secret  = "0123456789abcdef0123456789abcdef"
)

// Issuer is the sign-in server's address. The OpenID Foundation's suite needs one with a port.
var Issuer = cmp.Or(os.Getenv("TEST_ISSUER"), "https://auth.example.com")

// expires is when the machine's secret ends, the same at every call.
var expires = time.Now().Add(24 * time.Hour).UTC()

// Accounts returns an admin who may use every app, a person with no app, and a machine whose secret is Secret.
func Accounts() []accounts.Account {
	sum := sha256.Sum256([]byte(Secret))
	return []accounts.Account{
		{
			ID: "1", Username: "ada", Name: "Ada", Email: "ada@example.com", Admin: true,
			Apps: map[string][]string{"notes": {"editor"}, "short": {}, "mail": {"owner"}, "phone": {}, "elsewhere": {}, "ledger": {"owner"}, "tablet": {}}, Attributes: map[string]string{"team": "engines"},
		},
		{ID: "2", Username: "ben", Name: "Ben", Email: "ben@example.com"},
		{
			ID: "3", Username: "backup", Name: "Backup", Machine: true, Apps: map[string][]string{"notes": {"reader"}},
			Secrets: []accounts.Secret{{Hash: hex.EncodeToString(sum[:]), Expires: expires}},
		},
	}
}

// AppKey is the private key of the app "ledger", which has every strict default.
var AppKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

// JWK returns a public key as the configuration wants it.
func JWK(key ed25519.PublicKey) string {
	text, err := jose.JSONWebKey{Key: key}.MarshalJSON()
	if err != nil {
		panic(err)
	}
	return string(text)
}

// SigningKey returns a new Ed25519 key as PEM.
func SigningKey() string {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	return encode(key)
}

// encode returns a private key as PEM.
func encode(key any) string {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// signing is one RSA key for all tests, since making one is slow.
var signing = sync.OnceValue(func() string {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		panic(err)
	}
	return encode(key)
})

// Configs returns the configurations of two servers that are peers. A test that has them talk sets the addresses.
func Configs(t *testing.T) (first, second *config.Config) {
	t.Helper()
	all := Servers(t, 2)
	return all[0], all[1]
}

// Servers returns the configurations of up to three servers, each a peer of the others.
func Servers(t testing.TB, count int) []*config.Config {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	sum := sha256.Sum256([]byte(Secret))
	secret := hex.EncodeToString(sum[:])
	common := fmt.Sprintf(`
rp_id = "example.com"
session = "12h"
line_key = %q
signing_keys = [%q, %q]
`, LineKey().Public(), write("signing.pem", SigningKey()), write("rsa.pem", signing()))
	apps := fmt.Sprintf(`
[brand]
name = "Example"
[[app]]
id = "notes"
name = "Notes"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "RS256"
secret_sha256 = %q
redirect_uris = ["https://notes.example.com/callback"]
post_logout_redirect_uris = ["https://notes.example.com/"]
[[app]]
id = "short"
name = "Short"
secret_sha256 = %q
session = "1ms"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "EdDSA"
legacy_without_pkce = true
redirect_uris = ["https://short.example.com/callback"]
[[app]]
id = "mail"
name = "Mail"
legacy_without_par = false
legacy_without_dpop = false
id_token_algorithm = "EdDSA"
secret_sha256 = %q
redirect_uris = ["https://mail.example.com/callback"]
[[app]]
id = "phone"
name = "Phone"
public = true
legacy_without_dpop = true
id_token_algorithm = "RS256"
audience = ["mail"]
tell_apps = true
redirect_uris = ["http://127.0.0.1/", "com.example.phone:/callback"]
[[app]]
id = "ledger"
name = "Ledger"
keys = ['%s']
audience = ["mail"]
redirect_uris = ["https://ledger.example.com/callback"]
[[app]]
id = "tablet"
name = "Tablet"
public = true
legacy_without_dpop = false
id_token_algorithm = "EdDSA"
redirect_uris = ["http://127.0.0.1/"]
`, secret, secret, secret, JWK(AppKey.Public().(ed25519.PublicKey)))
	places := []struct{ issuer, portal string }{{Issuer, Portal}, {Other, Portal2}, {Third, Portal3}}[:count]
	keys := make([]*hybrid.PrivateKey, count)
	for i := range keys {
		var err error
		if keys[i], err = hybrid.GenerateKey(); err != nil {
			t.Fatal(err)
		}
	}
	all := make([]*config.Config, count)
	for i, own := range places {
		role := fmt.Sprintf("[portal]\nurl = %q\n", own.portal)
		if count > 1 {
			role += fmt.Sprintf("[link]\nkey = %q\n", write(fmt.Sprintf("link%d.key", i), keys[i].Encode()))
		}
		for j, peer := range places {
			if i != j {
				role += fmt.Sprintf("[[peer]]\nissuer = %q\naddress = \"peer.invalid:9443\"\nkey = %q\nportal = %q\n", peer.issuer, keys[j].Public(), peer.portal)
			}
		}
		text := fmt.Sprintf("issuer = %q\ndatabase = %q\n", own.issuer, filepath.Join(dir, fmt.Sprintf("%d.db", i))) + common + apps + role
		c, err := config.Load(write(fmt.Sprintf("%d.toml", i), text))
		if err != nil {
			t.Fatal(err)
		}
		all[i] = c
	}
	return all
}

// Passkey is a software passkey.
type Passkey struct {
	// Options change how it answers.
	Options virtualwebauthn.AuthenticatorOptions
	// Page is what the browser says about the page besides its origin, such as "crossOrigin".
	Page map[string]any
	// Sign signs in place of the passkey's own ES256 key, unless it's nil.
	Sign       func(message []byte) []byte
	credential virtualwebauthn.Credential
}

// NewPasskey returns a passkey that isn't registered yet.
func NewPasskey() *Passkey {
	return &Passkey{credential: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)}
}

// Register answers a registration prompt on a page at origin.
func (p *Passkey) Register(t *testing.T, origin string, options any) []byte {
	t.Helper()
	parsed, err := virtualwebauthn.ParseAttestationOptions(text(t, options))
	if err != nil {
		t.Fatal(err)
	}
	p.Options.UserHandle = []byte(parsed.UserID)
	return p.finish(t, virtualwebauthn.CreateAttestationResponse(party(origin, parsed.RelyingPartyID),
		virtualwebauthn.NewAuthenticatorWithOptions(p.Options), p.credential, *parsed))
}

// Answer answers a sign-in prompt on a page at origin.
func (p *Passkey) Answer(t *testing.T, origin string, options any) []byte {
	t.Helper()
	parsed, err := virtualwebauthn.ParseAssertionOptions(text(t, options))
	if err != nil {
		t.Fatal(err)
	}
	return p.finish(t, virtualwebauthn.CreateAssertionResponse(party(origin, parsed.RelyingPartyID),
		virtualwebauthn.NewAuthenticatorWithOptions(p.Options), p.credential, *parsed))
}

// ID returns what names the passkey.
func (p *Passkey) ID() []byte { return p.credential.ID }

// Private returns the private key alone, so that a test can look for it where it must never be.
func (p *Passkey) Private() []byte {
	parsed, err := x509.ParsePKCS8PrivateKey(p.credential.Key.Data)
	if err != nil {
		panic(err)
	}
	raw, err := parsed.(*ecdsa.PrivateKey).Bytes()
	if err != nil {
		panic(err)
	}
	return raw
}

// finish adds Page to an answer, and signs a sign-in's again. An attestation's signature is left wrong.
func (p *Passkey) finish(t *testing.T, answer string) []byte {
	t.Helper()
	if p.Page == nil && p.Sign == nil {
		return []byte(answer)
	}
	var all map[string]any
	if err := json.Unmarshal([]byte(answer), &all); err != nil {
		t.Fatal(err)
	}
	response := all["response"].(map[string]any)
	read := func(name string) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(response[name].(string))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var page map[string]any
	if err := json.Unmarshal(read("clientDataJSON"), &page); err != nil {
		t.Fatal(err)
	}
	maps.Copy(page, p.Page)
	client := []byte(text(t, page))
	response["clientDataJSON"] = base64.RawURLEncoding.EncodeToString(client)
	if response["signature"] != nil {
		sum := sha256.Sum256(client)
		message := append(read("authenticatorData"), sum[:]...)
		sign := p.Sign
		if sign == nil {
			sign = p.sign
		}
		response["signature"] = base64.RawURLEncoding.EncodeToString(sign(message))
	}
	return []byte(text(t, all))
}

// sign signs with the passkey's own key.
func (p *Passkey) sign(message []byte) []byte {
	digest := sha256.Sum256(message)
	signature, err := p.credential.Key.Sign(digest[:])
	if err != nil {
		panic(err)
	}
	return signature
}

// party returns the relying party a virtual passkey signs for.
func party(origin, id string) virtualwebauthn.RelyingParty {
	return virtualwebauthn.RelyingParty{ID: id, Origin: strings.TrimSuffix(origin, "/")}
}

// text returns a value as JSON text.
func text(t *testing.T, options any) string {
	t.Helper()
	raw, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
