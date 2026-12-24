// Package testkit gives tests a working configuration and a software passkey.
package testkit

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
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
	Replica = "https://auth2.example.com"
	Secret  = "0123456789abcdef0123456789abcdef"
)

// Issuer is the sign-in server's address. The OpenID Foundation's suite needs one with a port.
var Issuer = cmp.Or(os.Getenv("TEST_ISSUER"), "https://auth.example.com")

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
			Secrets: []accounts.Secret{{Hash: hex.EncodeToString(sum[:]), Expires: time.Now().Add(time.Hour).UTC()}},
		},
	}
}

// Seed saves Accounts with save. The ID it gives for each line is unique.
func Seed(t *testing.T, save func(a accounts.Account, line string) error) {
	t.Helper()
	for _, a := range Accounts() {
		if err := save(a, "seed "+a.ID); err != nil {
			t.Fatal(err)
		}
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

// Keys are the private halves of what the configurations trust.
type Keys struct {
	Line, Sync, Replica *hybrid.PrivateKey
}

// Configs returns a portal's configuration and its replica's. A test that syncs sets the target's address.
func Configs(t *testing.T) (portal, replica *config.Config, keys Keys) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var err error
	if keys.Line, err = hybrid.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if keys.Sync, err = hybrid.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if keys.Replica, err = hybrid.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(Secret))
	secret := hex.EncodeToString(sum[:])
	common := fmt.Sprintf(`
rp_id = "example.com"
session = "12h"
signing_keys = [%q, %q]
`, write("signing.pem", SigningKey()), write("rsa.pem", signing()))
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
	load := func(name, issuer, role string) *config.Config {
		c, err := config.Load(write(name+".toml", fmt.Sprintf("issuer = %q\ndatabase = %q\n", issuer, filepath.Join(dir, name+".db"))+common+apps+role))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	portal = load("portal", Issuer, fmt.Sprintf("[portal]\nurl = %q\nline_key = %q\n[portal.replica]\nissuer = %q\naddress = %q\nkey = %q\nreplica_key = %q\n",
		Portal, keys.Line.Public(), Replica, "replica.invalid:9443", write("sync.key", keys.Sync.Encode()), keys.Replica.Public()))
	replica = load("replica", Replica, fmt.Sprintf("[replica]\nkey = %q\nportal_key = %q\n", write("replica.key", keys.Replica.Encode()), keys.Sync.Public()))
	return portal, replica, keys
}

// Passkey is a software passkey.
type Passkey struct {
	// Options change how it answers.
	Options    virtualwebauthn.AuthenticatorOptions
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
	return []byte(virtualwebauthn.CreateAttestationResponse(party(origin, parsed.RelyingPartyID),
		virtualwebauthn.NewAuthenticatorWithOptions(p.Options), p.credential, *parsed))
}

// Answer answers a sign-in prompt on a page at origin.
func (p *Passkey) Answer(t *testing.T, origin string, options any) []byte {
	t.Helper()
	parsed, err := virtualwebauthn.ParseAssertionOptions(text(t, options))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(virtualwebauthn.CreateAssertionResponse(party(origin, parsed.RelyingPartyID),
		virtualwebauthn.NewAuthenticatorWithOptions(p.Options), p.credential, *parsed))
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
