// Package testkit gives tests a working configuration and a software passkey.
package testkit

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/descope/virtualwebauthn"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
)

// The servers, app and people in the configuration.
const (
	Issuer  = "https://auth.example.com"
	Portal  = "https://account.example.com"
	Replica = "https://auth2.example.com"
	Secret  = "0123456789abcdef0123456789abcdef"

	people = `
[[person]]
id = "1"
username = "ada"
name = "Ada"
email = "ada@example.com"
admin = true
apps = { notes = ["editor"], short = [] }

[[person]]
id = "2"
username = "ben"
name = "Ben"
email = "ben@example.com"
`
)

// signing is one RSA key for all tests, since making one is slow.
var signing = sync.OnceValue(func() []byte {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
})

// Keys are the private halves of what the configurations trust.
type Keys struct {
	Recovery, Sync *hybrid.PrivateKey
}

// Configs returns a portal's configuration and its replica's. A test that syncs sets the target's URL.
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
	if keys.Recovery, err = hybrid.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if keys.Sync, err = hybrid.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	secret := write("secret", Secret)
	common := fmt.Sprintf(`
rp_id = "example.com"
session = "12h"
people = %q
signing_keys = [%q]
`, write("people.toml", people), write("signing.pem", string(signing())))
	apps := fmt.Sprintf(`
[brand]
name = "Example"
[[app]]
id = "notes"
name = "Notes"
secret = %q
redirect_uris = ["https://notes.example.com/callback"]
post_logout_redirect_uris = ["https://notes.example.com/"]
[[app]]
id = "short"
name = "Short"
secret = %q
session = "1ms"
without_pkce = true
redirect_uris = ["https://short.example.com/callback"]
`, secret, secret)
	load := func(name, issuer, role string) *config.Config {
		c, err := config.Load(write(name+".toml", fmt.Sprintf("issuer = %q\ndatabase = %q\n", issuer, filepath.Join(dir, name+".db"))+common+apps+role))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	portal = load("portal", Issuer, fmt.Sprintf("[portal]\nurl = %q\nrecovery_key = %q\n[portal.replica]\nissuer = %q\nurl = %q\nkey = %q\n",
		Portal, keys.Recovery.Public(), Replica, "http://replica.invalid/sync", write("sync.key", keys.Sync.Encode())))
	replica = load("replica", Replica, fmt.Sprintf("[replica]\nkey = %q\n", keys.Sync.Public()))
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
