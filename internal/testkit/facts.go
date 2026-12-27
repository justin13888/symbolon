package testkit

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

// RPID is what every configuration here has as rp_id.
const RPID = "example.com"

// LineKey is one line key for all tests of one package.
var LineKey = sync.OnceValue(func() *hybrid.PrivateKey {
	key, err := hybrid.GenerateKey()
	if err != nil {
		panic(err)
	}
	return key
})

// MadeUp is a line key of another scheme, both halves in one, which signs quickly and always the same. It's worth nothing but for tests.
type MadeUp string

// String is the public half, which gives the key away.
func (k MadeUp) String() string { return "made-up." + string(k) }

// Sign returns as many bytes as a real signature has.
func (k MadeUp) Sign(purpose string, message []byte) ([]byte, error) {
	sum := sha512.Sum512([]byte(string(k) + "\x00" + purpose + "\x00" + string(message)))
	return bytes.Repeat(sum[:], hybrid.SignatureSize)[:hybrid.SignatureSize], nil
}

// Verify fails unless Sign returns this signature.
func (k MadeUp) Verify(purpose string, message, signature []byte) error {
	if want, _ := k.Sign(purpose, message); !bytes.Equal(want, signature) {
		return hybrid.ErrSignature
	}
	return nil
}

// clock has each line come after the last.
var clock struct {
	sync.Mutex
	last int64
}

// Sign signs a line with LineKey, later than every line before.
func Sign(t testing.TB, l facts.Line) facts.Line { return SignWith(t, LineKey(), l) }

// SignWith is Sign with another key.
func SignWith(t testing.TB, key facts.Signer, l facts.Line) facts.Line {
	t.Helper()
	clock.Lock()
	defer clock.Unlock()
	l.Audience = RPID
	signed, err := facts.Sign(key, l, time.Now(), clock.last, facts.MaxLifetime)
	if err != nil {
		t.Fatal(err)
	}
	clock.last = signed.Time
	return *signed
}

// Later returns a line of a made-up later version, which nothing here can read.
func Later(t testing.TB, key facts.Signer, content string) string {
	t.Helper()
	const version = "symbolon-line-v3"
	signature, err := key.Sign(version, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	return version + "." + base64.RawURLEncoding.EncodeToString([]byte(content)) + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// Seed returns the lines that make Accounts.
func Seed(t testing.TB) []facts.Line {
	t.Helper()
	var all []facts.Line
	for _, a := range Accounts() {
		all = append(all, Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &a}))
	}
	return all
}

// FakePasskey returns a passkey that a line can give someone, but nobody can use.
func FakePasskey(person, id string) facts.Passkey {
	raw, _ := json.Marshal(map[string][]byte{"id": []byte(id), "publicKey": []byte("public " + id)}) // bytes always marshal
	return facts.Passkey{ID: []byte(id), Person: person, Name: id, Credential: string(raw), Created: 1}
}

// BlockID returns an ID in the form of a block's, for a name that's easy to read.
func BlockID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return base32.StdEncoding.EncodeToString(sum[:])[:26]
}
