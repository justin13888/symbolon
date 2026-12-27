package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

const browser = "browser"

func setup(t *testing.T) *Service {
	t.Helper()
	c := testkit.Servers(t, 1)[0]
	s, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := errors.Join(s.Trust(t.Context(), c.LineKey, c.RPID), s.Learn(t.Context(), testkit.Seed(t), nil)); err != nil {
		t.Fatal(err)
	}
	service, err := New(c, s, &telemetry.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// permit makes a link.
func permit(t *testing.T, s *Service, person string) store.Permit {
	t.Helper()
	secret := rand.Text()
	if err := s.store.NewInvite(t.Context(), person, false, secret, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	return store.Permit{Invite: secret}
}

func register(t *testing.T, s *Service, person string) *testkit.Passkey {
	t.Helper()
	p, by := testkit.NewPasskey(), permit(t, s, person)
	prompt, err := s.Register(t.Context(), browser, person, by, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Add(t.Context(), browser, by, prompt.ID, "key", p.Register(t, testkit.Portal, prompt.Options))
	if err != nil || got != person {
		t.Fatalf("registered for %q: %v", got, err)
	}
	pending, err := s.store.Pending(t.Context())
	if err != nil || len(pending) != 1 {
		t.Fatalf("%d wait, %v", len(pending), err)
	}
	if _, err := s.store.Enter(t.Context(), testkit.Sign(t, pending[0].Line)); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name            string
		origin, purpose string
		browser         string
		change          func(*testkit.Passkey)
		ok              bool
	}{
		{"on the sign-in page", testkit.Issuer, "a", browser, nil, true},
		{"on the portal", testkit.Portal, "a", browser, nil, true},
		{"on another site", "https://evil.example.com", "a", browser, nil, false},
		{"for another purpose", testkit.Issuer, "b", browser, nil, false},
		{"in another browser", testkit.Issuer, "a", "other", nil, false},
		{"without verifying the user", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserNotVerified = true }, false},
		{"on a page that isn't embedded", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"crossOrigin": false} }, true},
		{"embedded in another site", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"crossOrigin": true} }, false},
		{"embedded in a site it names", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			p.Page = map[string]any{"crossOrigin": true, "topOrigin": "https://evil.example.com"}
		}, false},
		{"embedded in the portal", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			p.Page = map[string]any{"crossOrigin": true, "topOrigin": testkit.Portal}
		}, false},
		{"claiming another person", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("2") }, false},
		{"claiming a machine", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("3") }, false},
		{"claiming nobody", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("9") }, false},
		{"not registered", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			*p = *testkit.NewPasskey()
			p.Options.UserHandle = []byte("1")
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := setup(t)
			p := register(t, s, "1")
			register(t, s, "2")
			if tt.change != nil {
				tt.change(p)
			}
			prompt, err := s.Ask(t.Context(), browser, "", "a")
			if err != nil {
				t.Fatal(err)
			}
			answer := p.Answer(t, tt.origin, prompt.Options)
			person, _, err := s.Check(t.Context(), tt.browser, tt.purpose, prompt.ID, answer)
			if tt.ok {
				if err != nil || person.ID != "1" {
					t.Fatalf("got %+v, %v", person, err)
				}
				if _, _, err = s.Check(t.Context(), tt.browser, tt.purpose, prompt.ID, answer); err == nil {
					t.Error("the same answer worked twice")
				}
			}
			if !errors.Is(err, ErrRefused) {
				t.Errorf("got %v, want %v", err, ErrRefused)
			}
		})
	}
}

func TestOnlyKnownTransportsAreKept(t *testing.T) {
	got := knownTransports([]protocol.AuthenticatorTransport{"usb", "made-up", "internal", "usb"})
	if want := []protocol.AuthenticatorTransport{"internal", "usb"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The device keeps what it creates, so it isn't asked to make what would be refused.
func TestNoPromptForWhoIsBlocked(t *testing.T) {
	s := setup(t)
	by := permit(t, s, "1")
	if err := s.store.Block(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(t.Context(), browser, "1", by, false); !errors.Is(err, store.ErrBlocked) {
		t.Errorf("got %v", err)
	}
}

func TestAddNeedsItsPermit(t *testing.T) {
	s := setup(t)
	p := testkit.NewPasskey()
	prompt, err := s.Register(t.Context(), browser, "1", permit(t, s, "1"), false)
	if err != nil {
		t.Fatal(err)
	}
	answer := p.Register(t, testkit.Portal, prompt.Options)
	if _, err := s.Add(t.Context(), browser, permit(t, s, "1"), prompt.ID, "key", answer); !errors.Is(err, ErrRefused) {
		t.Errorf("got %v, want %v", err, ErrRefused)
	}
}

// Each further kind is one more way in, so an update of the library mustn't add one.
func TestOnlyOurAlgorithmsAreOffered(t *testing.T) {
	s := setup(t)
	prompt, err := s.Register(t.Context(), browser, "1", permit(t, s, "1"), false)
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.CredentialParameter{{Type: "public-key", Algorithm: -8}, {Type: "public-key", Algorithm: -7}, {Type: "public-key", Algorithm: -257}}
	if !slices.Equal(prompt.Options.Parameters, want) {
		t.Errorf("got %v, want %v", prompt.Options.Parameters, want)
	}
	if prompt.Options.Attestation != protocol.PreferNoAttestation {
		t.Errorf("asks for attestation %q", prompt.Options.Attestation)
	}
}

// Servers before 0.7 offered all of these, and whoever has one must still get in.
func TestEveryKindFromBeforeSignsIn(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	pss := func(hash crypto.Hash) crypto.SignerOpts {
		return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
	}
	tests := []struct {
		name string
		id   webauthncose.COSEAlgorithmIdentifier
		key  crypto.Signer
		how  crypto.SignerOpts
	}{
		{"EdDSA", webauthncose.AlgEdDSA, ed, crypto.Hash(0)},
		{"ES256", webauthncose.AlgES256, ec(elliptic.P256()), crypto.SHA256},
		{"ES384", webauthncose.AlgES384, ec(elliptic.P384()), crypto.SHA384},
		{"ES512", webauthncose.AlgES512, ec(elliptic.P521()), crypto.SHA512},
		{"RS256", webauthncose.AlgRS256, rs, crypto.SHA256},
		{"RS384", webauthncose.AlgRS384, rs, crypto.SHA384},
		{"RS512", webauthncose.AlgRS512, rs, crypto.SHA512},
		{"PS256", webauthncose.AlgPS256, rs, pss(crypto.SHA256)},
		{"PS384", webauthncose.AlgPS384, rs, pss(crypto.SHA384)},
		{"PS512", webauthncose.AlgPS512, rs, pss(crypto.SHA512)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, p := setup(t), testkit.NewPasskey()
			p.Options.UserHandle = []byte("1")
			p.Sign = func(message []byte) []byte {
				if hash := tt.how.HashFunc(); hash != 0 {
					h := hash.New()
					h.Write(message)
					message = h.Sum(nil)
				}
				signature, err := tt.key.Sign(rand.Reader, message, tt.how)
				if err != nil {
					t.Fatal(err)
				}
				return signature
			}
			raw, err := json.Marshal(webauthn.Credential{ID: p.ID(), PublicKey: public(t, tt.id, tt.key.Public())})
			if err != nil {
				t.Fatal(err)
			}
			held := facts.Passkey{ID: p.ID(), Person: "1", Name: "key", Credential: string(raw)}
			if err := s.store.SuggestPasskey(t.Context(), held, permit(t, s, "1")); err != nil {
				t.Fatal(err)
			}
			pending, err := s.store.Pending(t.Context())
			if err != nil || len(pending) != 1 {
				t.Fatalf("%d wait, %v", len(pending), err)
			}
			if _, err := s.store.Enter(t.Context(), testkit.Sign(t, pending[0].Line)); err != nil {
				t.Fatal(err)
			}
			prompt, err := s.Ask(t.Context(), browser, "", "a")
			if err != nil {
				t.Fatal(err)
			}
			if person, _, err := s.Check(t.Context(), browser, "a", prompt.ID, p.Answer(t, testkit.Issuer, prompt.Options)); err != nil || person.ID != "1" {
				t.Errorf("got %+v, %v", person, err)
			}
			want := tt.name
			if !slices.Contains(Algorithms, want) {
				want = "other"
			}
			if got := Count([]facts.Passkey{held}); got[want] != 1 {
				t.Errorf("counted as %v, want %s", got, want)
			}
		})
	}
}

// public returns a public key as a passkey sends it.
func public(t *testing.T, algorithm webauthncose.COSEAlgorithmIdentifier, key crypto.PublicKey) []byte {
	t.Helper()
	data := webauthncose.PublicKeyData{Algorithm: int64(algorithm)}
	var all any
	switch key := key.(type) {
	case ed25519.PublicKey:
		data.KeyType = 1
		all = webauthncose.OKPPublicKeyData{PublicKeyData: data, Curve: 6, XCoord: key}
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		data.KeyType = 2
		half := len(point) / 2
		curve := map[elliptic.Curve]int64{elliptic.P256(): 1, elliptic.P384(): 2, elliptic.P521(): 3}[key.Curve]
		all = webauthncose.EC2PublicKeyData{PublicKeyData: data, Curve: curve, XCoord: point[1 : 1+half], YCoord: point[1+half:]}
	case *rsa.PublicKey:
		data.KeyType = 3
		all = webauthncose.RSAPublicKeyData{PublicKeyData: data, Modulus: key.N.Bytes(), Exponent: []byte{1, 0, 1}}
	}
	raw, err := webauthncbor.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
