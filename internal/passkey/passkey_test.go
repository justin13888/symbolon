package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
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
		{"without anyone there", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserNotPresent = true }, false},
		{"as an answer about a new passkey", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"type": "webauthn.create"} }, false},
		{"to another prompt", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"challenge": strings.Repeat("A", 43)} }, false},
		{"with a wrong signature", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Sign = func([]byte) []byte { return []byte("x") } }, false},
		{"suddenly synced", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.BackupEligible = true }, false},
		{"synced, though it can't be", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.BackupState = true }, false},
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

// A device signs which name it answered for, whatever the page around it says.
func TestAnswersAreForOurName(t *testing.T) {
	s := setup(t)
	p, by := register(t, s, "1"), permit(t, s, "1")
	sign, err := s.Ask(t.Context(), browser, "", "a")
	if err != nil {
		t.Fatal(err)
	}
	sign.Options.RelyingPartyID = "example.org"
	if _, _, err := s.Check(t.Context(), browser, "a", sign.ID, p.Answer(t, testkit.Issuer, sign.Options)); !errors.Is(err, ErrRefused) {
		t.Errorf("signing in: got %v", err)
	}
	add, err := s.Register(t.Context(), browser, "1", by, false)
	if err != nil {
		t.Fatal(err)
	}
	add.Options.RelyingParty.ID = "example.org"
	if _, err := s.Add(t.Context(), browser, by, add.ID, "key", testkit.NewPasskey().Register(t, testkit.Portal, add.Options)); !errors.Is(err, ErrRefused) {
		t.Errorf("a new passkey: got %v", err)
	}
}

// Whoever could guess a challenge could have it signed before it's asked.
func TestPromptsAreRandom(t *testing.T) {
	s := setup(t)
	seen := map[string]bool{}
	for range 100 {
		prompt, err := s.Ask(t.Context(), browser, "", "a")
		if err != nil {
			t.Fatal(err)
		}
		if len(prompt.Options.Challenge) < 16 || seen[string(prompt.Options.Challenge)] {
			t.Fatalf("a weak challenge: %x", prompt.Options.Challenge)
		}
		seen[string(prompt.Options.Challenge)] = true
		if len(prompt.Options.AllowedCredentials) != 0 || len(prompt.Options.Hints) != 0 || prompt.Options.UserVerification != protocol.VerificationRequired {
			t.Fatalf("it leaves passkeys out, or doesn't ask for the person: %+v", prompt.Options)
		}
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

// add answers a prompt for a new passkey for person 1, after change.
func add(t *testing.T, p *testkit.Passkey, change func(object map[string]any)) error {
	t.Helper()
	s := setup(t)
	by := permit(t, s, "1")
	prompt, err := s.Register(t.Context(), browser, "1", by, false)
	if err != nil {
		t.Fatal(err)
	}
	var answer map[string]any
	if err := json.Unmarshal(p.Register(t, testkit.Portal, prompt.Options), &answer); err != nil {
		t.Fatal(err)
	}
	response := answer["response"].(map[string]any)
	raw, err := base64.RawURLEncoding.DecodeString(response["attestationObject"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := webauthncbor.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	change(object)
	if data, ok := object["authData"].([]byte); ok { // the answer names the passkey too
		length := int(data[53])<<8 | int(data[54])
		id := base64.RawURLEncoding.EncodeToString(data[55 : 55+length])
		answer["id"], answer["rawId"] = id, id
	}
	if raw, err = webauthncbor.Marshal(object); err != nil {
		t.Fatal(err)
	}
	response["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
	sent, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Add(t.Context(), browser, by, prompt.ID, "key", sent)
	return err
}

// The library refuses each of these statements, so a passkey that's taken shows that it never saw one.
func TestAttestationIsNeverRead(t *testing.T) {
	for _, format := range []protocol.AttestationFormat{
		protocol.AttestationFormatPacked, protocol.AttestationFormatTPM, protocol.AttestationFormatAndroidKey,
		protocol.AttestationFormatAndroidSafetyNet, protocol.AttestationFormatFIDOUniversalSecondFactor, protocol.AttestationFormatApple,
		protocol.AttestationFormatCompound, protocol.AttestationFormatNone, "made-up",
	} {
		for name, statement := range map[string]any{
			"text":         "x",
			"wrong fields": map[string]any{"alg": "x", "sig": 1, "x5c": []any{[]byte("x")}, "ver": 2, "response": "x"},
			"a list":       []any{map[string]any{"fmt": "packed", "attStmt": map[string]any{"alg": "x"}}},
		} {
			t.Run(string(format)+" with "+name, func(t *testing.T) {
				if err := add(t, testkit.NewPasskey(), func(object map[string]any) { object["fmt"], object["attStmt"] = format, statement }); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// Without its attestation, everything else about a new passkey is still checked.
func TestAddRefuses(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// public puts another key in the place of the passkey's, which comes last.
	public := func(replace any) func(map[string]any) {
		return func(object map[string]any) {
			raw, err := webauthncbor.Marshal(replace)
			if err != nil {
				t.Fatal(err)
			}
			data := object["authData"].([]byte)
			const id = 32 + 1 + 4 + 16 + 2 + 32 // the RP ID's hash, flags, count, AAGUID, length and ID
			object["authData"] = append(data[:id:id], raw...)
		}
	}
	rs := func(algorithm webauthncose.COSEAlgorithmIdentifier, modulus []byte) any {
		return webauthncose.RSAPublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{KeyType: 3, Algorithm: int64(algorithm)}, Modulus: modulus, Exponent: []byte{1, 0, 1},
		}
	}
	nothing := func(map[string]any) {}
	// flags sets what the device says of itself: 1 is someone there, 4 is that it checked who, 8 that it may be synced, 16 that it is.
	flags := func(set byte) func(map[string]any) {
		return func(object map[string]any) { object["authData"].([]byte)[32] = 64 | set }
	}
	// named gives the passkey an ID of a length.
	named := func(length int) func(map[string]any) {
		return func(object map[string]any) {
			data := object["authData"].([]byte)
			const before = 32 + 1 + 4 + 16
			id := append([]byte{byte(length >> 8), byte(length)}, bytes.Repeat([]byte("x"), length)...)
			object["authData"] = slices.Concat(data[:before], id, data[before+2+32:])
		}
	}
	tests := []struct {
		name   string
		page   map[string]any
		change func(map[string]any)
		ok     bool
	}{
		{"nothing", nil, nothing, true},
		{"a page that isn't embedded", map[string]any{"crossOrigin": false}, nothing, true},
		{"a page embedded in another site", map[string]any{"crossOrigin": true}, nothing, false},
		{"a page embedded in the portal", map[string]any{"crossOrigin": true, "topOrigin": testkit.Portal}, nothing, false},
		{"another origin", map[string]any{"origin": "https://evil.example.com"}, nothing, false},
		{"an answer about signing in", map[string]any{"type": "webauthn.get"}, nothing, false},
		{"another prompt", map[string]any{"challenge": strings.Repeat("A", 43)}, nothing, false},
		{"someone there, whom it checked", nil, flags(1 | 4), true},
		{"nobody there", nil, flags(4), false},
		{"someone there, whom it didn't check", nil, flags(1), false},
		{"synced", nil, flags(1 | 4 | 8 | 16), true},
		{"synced, though it can't be", nil, flags(1 | 4 | 16), false},
		{"a long ID", nil, named(1023), true},
		{"an ID that's too long", nil, named(1024), false},
		{"RS256", nil, public(rs(webauthncose.AlgRS256, key.N.Bytes())), true},
		{"PS256, which isn't offered", nil, public(rs(webauthncose.AlgPS256, key.N.Bytes())), false},
		{"a huge key", nil, public(rs(webauthncose.AlgRS256, bytes.Repeat([]byte{255}, maxKey))), false},
		{"no data", nil, func(object map[string]any) { delete(object, "authData") }, false},
		{"data of another type", nil, func(object map[string]any) { object["authData"] = "x" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testkit.NewPasskey()
			p.Page = tt.page
			if err := add(t, p, tt.change); tt.ok && err != nil || !tt.ok && !errors.Is(err, ErrRefused) {
				t.Errorf("got %v", err)
			}
		})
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
