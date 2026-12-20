// Package hybrid signs messages with Ed25519 and ML-DSA-65 together. A signature is valid only if both are.
package hybrid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// privatePrefix marks a private key's text, so that it's never mistaken for the public half.
	privatePrefix = "symbolon-private-v1."
	// publicPrefix marks a public key's text.
	publicPrefix = "symbolon-public-v1."

	// SignatureSize is an Ed25519 signature followed by an ML-DSA-65 one.
	SignatureSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
)

// encoding is how keys are written as text.
var encoding = base64.RawURLEncoding.Strict()

// ErrSignature is returned when either signature is missing or wrong.
var ErrSignature = errors.New("invalid signature")

// PrivateKey holds one key of each algorithm.
type PrivateKey struct {
	seeds   []byte
	classic ed25519.PrivateKey
	quantum *mldsa.PrivateKey
}

// PublicKey verifies what the matching PrivateKey signed.
type PublicKey struct {
	classic ed25519.PublicKey
	quantum *mldsa.PublicKey
}

// GenerateKey returns a new random key.
func GenerateKey() (*PrivateKey, error) {
	seeds := make([]byte, ed25519.SeedSize+mldsa.PrivateKeySize)
	rand.Read(seeds)
	return newPrivateKey(seeds)
}

// newPrivateKey derives both key pairs from their seeds.
func newPrivateKey(seeds []byte) (*PrivateKey, error) {
	if len(seeds) != ed25519.SeedSize+mldsa.PrivateKeySize {
		return nil, errors.New("private key has the wrong length")
	}
	quantum, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seeds[ed25519.SeedSize:])
	if err != nil {
		return nil, err
	}
	return &PrivateKey{seeds, ed25519.NewKeyFromSeed(seeds[:ed25519.SeedSize]), quantum}, nil
}

// ParsePrivateKey reads the form Encode returns.
func ParsePrivateKey(s string) (*PrivateKey, error) {
	seeds, err := decode(s, privatePrefix)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	return newPrivateKey(seeds)
}

// ParsePublicKey reads the form String returns.
func ParsePublicKey(s string) (*PublicKey, error) {
	raw, err := decode(s, publicPrefix)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize+mldsa.MLDSA65PublicKeySize {
		return nil, errors.New("public key has the wrong length")
	}
	quantum, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[ed25519.PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return &PublicKey{ed25519.PublicKey(raw[:ed25519.PublicKeySize]), quantum}, nil
}

// decode removes the prefix and returns the bytes, if there are exactly as many as expected.
func decode(s, prefix string) ([]byte, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(s), prefix)
	if !ok {
		return nil, fmt.Errorf("doesn't start with %q", prefix)
	}
	return encoding.DecodeString(body)
}

// String keeps the key out of logs; Encode returns it.
func (k *PrivateKey) String() string { return "hybrid private key" }

// Encode returns the secret text form.
func (k *PrivateKey) Encode() string {
	return privatePrefix + encoding.EncodeToString(k.seeds)
}

// Public returns the key that verifies k's signatures.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{k.classic.Public().(ed25519.PublicKey), k.quantum.PublicKey()}
}

// String returns the key's text, as a configuration holds it.
func (k *PublicKey) String() string {
	return publicPrefix + encoding.EncodeToString(append([]byte(k.classic), k.quantum.Bytes()...))
}

// Sign signs message for one purpose. A signature made for one purpose never verifies for another.
func (k *PrivateKey) Sign(purpose string, message []byte) ([]byte, error) {
	classic, err := k.classic.Sign(nil, message, &ed25519.Options{Context: purpose})
	if err != nil {
		return nil, err
	}
	quantum, err := k.quantum.Sign(nil, message, &mldsa.Options{Context: purpose})
	if err != nil {
		return nil, err
	}
	return append(classic, quantum...), nil
}

// Verify returns ErrSignature unless both signatures are valid for purpose and message.
func (k *PublicKey) Verify(purpose string, message, signature []byte) error {
	if len(signature) != SignatureSize {
		return ErrSignature
	}
	classic, quantum := signature[:ed25519.SignatureSize], signature[ed25519.SignatureSize:]
	if ed25519.VerifyWithOptions(k.classic, message, classic, &ed25519.Options{Context: purpose}) != nil {
		return ErrSignature
	}
	if mldsa.Verify(k.quantum, message, quantum, &mldsa.Options{Context: purpose}) != nil {
		return ErrSignature
	}
	return nil
}
