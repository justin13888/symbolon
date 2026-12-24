package config

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"

	"github.com/go-jose/go-jose/v4"
)

// keyTypes are the algorithms that ID tokens can be signed with, and the type of key each takes. Another one needs a line here, a case
// in loadSigningKey, and nothing in a request, the store or the pages.
var keyTypes = map[jose.SignatureAlgorithm]string{jose.EdDSA: "Ed25519", jose.RS256: "RSA"}

// SigningKey signs ID tokens. Its type decides the algorithm, so that no key serves two (RFC 8725 section 3.1).
type SigningKey struct {
	crypto.Signer
	// ID names the key by its public half.
	ID        string
	Algorithm jose.SignatureAlgorithm
}

// loadSigningKey reads a signing key, and refuses a weak one.
func loadSigningKey(path string) (*SigningKey, error) {
	text, err := os.ReadFile(path) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PKCS #8 PEM file")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	switch key := parsed.(type) {
	case ed25519.PrivateKey:
		return &SigningKey{key, keyID(key.Public().(ed25519.PublicKey)), jose.EdDSA}, nil
	case *rsa.PrivateKey:
		if key.N.BitLen() >= 3072 {
			return &SigningKey{key, keyID(x509.MarshalPKCS1PublicKey(&key.PublicKey)), jose.RS256}, nil
		}
	}
	return nil, errors.New("must be Ed25519, or RSA with at least 3072 bits")
}

// keyID names a key by its encoded public half.
func keyID(public []byte) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:8])
}

// SigningKey returns the first key for an algorithm, which is the one that signs, or nil.
func (c *Config) SigningKey(algorithm jose.SignatureAlgorithm) *SigningKey {
	for _, key := range c.SigningKeys {
		if key.Algorithm == algorithm {
			return key
		}
	}
	return nil
}

// parseAppKey reads an app's public key from its JWK. An error never repeats the text, which may be the private key.
func parseAppKey(text string) (ed25519.PublicKey, error) {
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON([]byte(text)); err != nil {
		return nil, errors.New("not a JSON Web Key")
	}
	public, ok := key.Key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("must be the public half of an Ed25519 key")
	}
	return public, nil
}
