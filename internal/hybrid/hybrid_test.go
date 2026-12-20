package hybrid

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
)

func TestSignature(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := GenerateKey()
	message := []byte("message")
	good, err := key.Sign("test", message)
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := other.Sign("test", message)
	split := ed25519.SignatureSize

	tests := []struct {
		name, purpose string
		message       []byte
		signature     []byte
		want          error
	}{
		{"valid", "test", message, good, nil},
		{"other purpose", "other", message, good, ErrSignature},
		{"other message", "test", []byte("massage"), good, ErrSignature},
		{"other key", "test", message, foreign, ErrSignature},
		{"only Ed25519 valid", "test", message, join(good[:split], foreign[split:]), ErrSignature},
		{"only ML-DSA valid", "test", message, join(foreign[:split], good[split:]), ErrSignature},
		{"ML-DSA missing", "test", message, good[:split], ErrSignature},
		{"trailing byte", "test", message, join(good, []byte{0}), ErrSignature},
		{"empty", "test", message, nil, ErrSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := key.Public().Verify(tt.purpose, tt.message, tt.signature); !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestKeyText(t *testing.T) {
	key, _ := GenerateKey()
	private, err := ParsePrivateKey(key.Encode() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(key.Public().String())
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := private.Sign("test", nil)
	if err := public.Verify("test", nil, signature); err != nil {
		t.Error(err)
	}
	if _, err := ParsePublicKey(key.Encode()); err == nil {
		t.Error("a private key parsed as a public one")
	}
	if got := fmt.Sprintf("%v", key); got != "hybrid private key" {
		t.Errorf("formatting a private key printed %q", got)
	}
}

func join(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }
