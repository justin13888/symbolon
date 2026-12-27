package hybrid

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// FuzzParse tries a text as both halves of a key. What's accepted has one way to be written, and never prints its secret.
func FuzzParse(f *testing.F) {
	key, err := newPrivateKey(bytes.Repeat([]byte{1}, 64))
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"", key.Encode(), " " + key.Public().String() + "\n", key.Encode()[:40] + "\r\n" + key.Encode()[40:], publicPrefix + key.Encode(), privatePrefix, publicPrefix + "AA=="} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		trimmed := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(text)) // the decoder skips line breaks
		if private, err := ParsePrivateKey(text); err == nil {
			if private.Encode() != trimmed {
				t.Fatalf("a private key is also written %q", private.Encode())
			}
			if _, err := ParsePublicKey(private.Public().String()); err != nil {
				t.Fatalf("its public half can't be read: %v", err)
			}
		} else if strings.Contains(err.Error(), "symbolon-private-v1.A") {
			t.Fatalf("the error has the key: %v", err)
		}
		if public, err := ParsePublicKey(text); err == nil {
			if public.String() != trimmed {
				t.Fatalf("a public key is also written %q", public)
			}
			if err := public.Verify("test", nil, make([]byte, SignatureSize)); !errors.Is(err, ErrSignature) {
				t.Fatalf("nothing's signature holds: %v", err)
			}
		}
	})
}
