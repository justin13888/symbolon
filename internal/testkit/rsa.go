package testkit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// RegisterRSA answers a registration with an RSA key whose modulus has size bytes, which nobody holds.
func RegisterRSA(t *testing.T, origin string, options any, size int) []byte {
	t.Helper()
	encode := func(v any) []byte {
		raw, err := webauthncbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	asked := options.(map[string]any)
	rp := sha256.Sum256([]byte(asked["rp"].(map[string]any)["id"].(string)))
	id := []byte("an RSA credential")
	data := append(rp[:], 0x45, 0, 0, 0, 0) // present, verified, with a credential
	data = append(data, make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(id))) //nolint:gosec // a constant
	data = append(data, id...)
	data = append(data, encode(map[int]any{1: 3, 3: -257, -1: bytes.Repeat([]byte{0xff}, size), -2: []byte{1, 0, 1}})...)

	text := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": asked["challenge"], "origin": origin})
	answer, _ := json.Marshal(map[string]any{
		"id": text(id), "rawId": text(id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    text(client),
			"attestationObject": text(encode(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})),
		},
	})
	return answer
}
