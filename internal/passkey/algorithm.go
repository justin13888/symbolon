package passkey

import (
	"encoding/json"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// names are what passkeys may sign with, which the device decides. Phones mostly do ES256, since their hardware does only that.
var names = map[webauthncose.COSEAlgorithmIdentifier]string{
	webauthncose.AlgES256: "ES256", webauthncose.AlgES384: "ES384", webauthncose.AlgES512: "ES512", webauthncose.AlgEdDSA: "EdDSA",
	webauthncose.AlgRS256: "RS256", webauthncose.AlgPS256: "PS256",
}

// Algorithms are the names that metrics use.
var Algorithms = []string{"ES256", "ES384", "ES512", "EdDSA", "RS256", "PS256", "other"}

// uses names the count of sign-ins with an algorithm.
func uses(algorithm string) string {
	return telemetry.Series("symbolon_passkey_uses_total", "alg", algorithm)
}

// algorithm returns the name of what a public key's private half signs with.
func algorithm(public []byte) string {
	key := webauthncose.PublicKeyData{}
	if err := webauthncbor.Unmarshal(public, &key); err == nil && names[webauthncose.COSEAlgorithmIdentifier(key.Algorithm)] != "" {
		return names[webauthncose.COSEAlgorithmIdentifier(key.Algorithm)]
	}
	return "other"
}

// Count returns how many passkeys there are of each algorithm.
func Count(all []store.Passkey) map[string]int {
	counts := map[string]int{}
	for _, name := range Algorithms {
		counts[name] = 0
	}
	for _, one := range all {
		var credential webauthn.Credential
		_ = json.Unmarshal([]byte(one.Credential), &credential) // nothing left to read is "other"
		counts[algorithm(credential.PublicKey)]++
	}
	return counts
}
