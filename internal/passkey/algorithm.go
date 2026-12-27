package passkey

import (
	"encoding/json"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// kinds are what passkeys may sign with, the preferred first. Only those offered are asked for in a new passkey. The others
// are here for their names, and passkeys that have them, or a kind that isn't listed, still sign in.
var kinds = []struct {
	id      webauthncose.COSEAlgorithmIdentifier
	name    string
	offered bool
}{
	{webauthncose.AlgEdDSA, "EdDSA", true},
	{webauthncose.AlgES256, "ES256", true}, // most phones: their hardware does only this
	{webauthncose.AlgRS256, "RS256", true}, // devices that have nothing else
	{webauthncose.AlgES384, "ES384", false},
	{webauthncose.AlgES512, "ES512", false},
	{webauthncose.AlgPS256, "PS256", false},
}

// Algorithms are the names that metrics use.
var Algorithms = func() (all []string) {
	for _, kind := range kinds {
		all = append(all, kind.name)
	}
	return append(all, "other")
}()

// offered returns what a device may choose from for a new passkey, instead of the library's list, which an update may change.
func offered() (all []protocol.CredentialParameter) {
	for _, kind := range kinds {
		if kind.offered {
			all = append(all, protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: kind.id})
		}
	}
	return all
}

// uses names the count of sign-ins with an algorithm.
func uses(algorithm string) string {
	return telemetry.Series("symbolon_passkey_uses_total", "alg", algorithm)
}

// algorithm returns the name of what a public key's private half signs with.
func algorithm(public []byte) string {
	key := webauthncose.PublicKeyData{}
	if err := webauthncbor.Unmarshal(public, &key); err == nil {
		for _, kind := range kinds {
			if int64(kind.id) == key.Algorithm {
				return kind.name
			}
		}
	}
	return "other"
}

// Count returns how many passkeys there are of each algorithm.
func Count(all []facts.Passkey) map[string]int {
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
