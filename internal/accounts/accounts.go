// Package accounts describes who and what may use this server: people with passkeys, and machines with secrets.
package accounts

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// maxSize bounds an account's JSON, which travels in a signed line and between servers.
const maxSize = 4 << 10

// Account is a person or a machine.
type Account struct {
	// ID is the subject apps see. It never changes and is never reused.
	ID       string `json:"id" toml:"id"`
	Username string `json:"username" toml:"username"`
	Name     string `json:"name" toml:"name"`
	Email    string `json:"email,omitempty" toml:"email,omitempty"`
	// Admin lets a person change accounts, block them and end sessions in the portal.
	Admin bool `json:"admin,omitempty" toml:"admin,omitempty"`
	// Machine accounts sign in with a secret, and have no passkeys or pages.
	Machine bool     `json:"machine,omitempty" toml:"machine,omitempty"`
	Secrets []Secret `json:"secrets,omitempty" toml:"secrets,omitempty"`
	// Apps maps each app the account may use to its groups in it.
	Apps map[string][]string `json:"apps,omitempty" toml:"apps,omitempty"`
	// Attributes are told to every app the account uses.
	Attributes map[string]string `json:"attributes,omitempty" toml:"attributes,omitempty"`

	// Partial means that it was read from JSON with something that this version doesn't know. Written again, it would lack that.
	Partial bool `json:"-" toml:"-"`
}

// UnmarshalJSON sets Partial too.
func (a *Account) UnmarshalJSON(raw []byte) (err error) {
	type plain Account
	a.Partial, err = Decode(raw, (*plain)(a))
	return err
}

// Decode reads JSON, and reports whether it has a field that T doesn't. Types with an UnmarshalJSON of their own look after theirs.
func Decode[T any](raw []byte, out *T) (partial bool, err error) {
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(out) == nil {
		return false, nil
	}
	*out = *new(T) // which may be half full
	return true, json.Unmarshal(raw, out)
}

// Secret is one of a machine's secrets. Two can overlap, to replace one without a gap.
type Secret struct {
	// Hash is the secret's SHA-256 in hex. The secret is random and long, so its hash may be seen.
	Hash    string    `json:"hash" toml:"hash"`
	Expires time.Time `json:"expires" toml:"expires"`
}

// Identifier is how IDs and usernames must look. Neither can be mistaken for an email, or needs escaping anywhere.
var Identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// Check returns every problem with the account.
func (a *Account) Check() error {
	var errs []error
	fail := func(text string) { errs = append(errs, errors.New(text)) }
	// WebAuthn limits a user handle to 64 bytes, and ':' separates it in access tokens.
	if !Identifier.MatchString(a.ID) || !Identifier.MatchString(a.Username) {
		fail("id and username must be 1 to 64 lowercase letters, digits, '-', '_' or '.'")
	}
	if a.Name == "" {
		fail("name is required")
	}
	switch {
	case !a.Machine && !strings.Contains(a.Email, "@"):
		fail("a person needs an email")
	case !a.Machine && len(a.Secrets) > 0:
		fail("only a machine has secrets")
	case a.Machine && (a.Email != "" || a.Admin):
		fail("a machine has no email and can't be an admin")
	}
	seen := map[string]bool{}
	for _, s := range a.Secrets {
		if seen[s.Hash] {
			fail("a secret is there twice") // either would count, and an approver would see only one
		}
		seen[s.Hash] = true
		if raw, err := hex.DecodeString(s.Hash); err != nil || len(raw) != sha256.Size || s.Expires.IsZero() {
			fail("each secret needs the hash and end that `symbolon keygen secret` prints")
		}
	}
	if raw, err := json.Marshal(a); err != nil || len(raw) > maxSize {
		fail(fmt.Sprintf("the account must fit in %d bytes", maxSize))
	}
	return errors.Join(errs...)
}

// CanUse reports whether the account may use the app.
func (a *Account) CanUse(app string) bool {
	_, ok := a.Apps[app]
	return ok
}

// NewSecret returns a secret for a machine, and what its account keeps of it.
func NewSecret(expires time.Time) (string, Secret) {
	text := rand.Text() + rand.Text()
	return text, Secret{hash(text), expires.UTC().Truncate(time.Second)}
}

// Secret returns the hash of the secret that text is, if it hasn't ended. Comparing takes the same time for any text.
func (a *Account) Secret(text string) (string, bool) {
	sum, found := hash(text), ""
	for _, s := range a.Secrets {
		if subtle.ConstantTimeCompare([]byte(s.Hash), []byte(sum)) == 1 && a.HasSecret(sum) {
			found = sum
		}
	}
	return found, found != ""
}

// HasSecret reports whether the account still has the secret with this hash, and it hasn't ended.
func (a *Account) HasSecret(sum string) bool {
	for _, s := range a.Secrets {
		if s.Hash == sum && time.Now().Before(s.Expires) {
			return true
		}
	}
	return false
}

// hash is what an account keeps of a secret.
func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
