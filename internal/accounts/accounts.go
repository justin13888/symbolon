// Package accounts describes who and what may use this server: people with passkeys, and machines with keys or secrets.
package accounts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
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
	// Machine accounts sign in with a key or a secret, and have no passkeys or pages.
	Machine bool     `json:"machine,omitempty" toml:"machine,omitempty"`
	Secrets []Secret `json:"secrets,omitempty" toml:"secrets,omitempty"`
	// Keys are what a machine proves itself with in place of secrets. It then gets tokens that work only with a key that it proves too.
	Keys []Key `json:"keys,omitempty" toml:"keys,omitempty"`
	// LegacyWithoutDPoP says that someone chose secrets, and so tokens that work for whoever holds them. One that was signed before there were
	// keys says nothing, which means the same.
	LegacyWithoutDPoP bool `json:"legacy_without_dpop,omitempty" toml:"legacy_without_dpop,omitempty"`
	// From lists the addresses and networks that a machine calls from, or holds only Anywhere. One that was signed before 0.7 says nothing,
	// which means the same.
	From []string `json:"from,omitempty" toml:"from,omitempty"`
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
	// Servers names those it works at, each as its issuer does without "https://". One that was signed before 0.7 names none, and works at all.
	Servers []string `json:"servers,omitempty" toml:"servers,omitempty"`
}

// Anywhere is what From says in place of addresses. It has to be said, so that nobody leaves a machine open by forgetting.
const Anywhere = "anywhere"

// MaxSecret is how long a new secret may work.
const MaxSecret = 400 * 24 * time.Hour

// serverName reports whether some server's issuer could be this after "https://", going by what the configuration takes for one. It says
// nothing of whether there's such a server.
func serverName(text string) bool {
	u, err := url.Parse("https://" + text)
	return err == nil && u.Host == text && u.Hostname() != ""
}

// network reads an address or a network. It refuses what would match otherwise than it reads, or never.
func network(text string) (netip.Prefix, error) {
	all, err := netip.ParsePrefix(text) // which takes no zone
	if one, bad := netip.ParseAddr(text); bad == nil && one.Zone() == "" {
		all, err = one.Prefix(one.BitLen())
	}
	if err != nil || all != all.Masked() || all.Bits() == 0 || all.Addr().Is4In6() {
		return all, errors.New("not an address or network")
	}
	return all, nil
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
	case !a.Machine && len(a.From) > 0:
		fail("only a machine says where it calls from")
	case !a.Machine && a.Keyed():
		fail("only a machine has keys or legacy_without_dpop")
	case len(a.Keys) > 0 && len(a.Secrets) > 0:
		fail("a machine has keys or secrets, not both: a secret beside the keys would let in whoever sees it")
	case len(a.Keys) > 0 && a.LegacyWithoutDPoP:
		fail("legacy_without_dpop is for a machine without keys")
	}
	for i, key := range a.Keys {
		// In one form only, or an approver would be shown less than what's signed.
		if public, err := key.Public(); err != nil || NewKey(public) != key || slices.Contains(a.Keys[:i], key) {
			fail("each key must be there once, exactly as `symbolon keygen app` prints it")
		}
	}
	if !slices.Equal(a.From, []string{Anywhere}) {
		for _, text := range a.From {
			if _, err := network(text); err != nil {
				fail(fmt.Sprintf("%.50q must be an address, or a network such as 192.0.2.0/24. For all there are, from must hold only %q", text, Anywhere))
			}
		}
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
		if slices.ContainsFunc(s.Servers, func(name string) bool { return !serverName(name) }) {
			fail("a secret names each server as its issuer does, without https://")
		}
	}
	if raw, err := json.Marshal(a); err != nil || len(raw) > maxSize {
		fail(fmt.Sprintf("the account must fit in %d bytes", maxSize))
	}
	return errors.Join(errs...)
}

// CheckNew returns why the account can't take the place of old, which is nil if there's none. A secret keeps the end it was signed with.
// Where a machine calls from and where its secrets work has to be said, once every server can read that. So does that it has secrets by choice,
// once every server can read keys.
func (a *Account) CheckNew(old *Account, readable, keys bool) error {
	if !a.Machine {
		return nil
	}
	for _, s := range a.Secrets {
		kept := old != nil && slices.ContainsFunc(old.Secrets, func(o Secret) bool { return o.Hash == s.Hash && !s.Expires.After(o.Expires) })
		if !kept && time.Until(s.Expires) > MaxSecret+time.Minute { // which clocks may differ by
			return fmt.Errorf("secret %s must end within %d days", s.Name(), MaxSecret/(24*time.Hour))
		}
		if readable && len(s.Servers) == 0 {
			return fmt.Errorf("secret %s must name the servers it works at", s.Name())
		}
	}
	if readable && len(a.From) == 0 {
		return fmt.Errorf("a machine must list the addresses or networks it calls from, or say %q", Anywhere)
	}
	if keys && len(a.Secrets) > 0 && !a.LegacyWithoutDPoP {
		return errors.New("a machine with secrets must say legacy_without_dpop = true, since its tokens work for whoever holds them. If it can sign, give it keys instead")
	}
	return nil
}

// Warnings names, without the machine's name, what's weaker about it than a new account may be, or than one could choose. A secret that has
// ended is no weakness.
func (a *Account) Warnings() (all []string) {
	if !a.Machine {
		return nil
	}
	warn := func(format string, args ...any) {
		all = append(all, fmt.Sprintf("account %q: ", a.ID)+fmt.Sprintf(format, args...))
	}
	kind := "secret"
	if len(a.Keys) > 0 {
		kind = "key"
	}
	if len(a.From) == 0 {
		warn("it doesn't say where the machine calls from, so a stolen %s works from anywhere", kind)
	} else if a.Open() {
		warn("from = [%q] lets a stolen %s work from anywhere", Anywhere, kind)
	}
	if slices.ContainsFunc(a.Secrets, func(s Secret) bool { return !s.Ended() }) {
		warn("it has secrets in place of keys, so whoever sees one can be the machine, and its tokens work for whoever steals them")
	}
	for _, s := range a.Secrets {
		if s.Ended() {
			continue
		}
		if len(s.Servers) == 0 {
			warn("secret %s names no servers, so each one that it's sent to can use it at the others", s.Name())
		}
		if time.Until(s.Expires) > MaxSecret+time.Minute {
			warn("secret %s works until %s, and a new one for %d days at most", s.Name(), s.Expires.Format(time.DateOnly), MaxSecret/(24*time.Hour))
		}
	}
	return all
}

// CanUse reports whether the account may use the app.
func (a *Account) CanUse(app string) bool {
	_, ok := a.Apps[app]
	return ok
}

// secretPrefix starts every new secret, so that whoever scans code and logs for secrets finds one. docs/deployment.md has the pattern. Those from
// before it are only the letters, and go on.
const secretPrefix = "symbolon_secret_"

// NewSecret returns a secret for a machine, and what its account keeps of it.
func NewSecret(expires time.Time) (string, Secret) {
	text := secretPrefix + rand.Text() + rand.Text()
	return text, Secret{Hash: hash(text), Expires: expires.UTC().Truncate(time.Second)}
}

// Secret returns the secret that text is, whether or not it still works, or nil. Comparing takes the same time for any text.
func (a *Account) Secret(text string) (found *Secret) {
	sum := hash(text)
	for i := range a.Secrets {
		if subtle.ConstantTimeCompare([]byte(a.Secrets[i].Hash), []byte(sum)) == 1 {
			found = &a.Secrets[i]
		}
	}
	return found
}

// HasSecret reports whether the account still has the secret with this hash, it hasn't ended, and it's for this server.
func (a *Account) HasSecret(sum, server string) bool {
	return slices.ContainsFunc(a.Secrets, func(s Secret) bool { return s.Hash == sum && !s.Ended() && s.WorksAt(server) })
}

// Ended reports whether the secret's time is over.
func (s *Secret) Ended() bool { return !time.Now().Before(s.Expires) }

// WorksAt reports whether the secret is for this server.
func (s *Secret) WorksAt(server string) bool {
	return len(s.Servers) == 0 || slices.Contains(s.Servers, server)
}

// Name is what people and logs call the secret. It's the start of its hash, so it gives nothing away.
func (s *Secret) Name() string { return s.Hash[:min(12, len(s.Hash))] }

// Restricted reports whether the account says anything that a version before 0.7 would ignore, and so let a machine in that it keeps out.
func (a *Account) Restricted() bool {
	return len(a.From) > 0 || slices.ContainsFunc(a.Secrets, func(s Secret) bool { return len(s.Servers) > 0 })
}

// Keyed reports whether the account says anything that came with keys. A version from before ignores that, and keeps such a machine out, since it
// sees no secret.
func (a *Account) Keyed() bool { return len(a.Keys) > 0 || a.LegacyWithoutDPoP }

// Open reports whether the machine may call from anywhere, whether it says so or nothing.
func (a *Account) Open() bool { return len(a.From) == 0 || slices.Equal(a.From, []string{Anywhere}) }

// CallsFrom reports whether the machine may call from this address. One that isn't known is in no network.
func (a *Account) CallsFrom(client netip.Addr) bool {
	return a.Open() || slices.ContainsFunc(a.From, func(text string) bool {
		all, err := network(text)
		return err == nil && all.Contains(client)
	})
}

// hash is what an account keeps of a secret.
func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Key is the public half of a key that an app or a machine proves itself with, as a JSON Web Key.
type Key string

// Public reads the key. An error never repeats the text, which may be the private key.
func (k Key) Public() (ed25519.PublicKey, error) {
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON([]byte(k)); err != nil {
		return nil, errors.New("not a JSON Web Key")
	}
	public, ok := key.Key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("must be the public half of an Ed25519 key")
	}
	return public, nil
}

// NewKey writes a key in the one form that an account takes.
func NewKey(public ed25519.PublicKey) Key {
	text, _ := jose.JSONWebKey{Key: public}.MarshalJSON() // fails only for what's no key, and then is empty
	return Key(text)
}

// Text is the key itself, as it's in the JSON Web Key, and empty if that isn't one.
func (k Key) Text() string {
	public, _ := k.Public()
	return base64.RawURLEncoding.EncodeToString(public)
}

// Name is what people and logs call the key: the start of its text.
func (k Key) Name() string { return k.Text()[:min(12, len(k.Text()))] }
