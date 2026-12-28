// Package facts holds what servers share: signed lines that say who may get in, and unsigned refusals that keep someone
// out. docs/peers.md has the rules, by number.
package facts

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

const (
	// version starts a line that 0.6 can read. A new format gets the next one, by the rules in docs/peers.md.
	version = "symbolon-line-v2"
	// Restricted starts one that says where a machine calls from, or where its secrets work. 0.6 would ignore both, and let it in. It's also
	// the name of that Feature.
	Restricted = "symbolon-line-v3"
	// Keys is the Feature of a machine with keys, and of one that has secrets by choice. A version from before finds no way in for the first,
	// so it needs no new version of lines.
	Keys = "machine-keys"
	// MaxLater and MaxLaterSize bound the lines of later versions that a server takes from others, and the bytes of each. They can be
	// neither understood nor forgotten.
	MaxLater, MaxLaterSize = 64, 16 << 10
	// MaxLifetime is the longest a person may use a line after it's signed. Between servers it has no end.
	MaxLifetime = 30 * time.Minute
	// Skew is how far the signing machine's clock may be from a server's.
	Skew = time.Minute
	// maxCredential and maxID bound a passkey. A credential ID has at most 1023 bytes (WebAuthn, section 4).
	maxCredential, maxID = 8 << 10, 1023
	// maxName bounds a passkey's name, in bytes.
	maxName = 300
)

// laterVersion matches the versions after ours, whatever they turn out to be.
var laterVersion = regexp.MustCompile(`^symbolon-line-v([4-9]|[1-9][0-9]{1,2})$`)

// Key is the public half of the line key, in whatever scheme. Verify fails unless the signature is over this message, for this purpose.
type Key interface {
	String() string
	Verify(purpose string, message, signature []byte) error
}

// Signer is the private half.
type Signer interface {
	Sign(purpose string, message []byte) ([]byte, error)
}

// Purpose is the one thing a line says.
type Purpose string

// The purposes a line can have. All but Invite are facts.
const (
	SetAccount    Purpose = "set-account"
	RemoveAccount Purpose = "remove-account"
	AddPasskey    Purpose = "add-passkey"
	// StartOver adds a passkey in place of all others, and lifts blocks: for someone whose device was stolen.
	StartOver Purpose = "start-over"
	Unblock   Purpose = "unblock"
	// Baseline lists every account and passkey, in place of what was signed about them before.
	Baseline Purpose = "baseline"
	// Invite lets whoever pastes it make a passkey, which then waits for approval. It stays on the server where it's pasted.
	Invite Purpose = "invite"
)

// Passkey is a passkey as a line gives it to someone.
type Passkey struct {
	ID     []byte `json:"id"`
	Person string `json:"person"`
	// Name is what it was called when it was made.
	Name string `json:"name"`
	// Credential is the JSON the passkey package keeps.
	Credential string `json:"credential"`
	Created    int64  `json:"created"`

	// Partial is as in accounts.Account.
	Partial bool `json:"-"`
}

// UnmarshalJSON sets Partial too.
func (p *Passkey) UnmarshalJSON(raw []byte) (err error) {
	type plain Passkey
	p.Partial, err = accounts.Decode(raw, (*plain)(p))
	return err
}

// Key names a passkey by its ID and its public key, so that nobody else's passkey can be taken for it.
func (p *Passkey) Key() string {
	key, _ := p.public()
	raw, _ := json.Marshal([][]byte{p.ID, key}) // bytes always marshal
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// public returns the public key in the credential, which must have the passkey's own ID.
func (p *Passkey) public() ([]byte, error) {
	var inside struct {
		ID        []byte `json:"id"`
		PublicKey []byte `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(p.Credential), &inside); err != nil {
		return nil, err
	}
	if len(inside.PublicKey) == 0 || !bytes.Equal(inside.ID, p.ID) {
		return nil, errors.New("the credential isn't this passkey's")
	}
	return inside.PublicKey, nil
}

// check refuses a passkey that can't be one.
func (p *Passkey) check() error {
	if len(p.ID) == 0 || len(p.ID) > maxID || len(p.Credential) > maxCredential || len(p.Name) > maxName || p.Person == "" {
		return errors.New("a passkey needs an ID, a person and a credential, each of a sensible size")
	}
	_, err := p.public()
	return err
}

// List is what a Baseline holds.
type List struct {
	Accounts []accounts.Account `json:"accounts"`
	Passkeys []Passkey          `json:"passkeys"`
	// Waits are the IDs of the waits it ends.
	Waits []string `json:"waits"`
}

// check refuses a list that holds something twice, or a passkey without its person.
func (l *List) check() error {
	people, seen := map[string]bool{}, map[string]bool{}
	for i := range l.Accounts {
		a := &l.Accounts[i]
		if err := a.Check(); err != nil {
			return fmt.Errorf("account %q: %w", a.ID, err)
		}
		for _, name := range []string{"id " + a.ID, "name " + a.Username, "name " + strings.ToLower(a.Email)} {
			if seen[name] && name != "name " {
				return fmt.Errorf("account %q: its ID, username or email is there twice", a.ID)
			}
			seen[name] = true
		}
		people[a.ID] = !a.Machine
	}
	for i := range l.Passkeys {
		p := &l.Passkeys[i]
		if err := p.check(); err != nil {
			return err
		}
		if !people[p.Person] || seen["passkey "+string(p.ID)] {
			return errors.New("a passkey is there twice, or has nobody")
		}
		seen["passkey "+string(p.ID)] = true
	}
	return nil
}

// CheckNew returns why the list can't be signed or taken after these accounts. One that's as it was stays, however weak. Each other machine
// is held to what one is that's saved by itself, or a list would be the way around that.
func (l *List) CheckNew(before []accounts.Account, readable, keys bool) error {
	old := map[string]*accounts.Account{}
	for i := range before {
		if a := &before[i]; a.Machine && old[a.ID] == nil {
			old[a.ID] = a
		}
	}
	for i := range l.Accounts {
		a := &l.Accounts[i]
		if !a.Machine {
			continue
		}
		was, _ := json.Marshal(old[a.ID]) // plain fields always marshal
		if is, _ := json.Marshal(a); bytes.Equal(was, is) {
			continue
		}
		if err := a.CheckNew(old[a.ID], readable, keys); err != nil {
			return fmt.Errorf("account %q: %w", a.ID, err)
		}
	}
	return nil
}

// A server names a block or a wait itself, so these bound what a hostile one gets into a line, which every server then keeps.
const (
	maxLabel  = 64
	maxLabels = 1000
)

// Line is the signed content.
type Line struct {
	// Audience is the deployment's rp_id, which its servers share.
	Audience string  `json:"audience"`
	Purpose  Purpose `json:"purpose"`
	// Who is the ID of the account it's about. An Invite may have its email or username instead.
	Who      string            `json:"who,omitempty"`
	Account  *accounts.Account `json:"account,omitempty"`
	Passkey  *Passkey          `json:"passkey,omitempty"`
	Lifts    []string          `json:"lifts,omitempty"`
	Baseline *List             `json:"baseline,omitempty"`
	// Replace makes an Invite's passkey start over.
	Replace bool   `json:"replace,omitempty"`
	ID      string `json:"id,omitempty"`
	// Time puts lines in order, in Unix milliseconds. It may be ahead of the clock, to come after an earlier line.
	Time int64 `json:"time,omitempty"`
	// Expires is until when a person may use it, in Unix milliseconds.
	Expires int64 `json:"expires,omitempty"`

	// Text is the line as it was signed.
	Text string `json:"-"`
	// Partial means that something in it is unknown to this version, on whatever level.
	Partial bool `json:"-"`
}

// UnmarshalJSON sets Partial too. What's unknown in the line itself may be about any account in it.
func (l *Line) UnmarshalJSON(raw []byte) (err error) {
	type plain Line
	outside, err := accounts.Decode(raw, (*plain)(l))
	l.Partial = outside
	l.Partial = l.Unread()
	people, _ := l.parts()
	for _, a := range people {
		a.Partial = a.Partial || outside
	}
	return err
}

// parts returns every account and passkey in the line.
func (l *Line) parts() (people []*accounts.Account, passkeys []*Passkey) {
	if l.Account != nil {
		people = append(people, l.Account)
	}
	if l.Passkey != nil {
		passkeys = append(passkeys, l.Passkey)
	}
	if l.Baseline != nil {
		for i := range l.Baseline.Accounts {
			people = append(people, &l.Baseline.Accounts[i])
		}
		for i := range l.Baseline.Passkeys {
			passkeys = append(passkeys, &l.Baseline.Passkeys[i])
		}
	}
	return people, passkeys
}

// Unread is Partial for a line that wasn't read as one, but put together from accounts and passkeys that were.
func (l *Line) Unread() bool {
	people, passkeys := l.parts()
	return l.Partial || slices.ContainsFunc(people, func(a *accounts.Account) bool { return a.Partial }) ||
		slices.ContainsFunc(passkeys, func(p *Passkey) bool { return p.Partial })
}

// restricts reports whether an account in the line says what takes a Restricted one.
func (l *Line) restricts() bool {
	people, _ := l.parts()
	return slices.ContainsFunc(people, (*accounts.Account).Restricted)
}

// keyed reports whether an account in the line says what came with Keys.
func (l *Line) keyed() bool {
	people, _ := l.parts()
	return slices.ContainsFunc(people, (*accounts.Account).Keyed)
}

// Replaces reports whether the line takes the place of all that was signed about one account.
func (l *Line) Replaces() bool { return l.Purpose == SetAccount || l.Purpose == RemoveAccount }

// About returns the ID of the account that the line is about, or nothing.
func (l *Line) About() string {
	if l.Account != nil {
		return l.Account.ID
	}
	return l.Who
}

// Check refuses a line that doesn't say exactly one thing.
func (l *Line) Check() error {
	who, account, passkey, lifts, baseline, replace := l.Who != "", l.Account != nil, l.Passkey != nil, len(l.Lifts) > 0, l.Baseline != nil, l.Replace
	var fits bool
	var err error
	switch l.Purpose {
	case SetAccount:
		if fits = account && !who && !passkey && !lifts && !baseline && !replace; fits {
			err = l.Account.Check()
		}
	case RemoveAccount:
		fits = who && !account && !passkey && !lifts && !baseline && !replace
	case Unblock:
		fits = who && lifts && !account && !passkey && !baseline && !replace
	case AddPasskey, StartOver:
		if fits = who && passkey && !account && !baseline && !replace && (!lifts || l.Purpose == StartOver); fits {
			fits, err = l.Passkey.Person == l.Who, l.Passkey.check()
		}
	case Baseline:
		if fits = baseline && !who && !account && !passkey && !lifts && !replace; fits {
			err = l.Baseline.check()
		}
	case Invite:
		fits = who && !account && !passkey && !lifts && !baseline
	}
	names := l.Lifts
	if baseline {
		names = l.Baseline.Waits
	}
	if len(names) > maxLabels || slices.ContainsFunc(names, func(name string) bool { return name == "" || len(name) > maxLabel }) {
		return errors.New("a line names too many blocks or waits, or one that can't be")
	}
	if !fits {
		return fmt.Errorf("a %q line needs exactly what it's for", l.Purpose)
	}
	return err
}

// Errors that Verify and Usable return.
var (
	ErrMalformed = errors.New("not a signed line")
	ErrAudience  = errors.New("line is for another deployment")
	ErrExpired   = errors.New("line has expired")
	// ErrLater is for a line that a newer server can read. This one passes over it.
	ErrLater = fmt.Errorf("%w of a version that's known here", ErrMalformed)
	// ErrLaterUnsigned is an ErrLater whose signature isn't by this key in a way that's known here.
	ErrLaterUnsigned = fmt.Errorf("%w, nor signed by this line key", ErrLater)
)

// encoding survives copying and pasting.
var encoding = base64.RawURLEncoding.Strict()

// Sign completes a line with an ID, its times and its text. It comes after everything up to the time after, whatever the
// clock says, and works for lifetime.
func Sign(key Signer, l Line, now time.Time, after int64, lifetime time.Duration) (*Line, error) {
	if lifetime < time.Minute || lifetime > MaxLifetime {
		return nil, fmt.Errorf("a line works for 1 to %.0f minutes", MaxLifetime.Minutes())
	}
	if l.Audience == "" {
		return nil, errors.New("an rp_id is required")
	}
	if err := l.Check(); err != nil {
		return nil, err
	}
	l.ID, l.Time, l.Expires = rand.Text(), max(now.UnixMilli(), after+1), now.Add(lifetime).UnixMilli()
	payload, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	format := version
	if l.restricts() {
		format = Restricted
	}
	signature, err := key.Sign(format, payload)
	if err != nil {
		return nil, err
	}
	l.Text = format + "." + encoding.EncodeToString(payload) + "." + encoding.EncodeToString(signature)
	return &l, nil
}

// Read parses a line without checking who signed it, for one that was checked before it was stored.
func Read(text string) (*Line, error) {
	format, payload, _, err := split(text)
	if err != nil {
		return nil, err
	}
	if !known(format) {
		return nil, ErrLater
	}
	return parse(text, format, payload)
}

// known reports whether this version can read a line's format.
func known(format string) bool { return format == version || format == Restricted }

// split decodes a line's parts. Every version has these three.
func split(text string) (format string, payload, signature []byte, err error) {
	format, rest, _ := strings.Cut(text, ".")
	first, second, _ := strings.Cut(rest, ".")
	payload, bad := encoding.DecodeString(first)
	signature, worse := encoding.DecodeString(second)
	broken := bad != nil || worse != nil
	switch later := laterVersion.MatchString(format); {
	case later && broken:
		return "", nil, nil, ErrLaterUnsigned
	case !later && (broken || !known(format) || len(signature) != hybrid.SignatureSize):
		return "", nil, nil, ErrMalformed
	}
	return format, payload, signature, nil
}

// parse reads the content of a line whose format is known here. What restricts a machine counts in no older format, since servers would
// then differ on who gets in.
func parse(text, format string, payload []byte) (*Line, error) {
	var l Line
	if json.Unmarshal(payload, &l) != nil || l.ID == "" || l.Time <= 0 || l.Check() != nil || format == version && l.restricts() {
		return nil, ErrMalformed
	}
	l.Text = text
	return &l, nil
}

// Verify checks the signature over the exact bytes before parsing them, then the audience. Of a line that only a later version can
// read, it returns the Text with ErrLater.
func Verify(key Key, audience, text string) (*Line, error) {
	text = strings.Join(strings.Fields(text), "")
	format, payload, signature, err := split(text)
	if err != nil {
		return nil, err
	}
	err = key.Verify(format, payload, signature)
	switch {
	case !known(format) && err != nil:
		return nil, ErrLaterUnsigned
	case !known(format):
		return &Line{Text: text}, ErrLater
	case err != nil:
		return nil, err
	}
	l, err := parse(text, format, payload)
	if err == nil && l.Audience != audience {
		return nil, ErrAudience
	}
	return l, err
}

// Content returns what a line says, without who signed it, when, and for which blocks. A pending change is the same as the
// line that was signed for it if both have the same content.
func (l Line) Content() string {
	l.Audience, l.ID, l.Time, l.Expires, l.Lifts = "", "", 0, 0, nil
	raw, _ := json.Marshal(l) // what was parsed always marshals
	return string(raw)
}

// Usable refuses a line that a person brings too late (rule 10), or that would work for longer than any may.
func (l *Line) Usable(now time.Time) error {
	left := time.UnixMilli(l.Expires).Sub(now)
	if left <= 0 || left > MaxLifetime+Skew {
		return ErrExpired
	}
	return nil
}
