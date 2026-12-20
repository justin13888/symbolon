// Package line signs and checks lines: one change each, made offline by whoever holds the key.
package line

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

const (
	// version starts every line. A new format gets a new one.
	version = "symbolon-line-v1"
	// maxSize bounds what is decoded before the signature is checked.
	maxSize = 16 << 10

	// MaxLifetime is the longest a line may work after it's signed. The server refuses any that says longer.
	MaxLifetime = 30 * time.Minute
	// passkeyLifetime is the default for a line that lets its holder in, whoever that is.
	passkeyLifetime = 5 * time.Minute
	// skew is how far ahead the signing machine's clock may be. A line from the future would outlive a block or a newer
	// line, so it's short.
	skew = 5 * time.Second
)

// Purpose is the one change a line grants.
type Purpose string

// The purposes a line can have.
const (
	AddPasskey Purpose = "add-passkey"
	// StartOver adds a passkey in place of all others, and lifts a block: for someone whose device was stolen.
	StartOver     Purpose = "start-over"
	Unblock       Purpose = "unblock"
	SetAccount    Purpose = "set-account"
	RemoveAccount Purpose = "remove-account"
)

// Lifetime is how long a line with this purpose works unless its signer says otherwise.
func (p Purpose) Lifetime() time.Duration {
	if p == AddPasskey || p == StartOver {
		return passkeyLifetime
	}
	return MaxLifetime
}

// Line is the signed content.
type Line struct {
	Audience string  `json:"audience"`
	Purpose  Purpose `json:"purpose"`
	// Who is the email or username of the account it's about.
	Who string `json:"who,omitempty"`
	// Account is what to save, for SetAccount.
	Account *accounts.Account `json:"account,omitempty"`
	ID      string            `json:"id"`
	Created time.Time         `json:"created"`
	Expires time.Time         `json:"expires"`
}

// check refuses a line that doesn't say exactly one thing.
func (l *Line) check() error {
	switch l.Purpose {
	case AddPasskey, StartOver, Unblock, RemoveAccount:
		if l.Who == "" || l.Account != nil {
			return errors.New("an email or username is required")
		}
		return nil
	case SetAccount:
		if l.Account == nil || l.Who != "" {
			return errors.New("an account is required")
		}
		return l.Account.Check()
	}
	return errors.New("unknown purpose")
}

// Errors Verify returns.
var (
	ErrMalformed = errors.New("not a signed line")
	ErrAudience  = errors.New("line is for another server")
	ErrExpired   = errors.New("line has expired")
)

// encoding survives copying and pasting.
var encoding = base64.RawURLEncoding.Strict()

// Sign returns the text of a line that works for lifetime, and completes it with an ID and times.
func Sign(key *hybrid.PrivateKey, l Line, now time.Time, lifetime time.Duration) (string, error) {
	if lifetime < time.Minute || lifetime > MaxLifetime {
		return "", fmt.Errorf("a line works for 1 to %.0f minutes", MaxLifetime.Minutes())
	}
	if l.Audience == "" {
		return "", errors.New("a portal URL is required")
	}
	if err := l.check(); err != nil {
		return "", err
	}
	l.ID, l.Created = rand.Text(), now.UTC().Truncate(time.Second)
	l.Expires = l.Created.Add(lifetime)
	payload, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	signature, err := key.Sign(version, payload)
	if err != nil {
		return "", err
	}
	return version + "." + encoding.EncodeToString(payload) + "." + encoding.EncodeToString(signature), nil
}

// Verify checks the signature over the exact bytes before parsing them, then the audience and times. The caller
// must make sure each ID is used once.
func Verify(key *hybrid.PublicKey, audience, text string, now time.Time) (*Line, error) {
	text = strings.Join(strings.Fields(text), "")
	parts := strings.Split(text, ".")
	if len(text) > maxSize || len(parts) != 3 || parts[0] != version {
		return nil, ErrMalformed
	}
	payload, err := encoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	signature, err := encoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}
	if err := key.Verify(version, payload, signature); err != nil {
		return nil, err
	}
	var line Line
	if err := json.Unmarshal(payload, &line); err != nil {
		return nil, ErrMalformed
	}
	if line.Audience != audience {
		return nil, ErrAudience
	}
	if now.Before(line.Created.Add(-skew)) || !now.Before(line.Expires) || line.Expires.Sub(line.Created) > MaxLifetime {
		return nil, ErrExpired
	}
	if err := line.check(); err != nil {
		return nil, ErrMalformed
	}
	return &line, nil
}
