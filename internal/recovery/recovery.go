// Package recovery signs and checks recovery lines: one line of text with which the holder of the recovery key
// grants one change to one person.
package recovery

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
)

const (
	// version starts every line. A new format gets a new one.
	version = "symbolon-recovery-v1"
	// maxSize bounds what is decoded before the signature is checked.
	maxSize = 8 << 10

	// Lifetime is how long a line works after it's signed.
	Lifetime = 30 * time.Minute
	// skew is how far ahead the signing machine's clock may be.
	skew = 2 * time.Minute
)

// Purpose is the one change a line grants.
type Purpose string

// The purposes a line can have.
const (
	AddPasskey Purpose = "add-passkey"
	Unblock    Purpose = "unblock"
)

// Line is the signed content.
type Line struct {
	Audience string    `json:"audience"`
	Purpose  Purpose   `json:"purpose"`
	Email    string    `json:"email"`
	ID       string    `json:"id"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
}

// Errors Verify returns.
var (
	ErrMalformed = errors.New("not a recovery line")
	ErrAudience  = errors.New("recovery line is for another server")
	ErrExpired   = errors.New("recovery line has expired")
)

// encoding survives copying and pasting.
var encoding = base64.RawURLEncoding.Strict()

// Sign returns a line for the portal at audience.
func Sign(key *hybrid.PrivateKey, audience string, purpose Purpose, email string, now time.Time) (string, error) {
	if purpose != AddPasskey && purpose != Unblock {
		return "", errors.New("unknown purpose")
	}
	if email == "" || audience == "" {
		return "", errors.New("an email and a portal URL are required")
	}
	now = now.UTC().Truncate(time.Second)
	payload, err := json.Marshal(Line{audience, purpose, email, rand.Text(), now, now.Add(Lifetime)})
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
	if now.Before(line.Created.Add(-skew)) || !now.Before(line.Expires) || line.Expires.Sub(line.Created) > Lifetime {
		return nil, ErrExpired
	}
	return &line, nil
}
