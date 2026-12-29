// Package trail is the format of the audit trail: what an entry says, how each is chained to the one before it, and how much of what happens
// becomes one.
package trail

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Entry is one thing that happened, or how often something did. Nothing here may be a token, code, cookie or key, or the hash of one. What a
// log line of the same event has under the same name is the same.
type Entry struct {
	// Number has no gaps. Before is the Hash of the entry with the number before.
	Number int64  `json:"number"`
	Before string `json:"before"`
	// ID is random, so that a hash of an entry tells nobody what's in it.
	ID string `json:"id"`
	// Time is when it happened, which may be a little before the entry was written.
	Time   time.Time `json:"time"`
	Server string    `json:"server"`
	Event  string    `json:"event"`
	// Cause is the ID of the entry that the same request made first.
	Cause string `json:"cause,omitempty"`

	// Person is the account it's about, and By who did it, both by ID alone, since any word may be one: an account, or with App an app.
	Person string `json:"person,omitempty"`
	By     string `json:"by,omitempty"`
	// Unknown means that there was no such account or app here, so whoever sent it may have made that up.
	Unknown bool `json:"unknown,omitempty"`
	// Session is the one that did it, with its Device. Passkey is the hash of the one used for it, or else of the one that began the session.
	Session string `json:"session,omitempty"`
	Device  string `json:"device,omitempty"`
	New     bool   `json:"new_device,omitempty"`
	Passkey string `json:"passkey,omitempty"`
	// Synced means that the passkey can be on other devices too, and Verified that its device checked who holds it.
	Synced   bool `json:"synced,omitempty"`
	Verified bool `json:"verified,omitempty"`
	Portal   bool `json:"portal,omitempty"`
	// SID is what the app calls the session, in its own logs too.
	App      string `json:"app,omitempty"`
	SID      string `json:"sid,omitempty"`
	Request  string `json:"request,omitempty"`
	Redirect string `json:"redirect,omitempty"`
	// Secret and Key are the names of a machine's, as in the logs.
	Secret string `json:"secret,omitempty"`
	Key    string `json:"key,omitempty"`
	// Client is the address it came from, or if Times is set maybe its network, and Agent what the program there calls itself.
	Client string `json:"client,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Peer   string `json:"peer,omitempty"`

	Purpose string `json:"purpose,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Target is the session, device or passkey that it was done to.
	Target string `json:"target,omitempty"`
	// Change is the same for a change that was asked for and the one that was approved. Was and Is are what differs.
	Change string `json:"change,omitempty"`
	Was    string `json:"was,omitempty"`
	Is     string `json:"is,omitempty"`
	// Version is what started or stopped.
	Version string `json:"version,omitempty"`

	// Times is set if this stands for that many more, from First to Last, which didn't get their own. They're alike in all that it has, and Cause
	// was the first of them.
	Times int       `json:"times,omitempty"`
	First time.Time `json:"first,omitzero"`
	Last  time.Time `json:"last,omitzero"`
}

// Text returns the entry as it's kept. It's ASCII alone, since a stranger chooses some of it, and a terminal does what other characters say.
func (e Entry) Text() (string, error) {
	raw, err := json.Marshal(e) //nolint:gosec // it has a secret's name alone
	var out strings.Builder
	for _, r := range string(raw) {
		if r < 0x7f {
			out.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return out.String(), err
}

// The events that the trail has about itself.
const (
	// Shortened is the first entry after some expired. Its target is the End that those had.
	Shortened = "trail_shortened"
	Full      = "trail_full"
	Missed    = "trail_missed"
	// OlderVersion means that a version without a trail started or changed an account here.
	OlderVersion = "older_version"
)

// Hash is what the next entry says of one. It's of the text as it's kept, so what a later version adds to entries counts too.
func Hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// End names an entry and everything before it.
func End(number int64, hash string) string { return fmt.Sprintf("%d %s", number, hash) }

// Closing is the last line of a whole copy, so that one that was cut short shows.
type Closing struct {
	End string `json:"end"`
}

// Check follows the chain, from the oldest entry to the newest. The zero value is ready to use.
type Check struct {
	number      int64
	hash        string
	start, gone string
}

// Next returns the entry in a text, and what's wrong between it and the one before, or nothing.
func (c *Check) Next(text string) (e Entry, wrong string) {
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		return e, fmt.Sprintf("what comes after entry %d can't be read", c.number)
	}
	switch {
	case c.hash == "":
		c.start = End(e.Number-1, e.Before)
	case e.Number > c.number+1:
		wrong = fmt.Sprintf("entries %d to %d are missing", c.number+1, e.Number-1)
	case e.Number != c.number+1 || e.Before != c.hash:
		wrong = fmt.Sprintf("entry %d doesn't follow entry %d: one was changed, or something was put in between", e.Number, c.number)
	}
	if e.Event == Shortened {
		c.gone = e.Target
	}
	c.number, c.hash = e.Number, Hash(text)
	return e, wrong
}

// Finish returns what's wrong with the first and last entries, given where the trail must end.
func (c *Check) Finish(end string) (wrong []string) {
	if c.start != "" && c.start != End(0, "") && c.start != c.gone {
		wrong = append(wrong, "the oldest entries are missing, and nothing says that they expired")
	}
	if end != c.End() {
		wrong = append(wrong, fmt.Sprintf("the last entry is %d, but isn't the one that it should be: later ones are missing, or it was changed", c.number))
	}
	return wrong
}

// End returns the End of what was checked, or nothing if there was no entry.
func (c *Check) End() string {
	if c.hash == "" {
		return ""
	}
	return End(c.number, c.hash)
}
