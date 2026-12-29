package trail

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Purpose separates the signature of a Statement from every other use of a link key.
const Purpose = "symbolon-trail-v1"

const (
	// MaxSent is how many entries may come with a Statement.
	MaxSent = 1000
	// maxText bounds each, in bytes. The longest that a server writes has under 50,000.
	maxText = 64 << 10
)

// Statement is what a server signs about its own trail for another one. It has nothing about people: each entry has a random ID, so nobody can
// guess one from its hash.
type Statement struct {
	Server string    `json:"server"`
	Time   time.Time `json:"time"`
	// Has is the last number that the other one said it has, and Hash that entry's now, or nothing if there's none. So the other one notices
	// any change before it.
	Has  int64  `json:"has"`
	Hash string `json:"hash"`
	// First is the number of the oldest entry, and Last of the newest. Keep is after how many seconds one may expire.
	First int64 `json:"first"`
	Last  int64 `json:"last"`
	Keep  int64 `json:"keep"`
	// End names the last entry that comes with it, or without any the newest there is.
	End string `json:"end"`
	// Wrong means that the server checked its trail, and something was changed or is missing.
	Wrong bool `json:"wrong,omitempty"`
}

// Expired reports whether the trail now begins after what the other one has.
func (s *Statement) Expired() bool { return s.Has < s.First-1 }

// Message is a Statement with the entries that come with it. It's sent as lines: Signed, Signature and then Texts.
type Message struct {
	Statement
	// Signed is the statement's text, and Signature is for that, in base64.
	Signed, Signature string
	// Texts are the entries.
	Texts []string
	// Entries are what Texts say. Whole reports whether they follow what the other one has and lead up to End, so that the signature covers them.
	Entries []Entry
	Whole   bool
}

// endForm matches what End returns.
var endForm = regexp.MustCompile(`^(0 |[1-9][0-9]{0,17} [0-9a-f]{64})$`)

// ReadMessage reads what another server sent, and refuses what none writes: a terminal does what some characters say.
func ReadMessage(text string) (m Message, err error) {
	lines := strings.SplitN(text, "\n", MaxSent+2) // more leave a line break in the last
	for _, line := range lines {
		if len(line) > maxText || strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) {
			return m, errors.New("a line that no server writes")
		}
	}
	if len(lines) < 2 || json.Unmarshal([]byte(lines[0]), &m.Statement) != nil || !endForm.MatchString(m.End) {
		return m, errors.New("the statement can't be read")
	}
	m.Signed, m.Signature, m.Texts, m.Whole = lines[0], lines[1], lines[2:], true
	var c Check
	if m.Has > 0 && !m.Expired() {
		c.number, c.hash = m.Has, m.Hash
	}
	for _, line := range m.Texts {
		e, bad := c.Next(line)
		if e.Number < 1 {
			return m, errors.New("an entry can't be read")
		}
		m.Entries, m.Whole = append(m.Entries, e), m.Whole && bad == ""
	}
	m.Whole = m.Whole && (len(m.Texts) == 0 || c.End() == m.End)
	return m, nil
}

// Parse returns what End was given, or zeros for no text.
func Parse(end string) (number int64, hash string) {
	_, _ = fmt.Sscan(end, &number, &hash) // the first has no hash
	return number, hash
}
