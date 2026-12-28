// Package approve is what `symbolon approve` does: it fetches the changes that wait at each server, shows them beside what the
// signed lines say, which it checks itself, signs what someone says yes to, and sends it to every server.
package approve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
)

const (
	// purpose separates the approver's proofs from the lines that the same key signs.
	purpose = "symbolon-approver-v1"
	// Path is where a portal answers the approver, and Header holds the proof.
	Path, Header = "/approver", "Approver"
	// MaxSize bounds what's sent either way, in bytes.
	MaxSize = 8 << 20
	// maxCommas bounds how many things a portal sends, since a few bytes of JSON can take hundreds in memory. No facts have as many
	// in MaxSize.
	maxCommas = 400_000
	// timeout bounds each request.
	timeout = 30 * time.Second
)

// ErrStranger is returned for a request that the line key didn't sign just now, for this portal and exactly this body.
var ErrStranger = errors.New("not the approver")

// proof is what the approver signs for each request. So nobody on the way can make it look older than it is.
type proof struct {
	Portal string `json:"portal"`
	Time   int64  `json:"time"`
	Body   string `json:"body"`
	facts.Says
}

// encoding is how a proof is written in a header.
var encoding = base64.RawURLEncoding.Strict()

// Prove returns the header for one request of the build that's called release.
func Prove(key *hybrid.PrivateKey, portal, release string, body []byte, now time.Time) (string, error) {
	sum := sha256.Sum256(body)
	payload, err := json.Marshal(proof{portal, now.UnixMilli(), hex.EncodeToString(sum[:]), facts.Say(release)})
	if err != nil {
		return "", err
	}
	signature, err := key.Sign(purpose, payload)
	return encoding.EncodeToString(payload) + "." + encoding.EncodeToString(signature), err
}

// CheckHeader returns the hash that the body must have, and what the approver says of itself. What costs time comes last, since anyone
// may ask.
func CheckHeader(key facts.Key, portal, header string) (body string, by facts.Says, err error) {
	first, second, _ := strings.Cut(header, ".")
	if len(first) > 1000 || len(second) != encoding.EncodedLen(hybrid.SignatureSize) {
		return "", by, ErrStranger
	}
	payload, bad := encoding.DecodeString(first)
	signature, worse := encoding.DecodeString(second)
	var p proof
	if bad != nil || worse != nil || json.Unmarshal(payload, &p) != nil || p.Portal != portal || time.Since(time.UnixMilli(p.Time)).Abs() > facts.Skew {
		return "", by, ErrStranger
	}
	if key.Verify(purpose, payload, signature) != nil {
		return "", by, ErrStranger
	}
	return p.Body, p.Says, nil
}

// CheckBody fails unless the body is what the proof is for.
func CheckBody(want string, body []byte) error {
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != want {
		return ErrStranger
	}
	return nil
}

// Takes says who can read something in full. It must be signed by nobody else, who would sign it without what they can't read.
type Takes struct {
	// Needs are the features and versions of lines to know.
	Needs []string `json:"needs,omitempty"`
	// Unread means that the server that says this can't.
	Unread bool `json:"unread,omitempty"`
}

// OK reports whether whoever says this may sign it.
func (t Takes) OK(by facts.Says) bool { return !t.Unread && !by.Lacks(t.Needs) }

// Refused says what to upgrade.
func (t Takes) Refused() string {
	if t.Unread {
		return "an upgrade of that server first, since it can't read all of it"
	}
	return "a newer symbolon approve"
}

// Held is what a server tells the approver. Nothing in it is believed but the lines, which are signed.
type Held struct {
	// Portal is where this answer came from, or empty for a request in a file. It's known here, so no server can claim it.
	Portal string `json:"-"`
	// Name is the server's, and Peers are the others in its list.
	Name  string   `json:"name"`
	Peers []string `json:"peers,omitempty"`
	RPID  string   `json:"rpId"`
	// Now is its clock, in Unix milliseconds.
	Now int64 `json:"now"`
	// Wait is the ID of its wait for a baseline, or empty.
	Wait string `json:"wait,omitempty"`
	// PeerWaits has the same of each other server that it has heard from, by name.
	PeerWaits map[string]string `json:"peerWaits,omitempty"`
	// Lacking are the others that can't read a facts.Restricted line, as far as it has heard.
	Lacking []string `json:"lacking,omitempty"`
	// LackingKeys are the same for facts.Keys.
	LackingKeys []string `json:"lackingKeys,omitempty"`

	Lines    []string           `json:"lines,omitempty"`
	Refusals []facts.Refusal    `json:"refusals,omitempty"`
	Blocks   []store.Learned    `json:"blocks,omitempty"`
	Pending  []Pending          `json:"pending,omitempty"`
	Accounts []accounts.Account `json:"accounts,omitempty"`
	Passkeys []facts.Passkey    `json:"passkeys,omitempty"`
	// Takes is about Accounts and Passkeys. If it isn't OK, those are a list that nobody can sign.
	Takes
	facts.Says
}

// Unsignable is a list of accounts that 0.6 can't sign either, and says why. "No" to the nameless one ends it there.
func (t Takes) Unsignable() []accounts.Account {
	return []accounts.Account{{ID: "this list takes " + t.Refused()}, {}}
}

// Pending is a change that waits at a server.
type Pending struct {
	Line facts.Line `json:"line"`
	// By is the ID of the account that asked for it, or empty for whoever has a link.
	By string `json:"by,omitempty"`
	Takes
}

// Withheld is the change without what it says, in place of one that isn't OK. 0.6 shows the purpose, and refuses to sign one it doesn't know.
func (p Pending) Withheld() Pending {
	p.Line = facts.Line{Who: p.Line.About(), Purpose: p.Line.Purpose + ", which takes " + facts.Purpose(p.Refused()) + ","}
	return p
}

// Sent is what the approver sends back: lines to enter.
type Sent struct {
	Lines []string `json:"lines"`
}

// Taken is what a server says about each line: nothing, or why it was refused.
type Taken struct {
	Refused []string `json:"refused"`
	// Waits means that the server keeps the lines, but they have no effect there yet.
	Waits bool `json:"waits"`
}

// Server is a portal the approver talks to.
type Server struct {
	// Portal is its URL.
	Portal string
	// Via is another URL to reach it at, such as the end of a tunnel, or empty.
	Via string
	// Version is what this build tells it it's called.
	Version string
}

// here names this machine, also from a container, where plain HTTP into a tunnel is safe.
var here = []string{"localhost", "127.0.0.1", "::1", "host.containers.internal"}

// ParseServer reads "URL" or "URL=URL", the second of which is where to reach the first.
func ParseServer(text string) (Server, error) {
	portal, via, _ := strings.Cut(text, "=")
	s := Server{Portal: strings.TrimSuffix(portal, "/"), Via: strings.TrimSuffix(via, "/")}
	for _, one := range []string{s.Portal, s.Via} {
		u, err := url.Parse(one)
		if one == "" && s.Portal != "" {
			continue
		}
		if err != nil || u.Host == "" || one != u.Scheme+"://"+u.Host {
			return s, fmt.Errorf("%q must be a portal's URL, or that and another one to reach it at, with \"=\" between them", text)
		}
	}
	reach := s.Portal
	if s.Via != "" {
		reach = s.Via
	}
	u, _ := url.Parse(reach) // parsed above
	if u.Scheme != "https" && (u.Scheme != "http" || !slices.Contains(here, u.Hostname()) && !strings.HasSuffix(u.Hostname(), ".localhost")) {
		return s, fmt.Errorf("%q must use https, or lead to this machine", reach)
	}
	return s, nil
}

// client never follows a redirect: the answer must come from the portal that the proof names.
var client = &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// ask sends one request to the portal, and reads its answer into out.
func (s Server) ask(ctx context.Context, key *hybrid.PrivateKey, method string, body []byte, out any) error {
	header, err := Prove(key, s.Portal, s.Version, body, time.Now())
	if err != nil {
		return err
	}
	reach := s.Portal
	if s.Via != "" {
		reach = s.Via
	}
	request, err := http.NewRequestWithContext(ctx, method, reach+Path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Host = strings.TrimPrefix(strings.TrimPrefix(s.Portal, "https://"), "http://")
	request.Header.Set(Header, header)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close() //nolint:errcheck // nothing is written
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d. Is this its line key, and the clock right?", s.Portal, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxSize+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxSize || bytes.Count(raw, []byte(",")) > maxCommas {
		return fmt.Errorf("%s sent too much", s.Portal)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: %w", s.Portal, err)
	}
	return nil
}

// Fetch returns what the server holds. One with more changes than can wait there would only wear down whoever is asked.
func (s Server) Fetch(ctx context.Context, key *hybrid.PrivateKey) (*Held, error) {
	held := Held{Portal: s.Portal}
	err := s.ask(ctx, key, http.MethodGet, nil, &held)
	if err == nil && len(held.Pending) > store.MaxSuggested {
		err = fmt.Errorf("%s sent %d pending changes, and a server has %d at most", s.Portal, len(held.Pending), store.MaxSuggested)
	}
	return &held, err
}

// Send gives the server lines to enter.
func (s Server) Send(ctx context.Context, key *hybrid.PrivateKey, lines []string) (*Taken, error) {
	body, err := json.Marshal(Sent{lines})
	if err != nil {
		return nil, err
	}
	if len(body) > MaxSize {
		return nil, fmt.Errorf("the lines have %d bytes, more than a server takes", len(body))
	}
	var taken Taken
	return &taken, s.ask(ctx, key, http.MethodPost, body, &taken)
}

// requestPrefix starts the text of a request, to carry to a machine that can't reach the server. One that takes more than 0.6 can read
// starts with newerPrefix, which 0.6 refuses.
const requestPrefix, newerPrefix = "symbolon-request-v1.", "symbolon-request-v2."

// WriteRequest returns a pending change as text, with what the server says about its account.
func WriteRequest(h Held) (string, error) {
	raw, err := json.Marshal(h)
	prefix := requestPrefix
	if slices.ContainsFunc(h.Pending, func(p Pending) bool { return len(p.Needs) > 0 }) {
		prefix = newerPrefix
	}
	return prefix + encoding.EncodeToString(raw), err
}

// ReadRequest reads what WriteRequest wrote.
func ReadRequest(text string) (*Held, error) {
	text = strings.Join(strings.Fields(text), "")
	body, found := strings.CutPrefix(text, requestPrefix)
	if !found {
		body, found = strings.CutPrefix(text, newerPrefix)
	}
	if !found && strings.HasPrefix(text, "symbolon-request-v") {
		return nil, errors.New("only a newer version can read that request: update this command")
	}
	raw, err := encoding.DecodeString(body)
	var h Held
	if !found || err != nil || json.Unmarshal(raw, &h) != nil || len(h.Pending) != 1 {
		return nil, errors.New("that isn't a request")
	}
	return &h, nil
}
