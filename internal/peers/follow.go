package peers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/trail"
)

// Each server signs where its audit trail ends, for all others, and sends the entries to those that trail.send_to names: docs/trail.md. None of
// that can hold up the facts: it goes after them, and what comes of it changes nothing about them.

const (
	// silence is how long a peer may say nothing of its trail before that's an event.
	silence = 10 * time.Minute
	// maxCopy is how many bytes each entry that there may be here adds to what the copies of one peer's may take.
	maxCopy = 1000
)

// Written sends the peers that get this server's trail what's new in it soon.
func (p *Peers) Written() {
	for _, one := range p.links {
		if slices.Contains(p.config.Trail.SendTo, one.Name()) {
			wake(one.written)
		}
	}
}

// tell sends a peer what this server says of its trail, once the peer has asked for that, and the next entries if it's to get those. One that
// lacks more waits for the rest until it has asked again. So one that keeps saying that it has nothing gets no more than one message each time.
func (p *Peers) tell(ctx context.Context, one *peer) error {
	ctx, cancel := context.WithTimeout(ctx, linkTimeout)
	defer cancel()
	has, room := one.follows.Swap(nil), int64(0)
	if has == nil {
		return nil
	}
	if slices.Contains(p.config.Trail.SendTo, one.Name()) {
		room = maxSize - trail.MaxSigned
	}
	m, err := p.store.State(ctx, *has, room)
	if err != nil {
		return err
	}
	m.Server, m.Time, m.Keep = p.config.Name(), time.Now().UTC().Truncate(time.Millisecond), int64(time.Duration(p.config.Trail.Keep).Seconds())
	text, _ := json.Marshal(m.Statement) // plain fields always marshal
	signature, err := p.config.Link.Key.Sign(trail.Purpose, text)
	if err != nil {
		return err
	}
	body := strings.Join(append([]string{string(text), base64.StdEncoding.EncodeToString(signature)}, m.Texts...), "\n")
	link, header, err := p.call(ctx, one)
	if err != nil {
		return err
	}
	defer link.conn.Close() //nolint:errcheck // the answer is complete, or already an error
	if _, err := link.exchange(ctx, http.MethodPost, "/trail", header, []byte(body)); err != nil {
		return fmt.Errorf("this server's audit trail: %w", err)
	}
	if last, _ := trail.Parse(m.End); last == m.Last {
		one.follows.Store(&last)
	}
	return nil
}

// follow keeps what a peer says of its trail, and notes if that isn't the one it was. What's refused is never quoted.
func (p *Peers) follow(ctx context.Context, from *peer, body []byte) ([]byte, error) {
	m, err := trail.ReadMessage(string(body))
	signature, bad := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || bad != nil || m.Server != from.Name() || from.Key.Verify(trail.Purpose, []byte(m.Signed), signature) != nil {
		return nil, errMessage
	}
	limits := p.config.Trail
	was, reasons, full, err := p.store.Follow(ctx, from.Name(), m, limits.Entries*maxCopy, time.Duration(limits.Keep), silence/2)
	if err != nil {
		return nil, err
	}
	if full {
		p.events.Record(ctx, telemetry.PeerTrailFull, "peer", from.Name())
	}
	for _, reason := range reasons {
		note := p.events.Record
		if reason == store.Expired || reason == store.KeepsLess {
			note = p.events.Trace
		}
		note(ctx, telemetry.PeerTrailChanged, "peer", from.Name(), "reason", reason, "was", was, "is", m.End)
	}
	return []byte("{}"), nil
}

// listen notes a peer that said something of its trail once, and nothing for a while. That goes by how long this process has been waiting, not by
// the time of day, which may jump, and which goes on while the machine sleeps.
func (p *Peers) listen(ctx context.Context, one *peer) {
	_, heard, err := p.store.Followed(ctx, one.Name())
	switch {
	case err != nil:
	case heard != one.heard || one.since.IsZero(): // another process may have heard it
		one.heard, one.since = heard, time.Now()
	case heard > 0 && time.Since(one.since) > silence:
		p.events.Record(ctx, telemetry.PeerSilent, "peer", one.Name())
	}
}
