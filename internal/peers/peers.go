// Package peers shares facts with the other servers: docs/peers.md. No server believes another. Each checks every signed
// line itself, and what isn't signed can only keep someone out.
package peers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

const (
	// interval is how often to talk when nothing changes.
	interval = time.Minute
	// firstWait is how long a server that starts waits for what it missed.
	firstWait = 10 * time.Second
	// maxSize bounds a message, in bytes. A signed line has about 6 kB, most of it the signature, so 340 fit: an account and two
	// passkeys each for over 100 people. After a baseline, which is one line for all of them, it's about 700.
	maxSize = 2 << 20
	// maxCommas bounds how many things are in one, since a few bytes of JSON can take hundreds in memory. A refusal has two or three
	// commas and a session about fourteen, so 500 sessions leave room for 10,000 refusals.
	maxCommas = 40_000
	// maxNames bounds the names in all of its objects together, in bytes as sent, quotes included. The decoder keeps names to notice one that's
	// repeated. Refusals and sessions that fill maxCommas have half as much, which leaves the rest to later versions.
	maxNames = 512 << 10
	// maxHash bounds the name of a server's facts, which is kept.
	maxHash = 2 * sha256.Size
	// maxStrangers bounds the connections to this server that haven't proven a peer's key.
	maxStrangers = 64
	// maxEach bounds those of one peer. An honest one has two, for its facts and its trail, or four during a swap, and
	// those that broke off take time to end.
	maxEach = 6
	// rest is how many times as long as a message took its sender waits for the next of its kind, for at most maxRest. So one
	// peer gets a fifth of a processor for its facts, and one for its trail.
	rest, maxRest = 4, 2 * time.Second
	// A peer may be hostile, so what's kept of its answer is bounded, and checked.
	maxSessions = 500
	// maxRefusals is more than this version can send, since it writes three fields of each. A message with more is refused, so none is lost unseen.
	maxRefusals = maxCommas/3 + 1
	// maxID bounds the ID of a session.
	maxID = 200
)

// message is what a server says of its facts. Lines and Refusals are absent while the other one's Hash isn't known to differ.
type message struct {
	Hash     string          `json:"hash"`
	Lines    []string        `json:"lines,omitempty"`
	Refusals []facts.Refusal `json:"refusals,omitempty"`
	// Later are lines of a later version than this server's. They're apart, since 0.6 stops at the first that it can't read.
	Later []string `json:"later,omitempty"`
	// Told reports whether Lines and Refusals are all there is.
	Told bool `json:"told,omitempty"`
	// End are the other server's sessions to end. Only the caller asks, and only if it has a portal, where someone would.
	End []string `json:"end,omitempty"`
	// Sessions are its own. Only the one that was called says, and only to one with a portal, which shows them.
	Sessions []store.Session `json:"sessions,omitempty"`
	// Wait is the ID of its wait for a baseline, or empty. The approver needs it for a server without a portal.
	Wait string `json:"wait,omitempty"`
	// Follows is the last number that the one that was called has of the caller's trail. Nil means that its version keeps none.
	Follows *int64 `json:"follows,omitempty"`
	facts.Says
}

// errMessage is all that's said of a message without sense, since an error of the decoder's quotes it into the log.
var errMessage = errors.New("the peer's message can't be read, or has too much in it")

// encode returns a message as it's sent, if a peer would take it. What nobody here can read must not hold up the rest.
func encode(m message) ([]byte, error) {
	raw, err := json.Marshal(m)
	commas := bytes.Count(raw, []byte(","))
	outgrown := len(raw) > maxSize || commas > maxCommas
	if outgrown && slices.ContainsFunc(m.Sessions, func(one store.Session) bool { return one.Certificate+one.Joined != "" }) {
		m.Sessions = slices.Clone(m.Sessions)
		for i := range m.Sessions {
			m.Sessions[i].Certificate, m.Sessions[i].Joined = "", "" // beta, so it goes first
		}
		return encode(m)
	}
	if outgrown && len(m.Later) > 0 {
		m.Later = nil
		return encode(m)
	}
	if err == nil && outgrown {
		return nil, fmt.Errorf("%w: %d bytes and %d commas, and a peer takes %d and %d", errOutgrown, len(raw), commas, maxSize, maxCommas)
	}
	return raw, err
}

// fits reports whether raw is JSON with names of at most maxNames, and at most maxRefusals refusals. It keeps none of them, so it takes little
// memory itself.
func fits(raw []byte) bool {
	reader := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true)) // decode refuses those
	for size := 0; size <= maxNames; {
		in, count := reader.StackIndex(reader.StackDepth())
		if count == maxRefusals+1 && reader.StackPointer() == jsontext.Pointer(fmt.Sprint("/refusals/", maxRefusals)) {
			return false // that was one too many
		}
		if in == jsontext.KindBeginObject && count%2 == 0 && reader.PeekKind() == jsontext.KindString {
			name, err := reader.ReadValue()
			if err != nil {
				return false
			}
			size += len(name)
		} else if _, err := reader.ReadToken(); err != nil {
			return err == io.EOF //nolint:errorlint // a cut message has another
		}
	}
	return false
}

// decode reads a message. It counts before it makes anything of what's there, and makes nothing of more than maxSessions sessions: "{}," in a
// message takes 240 bytes as one, and several times that while a list of them grows. It refuses a name that's in an object twice, which could
// have it make the same thing thousands of times, and text that isn't valid UTF-8, which grows. encode never writes either.
func decode(raw []byte) (message, error) {
	var read struct {
		message
		Sessions [maxSessions]store.Session  `json:"sessions"`
		Refusals *[maxRefusals]facts.Refusal `json:"refusals"` // 750 kB, so only if there are any
	}
	passOver := json.UnmarshalArrayFromAnyLength(true) // fewer than an array has places for, and more sessions
	if bytes.Count(raw, []byte(",")) > maxCommas || !fits(raw) || jsonv2.Unmarshal(raw, &read, passOver) != nil || len(read.Hash) > maxHash {
		return message{}, errMessage
	}
	// The places left over go.
	read.message.Sessions = slices.DeleteFunc(read.Sessions[:], func(one store.Session) bool { return one.ID == "" })
	if read.Refusals != nil {
		read.message.Refusals = slices.DeleteFunc(read.Refusals[:], func(one facts.Refusal) bool { return one.Kind == "" })
	}
	return read.message, nil
}

// errOutgrown means that this server has more to say than fits. A new baseline makes it less.
var errOutgrown = errors.New("this server's facts no longer fit in a message, so sign a new baseline")

// Result is how talking to a peer went, so that a monitor can tell a server that can't be reached from one that's wrong.
type Result string

// The results of talking to a peer.
const (
	// Reached means that it proved itself and answered.
	Reached Result = "reached"
	// Unreachable means no link, or one that broke: a server, firewall or network is down.
	Unreachable Result = "unreachable"
	// Unproven means that what answered doesn't hold the peer's key.
	Unproven Result = "unproven"
	// Refused means that the peer proved itself but refused this server. Its log says why.
	Refused Result = "refused"
	// Outdated means that all went well, but that it can't read all that's shared, or is too old. That server needs an upgrade.
	Outdated Result = "outdated"
	// Failed is anything else, such as this server's database or an answer without sense.
	Failed Result = "failed"
)

// Results lists every result.
var Results = []Result{Reached, Unreachable, Unproven, Refused, Outdated, Failed}

// errUnreachable marks the network's errors, errUnproven those of whoever answers, and errRefused the peer's once it's proven.
// errOutdated comes after everything else went well, and errTrouble with an errRefused that's no fault of this server's.
var (
	errUnreachable = errors.New("no working link")
	errUnproven    = errors.New("the peer's proof")
	errRefused     = errors.New("refused")
	errTrouble     = errors.New("it's busy, or something fails there")
	errOutdated    = errors.New("upgrade that server: it can't read all that's shared, or is more than one minor version behind")
)

// resultOf sorts an error of talk.
func resultOf(err error) Result {
	switch {
	case err == nil:
		return Reached
	case errors.Is(err, errUnreachable):
		return Unreachable
	case errors.Is(err, errUnproven):
		return Unproven
	case errors.Is(err, errRefused):
		return Refused
	case errors.Is(err, errOutdated):
		return Outdated
	}
	return Failed
}

// Peers talks to every peer.
type Peers struct {
	// Version is what this build tells them it's called.
	Version string

	config *config.Config
	store  *store.Store
	events *telemetry.Recorder
	links  []*peer
	room   room
}

// peer is one other server, and how this process last fared with it.
type peer struct {
	*config.Peer
	changed chan struct{}
	written chan struct{}            // as changed, for its audit trail alone
	serving map[string]chan struct{} // by path, so that nothing about a trail holds up a block
	// follows is the last number of this server's trail that it has, or nil if it's told no more before it says that again.
	follows atomic.Pointer[int64]
	// heard is when it last said something of its own, as stored, and since when this process saw that. Only listen uses them.
	heard int64
	since time.Time

	mu     sync.Mutex
	tried  int64
	result Result
	barred bool // for Status
}

// New returns what talks to the configured peers, by name.
func New(c *config.Config, s *store.Store, events *telemetry.Recorder) *Peers {
	p := &Peers{config: c, store: s, events: events, room: room{idle: idleTimeout, life: linkTimeout}}
	for _, one := range c.Peers {
		p.links = append(p.links, &peer{
			Peer: one, changed: make(chan struct{}, 1), written: make(chan struct{}, 1),
			serving: map[string]chan struct{}{"/facts": make(chan struct{}, 1), "/trail": make(chan struct{}, 1)},
		})
	}
	slices.SortFunc(p.links, func(a, b *peer) int { return strings.Compare(a.Name(), b.Name()) })
	return p
}

// Changed talks to every peer soon.
func (p *Peers) Changed() {
	for _, one := range p.links {
		wake(one.changed)
	}
}

// wake has whoever reads from due do that soon.
func wake(due chan struct{}) {
	select {
	case due <- struct{}{}:
	default: // it's already due
	}
}

// First asks every peer what this server missed, and gives up on those that don't answer soon.
func (p *Peers) First(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, firstWait)
	defer cancel()
	var wait sync.WaitGroup
	for _, one := range p.links {
		wait.Go(func() { _ = p.Talk(ctx, one.Name()) }) // Run says what's wrong
	}
	wait.Wait()
}

// Run talks to every peer on each change and once a minute, until ctx ends.
func (p *Peers) Run(ctx context.Context) {
	var wait sync.WaitGroup
	for _, one := range p.links {
		wait.Go(func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				p.report(ctx, one, p.Talk(ctx, one.Name()))
				wake(one.written)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					p.listen(ctx, one)
				case <-one.changed:
				}
			}
		})
		wait.Go(func() { // apart, so that no fact waits for it
			for {
				select {
				case <-ctx.Done():
					return
				case <-one.written:
					p.report(ctx, one, p.tell(ctx, one))
				}
			}
		})
	}
	wait.Wait()
}

// report notes that a peer couldn't be told something.
func (p *Peers) report(ctx context.Context, one *peer, err error) {
	if err != nil && ctx.Err() == nil {
		event := telemetry.PeerFailed
		if resultOf(err) == Outdated {
			event = telemetry.PeerOutdated
		}
		p.events.Record(ctx, event, "peer", one.Name(), "error", err)
	}
}

// Talk exchanges facts with one peer, once it has proven itself, and keeps what it says of its sessions. It returns an error for one
// that's outdated too, though all that worked.
func (p *Peers) Talk(ctx context.Context, name string) error {
	i := slices.IndexFunc(p.links, func(one *peer) bool { return one.Name() == name })
	if i < 0 {
		return store.ErrNotFound
	}
	one := p.links[i]
	err := p.talk(ctx, one)
	one.mu.Lock()
	defer one.mu.Unlock()
	one.tried, one.result = time.Now().UnixMilli(), resultOf(err)
	one.barred = one.result == Refused && !errors.Is(err, errTrouble)
	return err
}

// talk is Talk without the record of how it went.
func (p *Peers) talk(ctx context.Context, one *peer) error {
	ctx, cancel := context.WithTimeout(ctx, linkTimeout)
	defer cancel()
	one.follows.Store(nil)
	known, held, _, err := p.store.Facts(ctx)
	if err != nil {
		return err
	}
	ends, err := p.store.Endings(ctx, one.Name())
	if err != nil {
		return err
	}
	ask := message{Hash: known.Hash(), End: ends}
	link, header, err := p.call(ctx, one)
	if err != nil {
		return err
	}
	defer link.conn.Close() //nolint:errcheck // the answer is complete, or already an error
	exchange := func() (answer message, err error) {
		ask.Says = p.says(p.config.Portal != nil)
		raw, err := encode(ask)
		if err != nil {
			return answer, err
		}
		body, err := link.exchange(ctx, http.MethodPost, "/facts", header, raw)
		if err != nil {
			return answer, err
		}
		return decode(body)
	}
	answer, err := exchange()
	if err != nil {
		return err
	}
	if answer.Told {
		if err := p.learn(ctx, one, answer); err != nil {
			return err
		}
		if known, held, _, err = p.store.Facts(ctx); err != nil {
			return err
		}
		// Everything, since the peer may lack what this server has.
		if ask = tell(known); ask.Hash != answer.Hash {
			if answer, err = exchange(); err != nil {
				return err
			}
		}
	}
	if answer.Wait != "" && !facts.RandomID.MatchString(answer.Wait) {
		return errors.New("the peer's wait has no ID that could be one")
	}
	one.follows.Store(answer.Follows)
	said := answer.Kept()
	if err := p.store.Heard(ctx, store.Peer{Name: one.Name(), Holds: answer.Hash, Sessions: plausible(answer.Sessions, held.Accounts, p.config.Beta), Wait: answer.Wait, Says: said}, ends); err != nil {
		return err
	}
	if known.Partial() {
		slog.WarnContext(ctx, "upgrade this server: it can't read all that's shared")
	}
	if said.Lacks(facts.Needs(known.Lines...)) || said.Behind(p.Version) {
		return errOutdated
	}
	return nil
}

// call connects to a peer, once that has proven itself, and returns what proves this server on that link. The caller closes it.
func (p *Peers) call(ctx context.Context, one *peer) (*link, http.Header, error) {
	link, err := dial(ctx, one.Address, one.Key)
	if err != nil {
		return nil, nil, err
	}
	proof, err := p.config.Link.Key.Sign(callerPurpose, link.bound)
	if err != nil {
		return nil, nil, errors.Join(err, link.conn.Close())
	}
	return link, http.Header{callerHeader: {p.config.Issuer}, proofHeader: {base64.StdEncoding.EncodeToString(proof)}}, nil
}

// says is what this server says of itself. portal means that whoever would compare devices has one, which the beta is for.
func (p *Peers) says(portal bool) facts.Says {
	all := facts.Say(p.Version)
	if portal && p.config.Beta.DeviceJoin {
		all.Reads = append(all.Reads, facts.DeviceJoin)
	}
	if portal && p.config.Beta.DeviceHeader != "" {
		all.Reads = append(all.Reads, facts.DeviceHeader)
	}
	return all
}

// tell returns everything a server knows.
func tell(known facts.Set) message {
	m := message{Hash: known.Hash(), Refusals: known.Refusals, Later: known.Later, Told: true}
	for _, l := range known.Lines {
		m.Lines = append(m.Lines, l.Text)
	}
	slices.Sort(m.Lines) // by version first, since 0.6 stops at the first that it can't read
	return m
}

// learn checks every line that's new here, and stores what holds. It stops at one that doesn't, since an honest server has none, or
// has another line key and so no other kind. Refusals count anyway, so that such a one can still say whom to keep out. An honest
// newer server may have lines that this one can't read, so it passes over those, and keeps what the line key signed.
func (p *Peers) learn(ctx context.Context, from *peer, m message) error {
	known, held, _, err := p.store.Facts(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, l := range known.Lines {
		have[l.Text] = true
	}
	for _, text := range known.Later {
		have[text] = true
	}
	var fresh []facts.Line
	var later []string
	var refused error
	passed := 0
	for _, text := range slices.Concat(m.Lines, m.Later) {
		if have[text] {
			continue // checking a signature takes time
		}
		have[text] = true
		l, err := facts.Verify(p.config.LineKey, p.config.RPID, text)
		if errors.Is(err, facts.ErrLater) {
			if passed++; !errors.Is(err, facts.ErrLaterUnsigned) {
				later = append(later, l.Text)
			}
			continue
		}
		if err == nil && l.Purpose == facts.Invite {
			err = facts.ErrMalformed // which isn't for servers
		}
		if err != nil {
			refused = err
			break
		}
		fresh = append(fresh, *l)
	}
	if refused != nil {
		p.events.Record(ctx, telemetry.PeerRefused, "peer", from.Name(), "error", refused)
	}
	if passed > 0 {
		slog.WarnContext(ctx, "passed over lines of a later version, which an upgrade may read", "peer", from.Name(), "lines", passed, "signed", len(later))
	}
	for i := range m.Refusals {
		m.Refusals[i].Rest = false // it stands for what that server didn't keep, and this one makes its own
	}
	before := known.Hash()
	learned, err := p.store.Take(ctx, fresh, m.Refusals)
	if err != nil {
		return err
	}
	p.trace(ctx, from, learned, held.Passkeys, slices.Concat(known.Lines, learned.Lines))
	if len(later) > 0 {
		if err := p.store.Keep(ctx, later); err != nil {
			return err
		}
	}
	if known, _, _, err = p.store.Facts(ctx); err == nil && known.Hash() != before {
		for _, other := range p.links { // they may not know each other
			if other != from {
				wake(other.changed)
			}
		}
	}
	return err
}

// trace has the trail say what this server learned from a peer. Each has the peer's name, so it can't pass for what happened here, and the limits
// of whoever acts for someone else, since a hostile one makes up blocks. What an account was and is, only the server where it was changed says.
// A removal names the passkey's ID and key, so it takes those that were known to say which that is, as others do.
func (p *Peers) trace(ctx context.Context, from *peer, learned facts.Set, passkeys []facts.Passkey, lines []facts.Line) {
	names := map[string]string{}
	if len(learned.Refusals) > 0 {
		for _, l := range lines {
			if l.Passkey != nil {
				passkeys = append(passkeys, *l.Passkey)
			}
			if l.Baseline != nil {
				passkeys = append(passkeys, l.Baseline.Passkeys...)
			}
		}
		for _, one := range passkeys {
			names[one.Key()] = store.PasskeyHash(one.ID)
		}
	}
	for _, r := range learned.Refusals {
		event := telemetry.PersonBlocked
		if r.Kind == facts.RemovedPasskey {
			event = telemetry.PasskeyRemoved
		}
		p.events.Trace(ctx, event, "peer", from.Name(), "person", r.Account, "target", names[r.ID])
	}
	for _, l := range learned.Lines {
		target := ""
		if l.Passkey != nil {
			target = store.PasskeyHash(l.Passkey.ID)
		}
		p.events.Trace(ctx, telemetry.LineUsed, "peer", from.Name(), "person", l.About(), "purpose", l.Purpose, "change", store.PasskeyHash([]byte(l.Content())), "target", target)
	}
}

// Status is what the portal and the metrics say about a peer.
type Status struct {
	Name string
	// Portal is the URL of its portal, or empty.
	Portal string
	Result Result
	// Barred means that it was Refused for what this server is or says, not because the other one is in trouble.
	Barred bool
	// Checked is when this process last tried, in Unix milliseconds, or 0.
	Checked int64
	// InStep means that it had the same facts as this server has now, that both can read them all, and that it has no sessions left to
	// end, as of its last answer.
	InStep bool
	// Waits means that it waits for a baseline.
	Waits bool
	// Partial means that this server can't read all it has, so that it's the one to upgrade.
	Partial bool
	// Version is what it called itself, or empty.
	Version string
}

// recent is how old the last try may be before Status asks for another.
const recent = 10 * time.Second

// Status returns how every peer is, by name, and tries again soon where that's not known from just now.
func (p *Peers) Status(ctx context.Context) ([]Status, error) {
	known, _, _, err := p.store.Facts(ctx)
	if err != nil {
		return nil, err
	}
	hash, needs, partial := known.Hash(), facts.Needs(known.Lines...), known.Partial()
	all := []Status{}
	for _, one := range p.links {
		one.mu.Lock()
		tried, result, barred := one.tried, one.result, one.barred
		one.mu.Unlock()
		if time.Since(time.UnixMilli(tried)) > recent {
			wake(one.changed)
		}
		said, err := p.store.Peer(ctx, one.Name())
		if err != nil {
			return nil, err
		}
		ends, err := p.store.Endings(ctx, one.Name())
		if err != nil {
			return nil, err
		}
		all = append(all, Status{
			Name: one.Name(), Portal: one.Portal, Result: result, Barred: barred, Checked: tried, Waits: said.Wait != "", Partial: partial, Version: said.Version,
			InStep: said.Holds == hash && len(ends) == 0 && !partial && !said.Lacks(needs),
		})
	}
	return all, nil
}

// passkeyHash matches a store.PasskeyHash, deviceID the ID of a device, and mark a store.Mark. A peer can't make people read text of its own there.
var (
	passkeyHash = regexp.MustCompile(`^[0-9a-f]{16}$`)
	deviceID    = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	mark        = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// plausible drops sessions the peer can't really have, and words of its own, so that it can't have people read any: a browser is
// one that AgentName knows, and an app is one that a signed account may use. What the beta doesn't use isn't kept either.
func plausible(sessions []store.Session, known []accounts.Account, beta config.Beta) []store.Session {
	var kept []store.Session
	for _, one := range sessions {
		i := slices.IndexFunc(known, func(a accounts.Account) bool { return a.ID == one.Person })
		if i < 0 || one.ID == "" || len(one.ID) > maxID || !passkeyHash.MatchString(one.Passkey) ||
			one.Created <= 0 || max(one.Created, one.Used) > time.Now().Add(time.Hour).UnixMilli() {
			continue
		}
		if !slices.Contains(agentNames, one.Agent) {
			one.Agent = unknownAgent
		}
		if !deviceID.MatchString(one.Device) || one.Since <= 0 || one.Since > one.Created {
			one.Device, one.Since = "", 0
		}
		if beta.DeviceHeader == "" || !mark.MatchString(one.Certificate) {
			one.Certificate = ""
		}
		if !beta.DeviceJoin || !mark.MatchString(one.Joined) {
			one.Joined = ""
		}
		said := one.Apps
		one.Apps = slices.DeleteFunc(slices.Sorted(maps.Keys(known[i].Apps)), func(app string) bool { return !slices.Contains(said, app) })
		kept = append(kept, one)
	}
	return kept
}

// Server returns the server that Talk talks to, with its TLS ready.
func (p *Peers) Server() (*http.Server, error) {
	secure, err := listenConfig()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /facts", p.prove)
	mux.HandleFunc("POST /facts", func(w http.ResponseWriter, r *http.Request) { p.receive(w, r, p.learnFrom) })
	mux.HandleFunc("POST /trail", func(w http.ResponseWriter, r *http.Request) { p.receive(w, r, p.follow) })
	var plain http.Protocols // HTTP/2 would let one connection send many requests at once
	plain.SetHTTP1(true)
	return &http.Server{
		Protocols: &plain, Addr: p.config.Link.Listen, Handler: mux, TLSConfig: secure, ReadHeaderTimeout: linkTimeout, ErrorLog: log.New(quiet{}, "", 0),
		ConnState: p.room.track,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, conn)
		},
	}, err
}

// prove signs the connection, so that the caller knows who is at this end.
func (p *Peers) prove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	bound, err := binding(*r.TLS)
	if err == nil {
		var proof []byte
		if proof, err = p.config.Link.Key.Sign(calledPurpose, bound); err == nil {
			_, err = w.Write(proof) //nolint:gosec // a signature, never a page
		}
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "proving this server", "error", err)
		http.Error(w, "can't prove this server", http.StatusInternalServerError)
	}
}

// receive reads a peer's message, and answers with what do makes of it. If that's errMessage, the peer is at fault.
func (p *Peers) receive(w http.ResponseWriter, r *http.Request, do func(ctx context.Context, from *peer, body []byte) ([]byte, error)) {
	ctx := r.Context()
	from, err := p.caller(r) // before the body, so that a stranger can't make this server hold it
	if err != nil {
		p.events.Record(ctx, telemetry.PeerRefused, "error", err)
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	if conn, tracked := ctx.Value(connKey{}).(net.Conn); tracked {
		if err := p.room.admit(conn, from); err != nil {
			if errors.Is(err, errEvicted) {
				slog.WarnContext(ctx, "a peer's connection was lost", "peer", from.Name(), "error", err)
			} else {
				p.events.Record(ctx, telemetry.PeerRefused, "peer", from.Name(), "error", err)
			}
			w.Header().Set("Connection", "close")
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
	}
	// One of each kind at a time from each, so that many can't fill the memory together.
	serving := from.serving[r.URL.Path]
	select {
	case serving <- struct{}{}:
	case <-time.After(turnTimeout):
		p.events.Record(ctx, telemetry.PeerRefused, "peer", from.Name(), "error", "an earlier message of its isn't done")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	var raw []byte
	body, unread := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSize))
	began := time.Now()
	defer func() { time.AfterFunc(min(rest*time.Since(began), maxRest), func() { <-serving }) }()
	if err = unread; err == nil {
		raw, err = do(ctx, from, body)
	}
	if unread != nil || errors.Is(err, errMessage) {
		p.events.Record(ctx, telemetry.PeerRefused, "peer", from.Name(), "error", err)
		http.Error(w, "can't read that", http.StatusBadRequest)
		return
	}
	if err != nil {
		slog.ErrorContext(ctx, "answering a peer", "peer", from.Name(), "error", err)
		http.Error(w, "can't answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(raw); err != nil {
		slog.WarnContext(ctx, "answering a peer", "peer", from.Name(), "error", err)
	}
}

// learnFrom learns the facts that a peer sends, and answers with this server's sessions and what the peer may lack.
func (p *Peers) learnFrom(ctx context.Context, from *peer, body []byte) ([]byte, error) {
	said, err := decode(body)
	if err != nil {
		return nil, err
	}
	answer, err := p.answer(ctx, from, said)
	if err != nil {
		return nil, err
	}
	answer.Says = p.says(from.Portal != "")
	return encode(answer)
}

// answer is what learnFrom does once it has read everything.
func (p *Peers) answer(ctx context.Context, from *peer, said message) (message, error) {
	if from.Portal != "" {
		for some := range slices.Chunk(said.End, 1000) { // all at once would take several times the message
			ended, err := p.store.EndSessions(ctx, some)
			if err != nil {
				return message{}, err
			}
			for _, one := range ended {
				p.events.Trace(ctx, telemetry.SessionEnded, "peer", from.Name(), "person", one.Person, "target", one.ID)
			}
		}
	}
	if said.Told {
		if err := p.learn(ctx, from, said); err != nil {
			return message{}, err
		}
	}
	known, _, wait, err := p.store.Facts(ctx)
	if err != nil {
		return message{}, err
	}
	answer := message{Hash: known.Hash()}
	if answer.Hash != said.Hash && !said.Told {
		answer = tell(known)
	}
	number, _, err := p.store.Followed(ctx, from.Name())
	if err != nil {
		return message{}, err
	}
	answer.Follows = &number
	if answer.Wait = wait; from.Portal == "" {
		return answer, nil
	}
	answer.Sessions, err = p.store.Newest(ctx, maxSessions)
	if err != nil {
		return answer, err
	}
	p.mark(ctx, from, said.Says, answer.Sessions)
	return answer, nil
}

// mark adds what tells a peer's portal which of its devices each session is on, as far as both have that on. No other peer hears of a join.
// Nobody is kept out by it, so if it fails, the rest goes on without.
func (p *Peers) mark(ctx context.Context, from *peer, said facts.Says, sessions []store.Session) {
	all, err := p.store.Joins(ctx, p.config.Beta.DeviceJoin && !said.Lacks([]string{facts.DeviceJoin}), p.config.Beta.DeviceHeader != "" && !said.Lacks([]string{facts.DeviceHeader}))
	if err != nil {
		slog.ErrorContext(ctx, "leaving out which devices are one", "peer", from.Name(), "error", err)
	}
	joined, certificates := map[string]string{}, map[string]string{}
	for _, j := range all {
		switch {
		case j.Server == "":
			certificates[j.Device] = j.Mark
		case j.Server == from.Name() && !j.Portal:
			joined[j.Device] = j.Mark
		}
	}
	for i, one := range sessions {
		sessions[i].Joined, sessions[i].Certificate = joined[one.Device], certificates[one.Device]
	}
}

// caller returns the peer at the other end, or fails if it's none.
func (p *Peers) caller(r *http.Request) (*peer, error) {
	for _, one := range p.links {
		if one.Issuer != r.Header.Get(callerHeader) {
			continue
		}
		bound, err := binding(*r.TLS)
		if err != nil {
			return nil, err
		}
		proof, err := base64.StdEncoding.DecodeString(r.Header.Get(proofHeader))
		if err != nil {
			return nil, err
		}
		return one, one.Key.Verify(callerPurpose, bound, proof)
	}
	return nil, errors.New("no such peer")
}
