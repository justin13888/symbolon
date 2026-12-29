package web

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// Suggestion is a change for the approver: exactly one of its fields.
type Suggestion struct {
	Account *Record `json:"account,omitempty" doc:"The whole account to save, new or changed."`
	Remove  string  `json:"remove,omitempty" doc:"The ID of the account to remove."`
	Unblock string  `json:"unblock,omitempty" doc:"The ID of the account to unblock."`
}

// suggest has a change wait for approval. It changes nothing by itself, so an admin's session is enough.
func (s *Server) suggest(ctx context.Context, me *account, in Suggestion) (*Empty, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	var l facts.Line
	switch {
	case in.Account != nil:
		a := accounts.Account(*in.Account)
		if err := a.Check(); err != nil {
			return nil, cantSave(err)
		}
		l = facts.Line{Purpose: facts.SetAccount, Account: &a}
	case in.Remove == me.ID:
		return nil, problem{http.StatusConflict, "You can't remove yourself. Ask another admin."}
	case in.Remove != "":
		l = facts.Line{Purpose: facts.RemoveAccount, Who: in.Remove}
	default:
		blocks, err := s.Store.Learned(ctx)
		if err != nil {
			return nil, err
		}
		if len(blocks[in.Unblock]) == 0 {
			return nil, store.ErrNotFound
		}
		l = facts.Line{Purpose: facts.Unblock, Who: in.Unblock}
		for _, b := range blocks[in.Unblock] { // the approver names those of every server
			l.Lifts = append(l.Lifts, b.ID)
		}
	}
	if err := s.ready(ctx, &l); err != nil {
		return nil, err
	}
	if err := s.note(ctx, &l); err != nil {
		return nil, err
	}
	if err := s.Store.Suggest(ctx, l, me.ID); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.ChangeAsked, "person", l.About(), "unknown", s.unknown(ctx, l.About()), "purpose", l.Purpose, "by", me.ID)
	return &Empty{}, nil
}

// unknown reports whether an ID that someone sent is no account's, so that the trail doesn't take it for one.
func (s *Server) unknown(ctx context.Context, id string) bool {
	_, err := s.Store.Account(ctx, id)
	return errors.Is(err, store.ErrNotFound)
}

// note notes for the trail what a line would change, before it does. The change has one name, whether it was asked for or signed.
func (s *Server) note(ctx context.Context, l *facts.Line) error {
	target, was, is := "", "", "" // all are noted, since one request may bring many lines
	if l.Passkey != nil {
		target = store.PasskeyHash(l.Passkey.ID)
	}
	if l.Replaces() {
		known, held, _, err := s.Store.Facts(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(known.Lines, func(k facts.Line) bool { return k.ID == l.ID }) { // or it changes nothing, and anyone can bring it again
			was, is = approve.Differ(held.Find(l.About()), l.Account)
		}
	}
	telemetry.Note(ctx, "change", store.PasskeyHash([]byte(l.Content())), "target", target, "was", was, "is", is)
	return nil
}

// ready fails if some server can't read the change yet: it would ignore a part, and nobody would notice. It also fails for an account that
// could be signed before, but not any more, by itself or in a baseline.
func (s *Server) ready(ctx context.Context, l *facts.Line) error {
	lacking, err := s.lacking(ctx, facts.Needs(*l))
	if err != nil {
		return err
	}
	if l.Partial {
		lacking = append(lacking, s.Config.Name())
	}
	if len(lacking) > 0 {
		return problem{http.StatusConflict, "Not every server can read that change yet. Upgrade first: " + strings.Join(lacking, ", ") + "."}
	}
	if l.Purpose != facts.SetAccount && l.Purpose != facts.Baseline {
		return nil
	}
	if lacking, err = s.lacking(ctx, []string{facts.Restricted}); err != nil {
		return err
	}
	keyless, err := s.lacking(ctx, []string{facts.Keys})
	if err != nil {
		return err
	}
	known, _, wait, err := s.Store.Facts(ctx)
	if err != nil {
		return err
	}
	signed := known.State()
	if l.Purpose == facts.SetAccount {
		if err := l.Account.CheckNew(signed.Find(l.About()), len(lacking) == 0, len(keyless) == 0); err != nil {
			return cantSave(err)
		}
		return nil
	}
	before := slices.Concat(signed.Accounts, signed.Clashes)
	if wait != "" || len(known.Lines) == 0 { // it can't tell a new account from one that it lost, so the approver's check has to do
		before = append(before, l.Baseline.Accounts...)
	}
	if err := l.Baseline.CheckNew(before, len(lacking) == 0, len(keyless) == 0); err != nil {
		return problem{http.StatusBadRequest, "That list can't be saved: " + err.Error() + "."}
	}
	return nil
}

// cantSave says what's wrong with an account.
func cantSave(err error) problem {
	return problem{http.StatusBadRequest, "That account can't be saved: " + err.Error() + "."}
}

// lacking returns the other servers that haven't said that they can read all of these.
func (s *Server) lacking(ctx context.Context, needs []string) (names []string, err error) {
	for _, p := range s.Config.Peers {
		said, err := s.Store.Peer(ctx, p.Name())
		if err != nil {
			return nil, err
		}
		if said.Lacks(needs) {
			names = append(names, p.Name())
		}
	}
	return names, nil
}

// OfChange names a pending change.
type OfChange struct {
	Change string `json:"change"`
}

// cancelChange withdraws a pending change: any for an admin, and one's own new passkey for others.
func (s *Server) cancelChange(ctx context.Context, me *account, in OfChange) (*Empty, error) {
	who := me.ID
	if me.Admin {
		who = ""
	}
	pending, err := s.Store.Pending(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Store.Withdraw(ctx, in.Change, who); err != nil {
		return nil, err
	}
	for _, p := range pending {
		if p.ID == in.Change {
			s.Events.Trace(ctx, telemetry.ChangeCanceled, "person", p.Account, "unknown", s.unknown(ctx, p.Account), "purpose", p.Line.Purpose, "change", store.PasskeyHash([]byte(p.Line.Content())), "by", me.ID)
		}
	}
	return &Empty{}, nil
}

// Written is a pending change as text.
type Written struct {
	Text string `json:"text" doc:"For symbolon approve --request."`
}

// writeRequest gives a pending change as text, for an approver that can't reach this server.
func (s *Server) writeRequest(ctx context.Context, me *account, in OfChange) (*Written, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	return s.written(ctx, func(p store.Pending) bool { return p.ID == in.Change }, true)
}

// written puts the pending change that fits into text, with what was signed about its account. If that's in a baseline, only an admin
// gets it, since it has every account. For whoever has a link, the command then says that it's unknown.
func (s *Server) written(ctx context.Context, fits func(store.Pending) bool, admin bool) (*Written, error) {
	held, err := s.held(ctx, fits, nil)
	if err != nil {
		return nil, err
	}
	if len(held.Pending) != 1 {
		return nil, store.ErrNotFound
	}
	who := held.Pending[0].Line.About()
	known, _, _, err := s.Store.Facts(ctx)
	if err != nil {
		return nil, err
	}
	held.Accounts, held.Passkeys, held.Refusals, held.Lines, held.Peers, held.PeerWaits = nil, nil, nil, nil, nil, nil
	held.Takes = approve.Takes{}
	// Whoever has a link gets this too, so it tells no version, and of what this server can read only what the change itself has.
	held.Says = facts.Says{Reads: facts.Needs(held.Pending[0].Line)}
	if a := held.Pending[0].Line.Account; a != nil && a.Machine { // which only an admin gets, to be told why it may say less
		held.Reads = facts.Say("").Reads
	} else {
		held.Lacking, held.LackingKeys = nil, nil
	}
	held.Blocks = slices.DeleteFunc(held.Blocks, func(b store.Learned) bool { return b.Account != who })
	for _, b := range held.Blocks {
		held.Refusals = append(held.Refusals, b.Refusal)
	}
	for _, l := range known.Lines {
		if l.Replaces() && l.About() == who {
			held.Lines = append(held.Lines, l.Text)
		}
	}
	if len(held.Lines) == 0 && admin { // any of those is newer than a baseline, or it would be forgotten
		for _, l := range known.Lines {
			if l.Purpose == facts.Baseline {
				held.Lines = append(held.Lines, l.Text)
			}
		}
	}
	text, err := approve.WriteRequest(*held)
	return &Written{text}, err
}

// PersonInvite names whom a link is for, with proof.
type PersonInvite struct {
	Answered
	Person  string `json:"person"`
	Replace bool   `json:"replace" doc:"The passkey replaces all others, and lifts a block."`
}

// Invited is a new link.
type Invited struct {
	Link string `json:"link"`
}

// newInvite makes a link with which someone makes a passkey, with a fresh passkey of an admin's.
func (s *Server) newInvite(ctx context.Context, me *account, in PersonInvite) (*Invited, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	if _, err := s.person(ctx, in.Person); err != nil {
		return nil, err
	}
	if _, err := s.confirm(ctx, me, newInvite, in.Person, in.Answered); err != nil {
		return nil, err
	}
	secret := rand.Text()
	if err := s.Store.NewInvite(ctx, in.Person, in.Replace, secret, time.Now().Add(facts.MaxLifetime)); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.ChangeAsked, "person", in.Person, "purpose", facts.Invite, "by", me.ID)
	return &Invited{s.Config.Portal.URL + "/join#" + secret}, nil // what follows the # is never sent, so no log has it
}

// person returns someone who can have passkeys.
func (s *Server) person(ctx context.Context, id string) (*accounts.Account, error) {
	a, err := s.Store.Account(ctx, id)
	if err == nil && a.Machine {
		return nil, problem{http.StatusBadRequest, "A machine has no passkeys."}
	}
	return a, err
}

// OfInvite is the secret from a link.
type OfInvite struct {
	Invite string `json:"invite"`
}

// errNoInvite refuses a link without saying what's wrong with it.
var errNoInvite = problem{http.StatusForbidden, "This link doesn't work any more. Ask an admin for a new one."}

// invited returns what a link allows, and for whom.
func (s *Server) invited(ctx context.Context, secret string) (store.Invite, *accounts.Account, error) {
	invite, err := s.Store.Invite(ctx, secret)
	if errors.Is(err, store.ErrNotFound) {
		return invite, nil, errNoInvite
	}
	if err != nil {
		return invite, nil, err
	}
	person, err := s.person(ctx, invite.Account)
	return invite, person, err
}

// InviteState is what a link is good for now.
type InviteState struct {
	Name     string `json:"name"`
	Username string `json:"username"`
	State    string `json:"state" enum:"open,waiting,approved,refused" doc:"Open until the passkey is made."`
	Left     int64  `json:"left" doc:"How long the link still works, in milliseconds."`
	Request  string `json:"request,omitempty" doc:"While it waits: the text for symbolon approve --request."`
}

// lookAtInvite says how far a link has got. The page asks again and again while the passkey waits.
func (s *Server) lookAtInvite(ctx context.Context, in *body[OfInvite]) (*InviteState, error) {
	invite, person, err := s.invited(ctx, in.Body.Invite)
	if err != nil {
		return nil, err
	}
	out := &InviteState{Name: person.Name, Username: person.Username, State: "open", Left: invite.Expires - time.Now().UnixMilli()}
	if invite.Passkey == nil {
		return out, nil
	}
	theirs, err := s.Store.Passkeys(ctx, person.ID)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(theirs, func(p store.Passkey) bool { return string(p.ID) == string(invite.Passkey) }) {
		out.State = "approved"
		return out, nil
	}
	written, err := s.written(ctx, func(p store.Pending) bool {
		return p.Line.Passkey != nil && string(p.Line.Passkey.ID) == string(invite.Passkey)
	}, false)
	if errors.Is(err, store.ErrNotFound) {
		out.State = "refused"
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.State, out.Request = "waiting", written.Text
	return out, nil
}

// beginInvited prompts the device of whoever has a link for their passkey.
func (s *Server) beginInvited(ctx context.Context, in *body[OfInvite]) (*passkey.Creation, error) {
	invite, person, err := s.invited(ctx, in.Body.Invite)
	if err != nil {
		return nil, err
	}
	if invite.Passkey != nil {
		return nil, errNoInvite
	}
	return s.Passkeys.Register(ctx, browser(ctx), person.ID, store.Permit{Invite: in.Body.Invite}, invite.Replace)
}

// InvitedPasskey is a new passkey, and the link that allows it.
type InvitedPasskey struct {
	NewPasskey
	Invite string `json:"invite"`
}

// addInvited has the passkey the device made wait for approval, and uses up the link.
func (s *Server) addInvited(ctx context.Context, in *body[InvitedPasskey]) (*Empty, error) {
	name, err := cleanName(in.Body.Name)
	if err != nil {
		return nil, err
	}
	return s.storePasskey(ctx, store.Permit{Invite: in.Body.Invite}, in.Body.Answered, name)
}

// SignedLine is a line as it was pasted.
type SignedLine struct {
	Line string `json:"line"`
}

// LineResult is what a signed line did.
type LineResult struct {
	Done   string `json:"done"`
	Invite string `json:"invite,omitempty" doc:"If the line allows making a passkey: the secret that a link would have."`
}

// useLine enters a line that someone pasted.
func (s *Server) useLine(ctx context.Context, in *body[SignedLine]) (*LineResult, error) {
	l, err := facts.Verify(s.Config.LineKey, s.Config.RPID, in.Body.Line)
	if err == nil {
		err = l.Usable(time.Now())
	}
	if err != nil {
		return nil, s.badLine(ctx, err)
	}
	if err := s.ready(ctx, l); err != nil {
		return nil, err
	}
	if l.Purpose == facts.Invite {
		return s.inviteByLine(ctx, l)
	}
	waits, err := s.enter(ctx, l)
	switch {
	case errors.Is(err, store.ErrOlder):
		return nil, problem{http.StatusConflict, "Nothing has changed: a later change was signed for that account already. Sign it again if you still want it."}
	case err != nil:
		return nil, err
	case waits:
		return &LineResult{Done: "Kept, without effect so far: this server waits until the list of all accounts is approved."}, nil
	}
	return &LineResult{Done: "Done."}, nil
}

// enter stores a line that a person brought, and tells the other servers.
func (s *Server) enter(ctx context.Context, l *facts.Line) (waits bool, err error) {
	if err := s.note(ctx, l); err != nil {
		return false, err
	}
	waits, err = s.Store.Enter(ctx, *l)
	if err != nil {
		return waits, err
	}
	s.Events.Record(ctx, telemetry.LineUsed, "person", l.About(), "purpose", l.Purpose)
	if event := map[facts.Purpose]telemetry.Event{
		facts.SetAccount: telemetry.AccountSaved, facts.RemoveAccount: telemetry.AccountRemoved, facts.Unblock: telemetry.PersonUnblocked,
		facts.AddPasskey: telemetry.PasskeyAdded, facts.StartOver: telemetry.PasskeyAdded,
	}[l.Purpose]; event != "" && !waits {
		s.Events.Record(ctx, event, "person", l.About(), "recovery", l.Purpose == facts.StartOver)
	}
	s.Peers.Changed()
	return waits, nil
}

// inviteByLine turns a line into a link, once.
func (s *Server) inviteByLine(ctx context.Context, l *facts.Line) (*LineResult, error) {
	who, err := s.Store.FindAccount(ctx, l.Who)
	if errors.Is(err, store.ErrNotFound) {
		return nil, problem{http.StatusNotFound, "No account has that email or username."}
	}
	if err != nil {
		return nil, err
	}
	if who, err = s.person(ctx, who.ID); err != nil {
		return nil, err
	}
	if err := s.note(ctx, l); err != nil {
		return nil, err
	}
	if err := s.Store.NewInvite(ctx, who.ID, l.Replace, l.ID, time.UnixMilli(l.Expires)); errors.Is(err, store.ErrUsed) {
		return nil, s.badLine(ctx, err)
	} else if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.LineUsed, "person", who.ID, "purpose", l.Purpose)
	return &LineResult{Done: "Now make the passkey.", Invite: l.ID}, nil
}

// badLine records why a line was refused, and says little about it. Anyone can send nonsense, so that counts apart.
func (s *Server) badLine(ctx context.Context, err error) problem {
	event := telemetry.LineRefused
	if errors.Is(err, facts.ErrMalformed) {
		event = telemetry.LineMalformed
	}
	s.Events.Record(ctx, event, "error", err)
	return problem{http.StatusForbidden, "That line isn't valid here. It may have expired or been used. Ask for a new one."}
}

// takes says who can read all of these lines, among lines that only a later version may be able to read.
func takes(known *facts.Set, unread bool, lines ...facts.Line) approve.Takes {
	return approve.Takes{Needs: append(facts.Needs(lines...), known.LaterVersions()...), Unread: unread}
}

// held returns what the approver may see: everything, with the pending changes that fit. What it can't read in full is withheld, as
// it would sign the rest. by is nil for one that isn't known yet.
func (s *Server) held(ctx context.Context, fits func(store.Pending) bool, by *facts.Says) (*approve.Held, error) {
	known, tables, wait, err := s.Store.Facts(ctx)
	if err != nil {
		return nil, err
	}
	out := &approve.Held{
		Name: s.Config.Name(), RPID: s.Config.RPID, Now: time.Now().UnixMilli(), Wait: wait, PeerWaits: map[string]string{},
		Refusals: known.Refusals, Accounts: tables.Accounts, Passkeys: tables.Passkeys, Says: facts.Say(s.Version),
	}
	all := facts.Line{Baseline: &facts.List{Accounts: tables.Accounts, Passkeys: tables.Passkeys}}
	if out.Takes = takes(&known, known.Partial() || all.Unread(), all); out.Unread || by != nil && !out.OK(*by) {
		out.Accounts, out.Passkeys = out.Unsignable(), nil
	}
	for _, p := range s.Config.Peers {
		said, err := s.Store.Peer(ctx, p.Name())
		if err != nil {
			return nil, err
		}
		if out.Peers = append(out.Peers, p.Name()); said.Holds != "" {
			out.PeerWaits[p.Name()] = said.Wait
		}
		if said.Lacks([]string{facts.Restricted}) {
			out.Lacking = append(out.Lacking, p.Name())
		}
		if said.Lacks([]string{facts.Keys}) {
			out.LackingKeys = append(out.LackingKeys, p.Name())
		}
	}
	for _, l := range known.Lines {
		out.Lines = append(out.Lines, l.Text)
	}
	out.Lines = append(out.Lines, known.Later...) // the command then says that it needs an update
	learned, err := s.Store.Learned(ctx)
	if err != nil {
		return nil, err
	}
	for _, blocks := range learned {
		out.Blocks = append(out.Blocks, blocks...)
	}
	pending, err := s.Store.Pending(ctx)
	state := known.State()
	for _, p := range pending {
		if !fits(p) {
			continue
		}
		lines, unread := []facts.Line{p.Line}, p.Line.Partial
		if old := state.Find(p.Account); old != nil && p.Line.Replaces() {
			lines, unread = append(lines, facts.Line{Account: old}), unread || old.Partial
		}
		one := approve.Pending{Line: p.Line, By: p.By, Takes: takes(&known, unread, lines...)}
		if one.Unread || by != nil && !one.OK(*by) {
			one = one.Withheld()
		}
		out.Pending = append(out.Pending, one)
	}
	return out, err
}

// approver answers `symbolon approve`, and nobody else. Who asks is settled before anything is read or told, and whatever is
// wrong with the proof, the answer is the same.
func (s *Server) approver(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	want, by, err := approve.CheckHeader(s.Config.LineKey, s.Config.Portal.URL, r.Header.Get(approve.Header))
	var raw []byte
	if err == nil {
		if raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, approve.MaxSize)); err == nil {
			err = approve.CheckBody(want, raw)
		}
	}
	if err != nil {
		s.Events.Record(ctx, telemetry.ApproverRefused, "error", err)
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	var answer any
	switch r.Method {
	case http.MethodGet:
		answer, err = s.held(ctx, func(store.Pending) bool { return true }, &by)
	case http.MethodPost:
		answer, err = s.takeApproved(ctx, raw)
	default:
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		slog.ErrorContext(ctx, "answering the approver", "error", err)
		s.Events.Record(ctx, telemetry.InternalError, "path", approve.Path)
		http.Error(w, "something went wrong", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		slog.WarnContext(ctx, "answering the approver", "error", err)
	}
}

// takeApproved enters what the approver signed.
func (s *Server) takeApproved(ctx context.Context, raw []byte) (*approve.Taken, error) {
	var sent approve.Sent
	if err := json.Unmarshal(raw, &sent); err != nil {
		return nil, err
	}
	taken := &approve.Taken{Refused: make([]string, len(sent.Lines))}
	for i, text := range sent.Lines {
		l, err := facts.Verify(s.Config.LineKey, s.Config.RPID, text)
		if err == nil {
			err = l.Usable(time.Now())
		}
		if err == nil && l.Purpose == facts.Invite {
			err = facts.ErrMalformed
		}
		if err == nil {
			err = s.ready(ctx, l)
		}
		if err == nil {
			_, err = s.enter(ctx, l)
		}
		if err != nil {
			taken.Refused[i] = err.Error()
		}
	}
	wait, err := s.Store.Wait(ctx)
	taken.Waits = wait != ""
	return taken, err
}
