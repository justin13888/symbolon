package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/line"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// The actions that need a fresh passkey. Each prompt names its action and target, and allows only that.
const (
	addPasskey    = "add-passkey"
	renamePasskey = "rename-passkey"
	removePasskey = "remove-passkey"
	block         = "block"
	endAnySession = "end-session"
)

// portalPages serves the portal's host.
func (s *Server) portalPages() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page("portal"))
	mux.HandleFunc("GET /line", s.page("line"))
	api := newAPI(mux)
	s.sharedAPI(api, true)
	s.portalAPI(api)
	return s.common(mux)
}

// portalAPI is what only the portal needs.
func (s *Server) portalAPI(api huma.API) {
	handle(s, api, http.MethodGet, "/api/portal", "portal", func(ctx context.Context, _ *struct{}) (*SignedIn, error) {
		me, err := s.me(ctx)
		if errors.Is(err, errSignedOut) {
			return &SignedIn{}, nil
		}
		if err != nil {
			return nil, err
		}
		portal, err := s.portal(ctx, me)
		return &SignedIn{portal}, err
	})
	handle(s, api, http.MethodGet, "/api/status", "status", s.status)
	action(s, api, "/api/confirm/ask", "askConfirmation", s.ask)
	action(s, api, "/api/passkeys/begin", "beginPasskey", s.beginPasskey)
	action(s, api, "/api/passkeys/add", "addPasskey", s.finishPasskey)
	action(s, api, "/api/passkeys/rename", "renamePasskey", s.renamePasskey)
	action(s, api, "/api/passkeys/remove", "removePasskey", s.removePasskey)
	action(s, api, "/api/sessions/end", "endSession", s.endSession)
	action(s, api, "/api/people/block", "block", s.block)
	handle(s, api, http.MethodPost, "/api/lines/use", "useLine", s.useLine)
	handle(s, api, http.MethodPost, "/api/lines/add-passkey", "addPasskeyByLine", s.addByLine)
}

// me returns who is signed in to the portal on this browser, or errSignedOut, and keeps them signed in.
func (s *Server) me(ctx context.Context) (*account, error) {
	me, session, err := s.peek(ctx)
	if err != nil {
		return nil, err
	}
	return me, s.Store.Use(ctx, session)
}

// peek is me for what the page does on its own, which must not keep anyone signed in.
func (s *Server) peek(ctx context.Context) (*account, store.Session, error) {
	none := store.Session{}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), true)
	if err != nil {
		return nil, none, err
	}
	list, err := s.accounts(ctx, sessions)
	if err != nil {
		return nil, none, err
	}
	if len(list) == 0 {
		return nil, none, errSignedOut
	}
	session := sessions[0] // there's only ever one
	if session.Idle() {
		s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "by", "idle")
		return nil, none, errors.Join(errSignedOut, s.Store.EndSession(ctx, session.Person, session.ID))
	}
	return &list[0], session, nil
}

// action registers something a person signed in to the portal may do.
func action[In, Out any](s *Server, api huma.API, path, id string, do func(context.Context, *account, In) (*Out, error)) {
	handle(s, api, http.MethodPost, path, id, func(ctx context.Context, in *body[In]) (*Out, error) {
		me, err := s.me(ctx)
		if err != nil {
			return nil, err
		}
		return do(ctx, me, in.Body)
	})
}

// confirm checks that this person just used a passkey for exactly this action.
func (s *Server) confirm(ctx context.Context, me *account, action, target string, in Answered) error {
	person, _, err := s.Passkeys.Check(ctx, browser(ctx), action+" "+target, in.ID, in.Answer)
	if err != nil {
		return err
	}
	if person.ID != me.ID {
		return problem{http.StatusForbidden, "That passkey belongs to another account."}
	}
	return nil
}

var (
	// errAdminsOnly refuses what only admins may do.
	errAdminsOnly = problem{http.StatusForbidden, "Only admins can do that."}
	// errSignedOut refuses what needs someone signed in to the portal.
	errSignedOut = problem{http.StatusUnauthorized, "You're signed out. Reload the page."}
)

// Confirmation is what a fresh passkey should allow.
type Confirmation struct {
	Action string `json:"action" enum:"add-passkey,rename-passkey,remove-passkey,block,end-session"`
	Target string `json:"target" doc:"The passkey, person or session it's for. Empty for a new passkey."`
}

// ask prompts for a passkey to confirm exactly one action on one target.
func (s *Server) ask(ctx context.Context, me *account, in Confirmation) (*passkey.Question, error) {
	return s.Passkeys.Ask(ctx, browser(ctx), me.ID, in.Action+" "+in.Target)
}

// beginPasskey prompts the device for a new passkey, once a present one has confirmed it.
func (s *Server) beginPasskey(ctx context.Context, me *account, in NewPasskey) (*passkey.Creation, error) {
	if _, err := cleanName(in.Name); err != nil {
		return nil, err
	}
	if err := s.confirm(ctx, me, addPasskey, "", in.Answered); err != nil {
		return nil, err
	}
	return s.Passkeys.Register(ctx, browser(ctx), me.ID, store.Permit{Session: me.Session})
}

// NewPasskey is a passkey's answer, and a name for the new one.
type NewPasskey struct {
	Answered
	Name string `json:"name"`
}

// finishPasskey stores the passkey the device made.
func (s *Server) finishPasskey(ctx context.Context, me *account, in NewPasskey) (*Empty, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	return s.storePasskey(ctx, store.Permit{Session: me.Session}, in.Answered, name)
}

// storePasskey checks and stores a new passkey, if its permit still holds.
func (s *Server) storePasskey(ctx context.Context, by store.Permit, in Answered, name string) (*Empty, error) {
	person, err := s.Passkeys.Add(ctx, browser(ctx), by, in.ID, name, in.Answer)
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PasskeyAdded, "person", person, "recovery", by.Line.ID != "")
	s.Sender.Changed()
	return &Empty{}, nil
}

// cleanName trims a passkey's name, and refuses one that's empty or too long.
func cleanName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 60 {
		return "", problem{http.StatusBadRequest, "Give the passkey a name of up to 60 characters."}
	}
	return name, nil
}

// keyID decodes a passkey's ID. A bad one matches nothing.
func keyID(text string) []byte {
	id, _ := base64.RawURLEncoding.DecodeString(text)
	return id
}

// PasskeyName is a new name for a passkey.
type PasskeyName struct {
	Answered
	Passkey string `json:"passkey"`
	Name    string `json:"name"`
}

// renamePasskey changes the name of one of one's own passkeys.
func (s *Server) renamePasskey(ctx context.Context, me *account, in PasskeyName) (*Empty, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	// A thief with an open page could swap two names, so that the wrong one gets removed.
	if err := s.confirm(ctx, me, renamePasskey, in.Passkey, in.Answered); err != nil {
		return nil, err
	}
	return &Empty{}, s.Store.RenamePasskey(ctx, me.ID, keyID(in.Passkey), name)
}

// PasskeyRemoval names a passkey to remove, with proof.
type PasskeyRemoval struct {
	Answered
	Passkey string `json:"passkey"`
}

// removePasskey removes one of one's own passkeys, and the sessions it started.
func (s *Server) removePasskey(ctx context.Context, me *account, in PasskeyRemoval) (*Empty, error) {
	if err := s.confirm(ctx, me, removePasskey, in.Passkey, in.Answered); err != nil {
		return nil, err
	}
	if err := s.Store.RemovePasskey(ctx, me.ID, keyID(in.Passkey)); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PasskeyRemoved, "person", me.ID)
	s.Sender.Changed()
	return &Empty{}, nil
}

// SessionEnd names a session to end. Someone else's needs proof, as in Answered.
type SessionEnd struct {
	ID      string          `json:"id,omitempty"`
	Answer  json.RawMessage `json:"answer,omitempty"`
	Session string          `json:"session"`
}

// endSession ends one's own session, or with a fresh passkey, as an admin, anyone's.
func (s *Server) endSession(ctx context.Context, me *account, in SessionEnd) (*Empty, error) {
	local, err := s.Store.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	remote, err := s.Store.ReplicaSessions(ctx)
	if err != nil {
		return nil, err
	}
	for i, session := range append(local, remote...) {
		if session.ID != in.Session {
			continue
		}
		if session.Person != me.ID {
			if !me.Admin {
				return nil, errAdminsOnly
			}
			if err := s.confirm(ctx, me, endAnySession, in.Session, Answered{in.ID, in.Answer}); err != nil {
				return nil, err
			}
		}
		s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "by", me.ID)
		if i < len(local) {
			return &Empty{}, s.Store.EndSession(ctx, session.Person, session.ID)
		}
		defer s.Sender.Changed()
		return &Empty{}, s.Store.EndOnReplica(ctx, session.ID)
	}
	return nil, store.ErrNotFound
}

// PersonBlock names a person to block, with proof.
type PersonBlock struct {
	Answered
	Person string `json:"person"`
}

// block ends everything of an account's and keeps them out, with a fresh passkey of an admin's.
func (s *Server) block(ctx context.Context, me *account, in PersonBlock) (*Empty, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	if _, err := s.Store.Account(ctx, in.Person); err != nil {
		return nil, err
	}
	if err := s.confirm(ctx, me, block, in.Person, in.Answered); err != nil {
		return nil, err
	}
	if err := s.Store.Block(ctx, in.Person); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PersonBlocked, "person", in.Person, "by", me.ID)
	s.Sender.Changed()
	return &Empty{}, nil
}

// line checks a signed line, and finds the account it names.
func (s *Server) line(ctx context.Context, text string) (*line.Line, *accounts.Account, error) {
	l, err := line.Verify(s.Config.Portal.LineKey, s.Config.Portal.URL, text, time.Now())
	if err != nil {
		return nil, nil, s.badLine(ctx, err)
	}
	about := l.Account
	if about == nil {
		about, err = s.Store.FindAccount(ctx, l.Who)
	}
	missing := errors.Is(err, store.ErrNotFound)
	if missing {
		about = &accounts.Account{}
	} else if err != nil {
		return nil, nil, err
	}
	// First, so that a used line that removed the account is refused like any other.
	if err := s.Store.CheckLine(ctx, about.ID, stored(l)); errors.Is(err, store.ErrUsed) {
		return nil, nil, s.badLine(ctx, err)
	} else if err != nil {
		return nil, nil, err
	}
	if missing {
		return nil, nil, problem{http.StatusNotFound, "No account has that email or username."}
	}
	if about.Machine && (l.Purpose == line.AddPasskey || l.Purpose == line.StartOver) {
		return nil, nil, problem{http.StatusBadRequest, "A machine has no passkeys."}
	}
	return l, about, nil
}

// badLine records why a line was refused, and says little about it. Anyone can send nonsense, so that counts apart.
func (s *Server) badLine(ctx context.Context, err error) problem {
	event := telemetry.LineRefused
	if errors.Is(err, line.ErrMalformed) {
		event = telemetry.LineMalformed
	}
	s.Events.Record(ctx, event, "error", err)
	return problem{http.StatusForbidden, "That line isn't valid. It may have expired, been used, or be older than a later change. Ask for a new one."}
}

// stored is what the store needs to know of a line.
func stored(l *line.Line) store.Line { return store.Line{ID: l.ID, Created: l.Created.UnixMilli()} }

// used records that a line did its work, and sends the change on.
func (s *Server) used(ctx context.Context, l *line.Line, about *accounts.Account, event telemetry.Event) {
	s.Events.Record(ctx, telemetry.LineUsed, "person", about.ID, "purpose", l.Purpose)
	s.Events.Record(ctx, event, "person", about.ID)
	s.Sender.Changed()
}

// permit is what a line allows a new passkey to do.
func permit(l *line.Line) store.Permit {
	return store.Permit{Line: stored(l), StartOver: l.Purpose == line.StartOver}
}

// LineResult is what a signed line did, or the prompt it allows.
type LineResult struct {
	Done   string            `json:"done" doc:"What has changed, or will once the passkey is made."`
	Prompt *passkey.Creation `json:"prompt,omitempty" doc:"Absent if the line needs no passkey."`
}

// SignedLine is a line as it was pasted.
type SignedLine struct {
	Line string `json:"line"`
}

// useLine makes the change a line asks for, or prompts the device for a new passkey.
func (s *Server) useLine(ctx context.Context, in *body[SignedLine]) (*LineResult, error) {
	l, about, err := s.line(ctx, in.Body.Line)
	if err != nil {
		return nil, err
	}
	switch l.Purpose {
	case line.SetAccount:
		before, err := s.Store.Account(ctx, about.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err := s.Store.SetAccount(ctx, *about, stored(l)); err != nil {
			return nil, err
		}
		s.used(ctx, l, about, telemetry.AccountSaved)
		return &LineResult{Done: saved(before, about)}, nil
	case line.RemoveAccount:
		if err := s.Store.RemoveAccount(ctx, about.ID, stored(l)); err != nil {
			return nil, err
		}
		s.used(ctx, l, about, telemetry.AccountRemoved)
		return &LineResult{Done: about.Name + " is removed."}, nil
	case line.Unblock:
		if err := s.Store.Unblock(ctx, about.ID, stored(l)); err != nil {
			return nil, err
		}
		s.used(ctx, l, about, telemetry.PersonUnblocked)
		return &LineResult{Done: about.Name + " is unblocked."}, nil
	}
	done := "Passkey added for " + about.Name + "."
	if l.Purpose == line.StartOver {
		done = "This is now the only passkey of " + about.Name + ", who isn't blocked."
	}
	prompt, err := s.Passkeys.Register(ctx, browser(ctx), about.ID, permit(l))
	return &LineResult{done, prompt}, err
}

// saved says what a line did to an account, so that one signed with the wrong ID doesn't go unnoticed.
func saved(before, after *accounts.Account) string {
	name := func(a *accounts.Account) string {
		if a.Admin {
			return a.Name + " (" + a.Username + ", an admin)"
		}
		return a.Name + " (" + a.Username + ")"
	}
	if before == nil {
		return "Saved new account " + after.ID + ": " + name(after) + "."
	}
	return "Saved account " + after.ID + ": " + name(after) + ". It was " + name(before) + "."
}

// LinePasskey is a new passkey, and the line that allows it.
type LinePasskey struct {
	Answered
	Line string `json:"line"`
}

// unnamed is what a passkey from a line is called, until its owner renames it like any other.
const unnamed = "New passkey"

// addByLine stores the passkey the device made, and uses up the line.
func (s *Server) addByLine(ctx context.Context, in *body[LinePasskey]) (*Empty, error) {
	l, about, err := s.line(ctx, in.Body.Line)
	if err != nil {
		return nil, err
	}
	if l.Purpose != line.AddPasskey && l.Purpose != line.StartOver {
		return nil, problem{http.StatusBadRequest, "That line is for something else."}
	}
	blocked, err := s.Store.Blocked(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.storePasskey(ctx, permit(l), in.Body.Answered, unnamed)
	if err == nil {
		s.Events.Record(ctx, telemetry.LineUsed, "person", about.ID, "purpose", l.Purpose)
		if slices.Contains(blocked, about.ID) {
			s.Events.Record(ctx, telemetry.PersonUnblocked, "person", about.ID)
		}
	}
	return out, err
}
