package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/recovery"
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
	mux.HandleFunc("GET /recover", s.page("recover"))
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
	action(s, api, "/api/confirm/ask", "askConfirmation", s.ask)
	action(s, api, "/api/passkeys/begin", "beginPasskey", s.beginPasskey)
	action(s, api, "/api/passkeys/add", "addPasskey", s.finishPasskey)
	action(s, api, "/api/passkeys/rename", "renamePasskey", s.renamePasskey)
	action(s, api, "/api/passkeys/remove", "removePasskey", s.removePasskey)
	action(s, api, "/api/sessions/end", "endSession", s.endSession)
	action(s, api, "/api/people/block", "block", s.block)
	handle(s, api, http.MethodPost, "/api/recover/begin", "beginRecovery", s.recover)
	handle(s, api, http.MethodPost, "/api/recover/add", "finishRecovery", s.recoverPasskey)
}

// me returns who is signed in to the portal on this browser, or errSignedOut.
func (s *Server) me(ctx context.Context) (*account, error) {
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), true)
	if err != nil {
		return nil, err
	}
	if list := s.accounts(sessions); len(list) > 0 {
		return &list[0], nil
	}
	return nil, errSignedOut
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
	return s.storePasskey(ctx, store.Permit{Session: me.Session}, in)
}

// storePasskey checks and stores a new passkey, if its permit still holds.
func (s *Server) storePasskey(ctx context.Context, by store.Permit, in NewPasskey) (*Empty, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	person, err := s.Passkeys.Add(ctx, browser(ctx), by, in.ID, name, in.Answer)
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PasskeyAdded, "person", person, "recovery", by.Line != "")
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

// block ends everything of a person's and keeps them out, with a fresh passkey of an admin's.
func (s *Server) block(ctx context.Context, me *account, in PersonBlock) (*Empty, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	if s.Config.People.ByID(in.Person) == nil {
		return nil, store.ErrNotFound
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

// line checks a recovery line and who it names.
func (s *Server) line(ctx context.Context, text string) (*recovery.Line, *config.Person, error) {
	line, err := recovery.Verify(s.Config.Portal.RecoveryKey, s.Config.Portal.URL, text, time.Now())
	if err == nil {
		used, storeErr := s.Store.LineUsed(ctx, line.ID)
		if storeErr != nil {
			return nil, nil, storeErr
		}
		if used {
			err = store.ErrUsed
		}
	}
	if err != nil {
		s.Events.Record(ctx, telemetry.RecoveryRefused, "error", err)
		return nil, nil, problem{http.StatusForbidden, "That line isn't valid. It may have expired or been used. Ask for a new one."}
	}
	person := s.Config.People.ByEmail(line.Email)
	if person == nil {
		return nil, nil, problem{http.StatusNotFound, "No account has that email."}
	}
	return line, person, nil
}

// Recovery is what a recovery line did, or the prompt it allows.
type Recovery struct {
	Name   string            `json:"name"`
	Prompt *passkey.Creation `json:"prompt,omitempty" doc:"Absent if the line lifted a block."`
}

// RecoveryLine is a line, and a name for the passkey it may add.
type RecoveryLine struct {
	Line string `json:"line"`
	Name string `json:"name"`
}

// recover lifts a block, or prompts the device for a new passkey.
func (s *Server) recover(ctx context.Context, in *body[RecoveryLine]) (*Recovery, error) {
	line, person, err := s.line(ctx, in.Body.Line)
	if err != nil {
		return nil, err
	}
	if line.Purpose == recovery.Unblock {
		if err := s.Store.Unblock(ctx, person.ID, line.ID); err != nil {
			return nil, err
		}
		s.Events.Record(ctx, telemetry.RecoveryUsed, "person", person.ID, "purpose", line.Purpose)
		s.Events.Record(ctx, telemetry.PersonUnblocked, "person", person.ID)
		s.Sender.Changed()
		return &Recovery{Name: person.Name}, nil
	}
	if _, err := cleanName(in.Body.Name); err != nil {
		return nil, err
	}
	prompt, err := s.Passkeys.Register(ctx, browser(ctx), person.ID, store.Permit{Line: line.ID})
	return &Recovery{person.Name, prompt}, err
}

// RecoveredPasskey is a new passkey, and the line that allows it.
type RecoveredPasskey struct {
	NewPasskey
	Line string `json:"line"`
}

// recoverPasskey stores the passkey the device made, and uses up the line.
func (s *Server) recoverPasskey(ctx context.Context, in *body[RecoveredPasskey]) (*Empty, error) {
	line, person, err := s.line(ctx, in.Body.Line)
	if err != nil {
		return nil, err
	}
	if line.Purpose != recovery.AddPasskey {
		return nil, problem{http.StatusBadRequest, "That line is for something else."}
	}
	out, err := s.storePasskey(ctx, store.Permit{Line: line.ID}, in.Body.NewPasskey)
	if err == nil {
		s.Events.Record(ctx, telemetry.RecoveryUsed, "person", person.ID, "purpose", line.Purpose)
	}
	return out, err
}
