package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/facts"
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
	newInvite     = "invite"
	endAnySession = "end-session"
)

// portalPages serves the portal's host.
func (s *Server) portalPages() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page("portal"))
	mux.HandleFunc("GET /line", s.page("line"))
	mux.HandleFunc("GET /join", s.page("join"))
	api := newAPI(mux)
	s.sharedAPI(api, true)
	s.portalAPI(api)
	pages := s.common(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == approve.Path { // it has its own limits, and no cookie counts there
			s.approver(w, r)
			return
		}
		pages.ServeHTTP(w, r)
	})
}

// portalAPI is what only the portal needs.
func (s *Server) portalAPI(api huma.API) {
	handle(s, api, http.MethodGet, "/api/portal", "portal", func(ctx context.Context, in *struct {
		Alone bool `query:"alone" doc:"The page asks by itself, so it isn't use."`
	},
	) (*SignedIn, error) {
		who := s.me
		if in.Alone {
			who = func(ctx context.Context) (*account, error) {
				me, _, err := s.peek(ctx)
				return me, err
			}
		}
		me, err := who(ctx)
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
	action(s, api, "/api/changes/suggest", "suggestChange", s.suggest)
	action(s, api, "/api/changes/cancel", "cancelChange", s.cancelChange)
	action(s, api, "/api/changes/request", "writeRequest", s.writeRequest)
	action(s, api, "/api/invites/new", "newInvite", s.newInvite)
	handle(s, api, http.MethodPost, "/api/invites/look", "lookAtInvite", s.lookAtInvite)
	handle(s, api, http.MethodPost, "/api/invites/begin", "beginInvited", s.beginInvited)
	handle(s, api, http.MethodPost, "/api/invites/add", "addInvited", s.addInvited)
	handle(s, api, http.MethodPost, "/api/lines/use", "useLine", s.useLine)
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

// confirm checks that this person just used a passkey for exactly this action, and returns its ID.
func (s *Server) confirm(ctx context.Context, me *account, action, target string, in Answered) ([]byte, error) {
	person, key, err := s.Passkeys.Check(ctx, browser(ctx), action+" "+target, in.ID, in.Answer)
	if err != nil {
		return nil, err
	}
	if person.ID != me.ID {
		return nil, problem{http.StatusForbidden, "That passkey belongs to another account."}
	}
	return key, nil
}

var (
	// errAdminsOnly refuses what only admins may do.
	errAdminsOnly = problem{http.StatusForbidden, "Only admins can do that."}
	// errSignedOut refuses what needs someone signed in to the portal.
	errSignedOut = problem{http.StatusUnauthorized, "You're signed out. Reload the page."}
)

// Confirmation is what a fresh passkey should allow.
type Confirmation struct {
	Action string `json:"action" enum:"add-passkey,rename-passkey,remove-passkey,block,invite,end-session"`
	Target string `json:"target" doc:"The passkey, person or session it's for. Empty for a new passkey of one's own."`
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
	key, err := s.confirm(ctx, me, addPasskey, "", in.Answered)
	if err != nil {
		return nil, err
	}
	return s.Passkeys.Register(ctx, browser(ctx), me.ID, store.Permit{Passkey: key}, false)
}

// NewPasskey is a passkey's answer, and a name for the new one.
type NewPasskey struct {
	Answered
	Name string `json:"name"`
	// With is the passkey that confirmed it.
	With string `json:"with,omitempty" doc:"The ID of the passkey that confirmed it, once the new one is made."`
}

// finishPasskey has the passkey the device made wait for approval.
func (s *Server) finishPasskey(ctx context.Context, me *account, in NewPasskey) (*Empty, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	return s.storePasskey(ctx, store.Permit{Passkey: keyID(in.With)}, in.Answered, name)
}

// storePasskey checks a new passkey, and has it wait for approval if its permit still holds.
func (s *Server) storePasskey(ctx context.Context, by store.Permit, in Answered, name string) (*Empty, error) {
	person, err := s.Passkeys.Add(ctx, browser(ctx), by, in.ID, name, in.Answer)
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.ChangeAsked, "person", person, "purpose", facts.AddPasskey)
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
	if _, err := s.confirm(ctx, me, renamePasskey, in.Passkey, in.Answered); err != nil {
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
	if _, err := s.confirm(ctx, me, removePasskey, in.Passkey, in.Answered); err != nil {
		return nil, err
	}
	if err := s.Store.RemovePasskey(ctx, me.ID, keyID(in.Passkey)); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PasskeyRemoved, "person", me.ID)
	s.Peers.Changed()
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
	allowed := func(session store.Session) error {
		if session.Person == me.ID {
			return nil
		}
		if !me.Admin {
			return errAdminsOnly
		}
		_, err := s.confirm(ctx, me, endAnySession, in.Session, Answered{in.ID, in.Answer})
		return err
	}
	this := func(session store.Session) bool { return session.ID == in.Session }
	if i := slices.IndexFunc(local, this); i >= 0 {
		if err := allowed(local[i]); err != nil {
			return nil, err
		}
		s.Events.Record(ctx, telemetry.SessionEnded, "person", local[i].Person, "by", me.ID)
		return &Empty{}, s.Store.EndSession(ctx, local[i].Person, in.Session)
	}
	for _, p := range s.Config.Peers {
		peer, err := s.Store.Peer(ctx, p.Name())
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(peer.Sessions, this); i >= 0 {
			if err := allowed(peer.Sessions[i]); err != nil {
				return nil, err
			}
			s.Events.Record(ctx, telemetry.SessionEnded, "person", peer.Sessions[i].Person, "by", me.ID)
			defer s.Peers.Changed()
			return &Empty{}, s.Store.EndElsewhere(ctx, p.Name(), in.Session)
		}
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
	if _, err := s.confirm(ctx, me, block, in.Person, in.Answered); err != nil {
		return nil, err
	}
	if err := s.Store.Block(ctx, in.Person); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PersonBlocked, "person", in.Person, "by", me.ID)
	s.Peers.Changed()
	return &Empty{}, nil
}
