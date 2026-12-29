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
	endAnyDevice  = "end-device"
	renameDevice  = "rename-device"
	joinDevice    = "join-device"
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
		if !in.Alone {
			s.Events.Trace(ctx, telemetry.PortalUsed)
		}
		portal, err := s.portal(ctx, me)
		return &SignedIn{portal}, err
	})
	handle(s, api, http.MethodGet, "/api/status", "status", s.status)
	handle(s, api, http.MethodGet, "/api/history", "history", s.history)
	action(s, api, "/api/confirm/ask", "askConfirmation", s.ask)
	action(s, api, "/api/passkeys/begin", "beginPasskey", s.beginPasskey)
	action(s, api, "/api/passkeys/add", "addPasskey", s.finishPasskey)
	action(s, api, "/api/passkeys/rename", "renamePasskey", s.renamePasskey)
	action(s, api, "/api/passkeys/remove", "removePasskey", s.removePasskey)
	action(s, api, "/api/sessions/end", "endSession", s.endSession)
	action(s, api, "/api/devices/rename", "renameDevice", s.renameDevice)
	action(s, api, "/api/devices/end", "endDevice", s.endDevice)
	action(s, api, "/api/devices/join", "joinDevice", s.joinDevice)
	action(s, api, "/api/devices/joined", "deviceJoined", s.deviceJoined)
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
	noteSession(ctx, session)
	if session.Idle() {
		s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "reason", "idle")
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

// named returns what a confirmation's target is called in the trail.
func named(action, target string) string {
	switch action {
	case renamePasskey, removePasskey:
		return store.PasskeyHash(keyID(target))
	case endAnySession, endAnyDevice:
		_, target, _ = strings.Cut(target, " ")
	case joinDevice: // the server alone, since a value that works once may follow
		target, _, _ = strings.Cut(target, " ")
	}
	return target
}

// confirm checks that this person just used a passkey for exactly this action, and returns its ID. Only then does the trail name the target:
// before that it can be made up, again and again, until a real one is only counted.
func (s *Server) confirm(ctx context.Context, me *account, action, target string, in Answered) ([]byte, error) {
	telemetry.Note(ctx, "purpose", action)
	person, key, err := s.Passkeys.Check(ctx, browser(ctx), action+" "+target, in.ID, in.Answer)
	if err != nil {
		telemetry.Note(ctx, "person", me.ID) // who tried, whoever's passkey it says it is
		return nil, err
	}
	if person.ID != me.ID {
		s.Events.Record(ctx, telemetry.SignInFailed, "person", me.ID, "error", "the passkey is another account's", "reason", "another_account")
		return nil, problem{http.StatusForbidden, "That passkey belongs to another account."}
	}
	telemetry.Note(ctx, "target", named(action, target))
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
	Action string `json:"action" enum:"add-passkey,rename-passkey,remove-passkey,block,invite,end-session,rename-device,end-device,join-device"`
	Target string `json:"target" doc:"The passkey, person, session, device or server it's for. To end a session or device, its Where and a space come first. Empty for a new passkey of one's own."`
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

// cleanName trims a name for a passkey or device, and refuses one that's empty or too long.
func cleanName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 60 {
		return "", problem{http.StatusBadRequest, "Give it a name of up to 60 characters."}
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
	names, err := s.Store.PasskeyNames(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Store.RenamePasskey(ctx, me.ID, keyID(in.Passkey), name); err != nil {
		return nil, err
	}
	s.Events.Trace(ctx, telemetry.PasskeyRenamed, "was", names[me.ID][store.PasskeyHash(keyID(in.Passkey))], "is", name)
	return &Empty{}, nil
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
	s.Events.Record(ctx, telemetry.PasskeyRemoved, "person", me.ID, "target", store.PasskeyHash(keyID(in.Passkey)))
	s.Peers.Changed()
	return &Empty{}, nil
}

// SessionEnd names a session to end. Someone else's needs proof, as in Answered.
type SessionEnd struct {
	ID      string          `json:"id,omitempty"`
	Answer  json.RawMessage `json:"answer,omitempty"`
	Session string          `json:"session"`
	Where   string          `json:"where" doc:"As in Session. Another server says itself what its IDs are, so one can take another's."`
}

// endSession ends one's own session, or with a fresh passkey, as an admin, anyone's.
func (s *Server) endSession(ctx context.Context, me *account, in SessionEnd) (*Empty, error) {
	return s.end(ctx, me, endAnySession, in.Where, in.Session, Answered{in.ID, in.Answer}, func(one store.Session) string { return one.ID }, s.Store.EndSession)
}

// DeviceEnd names a device on which to end every session. Someone else's needs proof, as in Answered.
type DeviceEnd struct {
	ID     string          `json:"id,omitempty"`
	Answer json.RawMessage `json:"answer,omitempty"`
	Device string          `json:"device" minLength:"1"`
	Where  string          `json:"where" doc:"As in SessionEnd."`
}

// endDevice is endSession for all that one person has on a device. On another server's, that's all this one has heard of.
func (s *Server) endDevice(ctx context.Context, me *account, in DeviceEnd) (*Empty, error) {
	return s.end(ctx, me, endAnyDevice, in.Where, in.Device, Answered{in.ID, in.Answer}, func(one store.Session) string { return one.Device }, s.Store.EndDevice)
}

// end ends the sessions at one place of which name gives the target: with do if that's here, or else by asking that server.
func (s *Server) end(ctx context.Context, me *account, action, where, target string, proof Answered, name func(store.Session) string, do func(ctx context.Context, person, target string) error) (*Empty, error) {
	allowed := func(person string) error {
		if person == me.ID {
			return nil
		}
		if !me.Admin {
			return errAdminsOnly
		}
		_, err := s.confirm(ctx, me, action, where+" "+target, proof)
		return err
	}
	local, err := s.Store.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(local, func(one store.Session) bool { return s.where(one) == where && name(one) == target }); i >= 0 {
		person := local[i].Person
		if err := allowed(person); err != nil {
			return nil, err
		}
		s.Events.Record(ctx, telemetry.SessionEnded, "person", person, "by", me.ID, "target", target)
		return &Empty{}, do(ctx, person, target)
	}
	for _, p := range s.Config.Peers {
		if p.Name() != where {
			continue
		}
		peer, err := s.Store.Peer(ctx, p.Name())
		if err != nil {
			return nil, err
		}
		person, ids := "", []string{}
		for _, one := range peer.Sessions {
			if name(one) == target {
				person, ids = one.Person, append(ids, one.ID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		if err := allowed(person); err != nil {
			return nil, err
		}
		s.Events.Record(ctx, telemetry.SessionEnded, "person", person, "by", me.ID, "target", target, "peer", where)
		defer s.Peers.Changed()
		return &Empty{}, s.Store.EndElsewhere(ctx, p.Name(), ids...)
	}
	return nil, store.ErrNotFound
}

// DeviceName is a new name for a device.
type DeviceName struct {
	Answered
	Device string `json:"device"`
	Name   string `json:"name"`
}

// renameDevice changes what one calls one of one's own devices.
func (s *Server) renameDevice(ctx context.Context, me *account, in DeviceName) (*Empty, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	// A thief with an open page could give their own device the name of a trusted one.
	if _, err := s.confirm(ctx, me, renameDevice, in.Device, in.Answered); err != nil {
		return nil, err
	}
	if err := s.Store.RenameDevice(ctx, me.ID, in.Device, name); err != nil {
		return nil, err
	}
	s.Events.Trace(ctx, telemetry.DeviceRenamed) // the names are theirs alone
	return &Empty{}, nil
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
