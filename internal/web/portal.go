package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/recovery"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// The actions that need a fresh passkey. Each prompt names its action and target, and allows only that.
const (
	addPasskey    = "add-passkey"
	removePasskey = "remove-passkey"
	block         = "block"
	endAnySession = "end-session"
)

func (s *Server) portalPages() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.portalPage)
	mux.HandleFunc("GET /recover", func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, "recover.html", "Use a recovery line", nil)
	})
	mux.HandleFunc("POST /passkey/ask", call(s, s.ask))
	mux.HandleFunc("POST /passkey/sign-in", call(s, s.startSession))
	mux.HandleFunc("POST /sign-out", call(s, s.signOut))
	mux.HandleFunc("POST /passkeys/begin", signedIn(s, s.beginPasskey))
	mux.HandleFunc("POST /passkeys/add", signedIn(s, s.finishPasskey))
	mux.HandleFunc("POST /passkeys/rename", signedIn(s, s.renamePasskey))
	mux.HandleFunc("POST /passkeys/remove", signedIn(s, s.removePasskey))
	mux.HandleFunc("POST /sessions/end", signedIn(s, s.endSession))
	mux.HandleFunc("POST /people/block", signedIn(s, s.block))
	mux.HandleFunc("POST /recover", call(s, s.recover))
	mux.HandleFunc("POST /recover/add", call(s, s.recoverPasskey))
	return s.common(mux)
}

// me returns who is signed in to the portal on this browser, or nil.
func (s *Server) me(ctx context.Context) (*account, error) {
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), true)
	if err != nil {
		return nil, err
	}
	if list := s.accounts(sessions); len(list) > 0 {
		return &list[0], nil
	}
	return nil, nil
}

// signedIn is call for someone signed in to the portal.
func signedIn[In any](s *Server, do func(context.Context, *account, In) (any, error)) http.HandlerFunc {
	return call(s, func(r *http.Request, in In) (any, error) {
		me, err := s.me(r.Context())
		if err != nil {
			return nil, err
		}
		if me == nil {
			return nil, errSignedOut
		}
		return do(r.Context(), me, in)
	})
}

// confirm checks that this person just used a passkey for exactly this action.
func (s *Server) confirm(ctx context.Context, me *account, action, target string, in answered) error {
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
	errAdminsOnly = problem{http.StatusForbidden, "Only admins can do that."}
	errSignedOut  = problem{http.StatusUnauthorized, "You're signed out. Reload the page."}
)

func (s *Server) ask(r *http.Request, in struct {
	Action string `json:"action"`
	Target string `json:"target"`
},
) (any, error) {
	ctx := r.Context()
	switch in.Action {
	case "":
		return s.Passkeys.Ask(ctx, browser(ctx), "", signIn)
	case addPasskey, removePasskey, block, endAnySession:
	default:
		return nil, problem{http.StatusBadRequest, "Unknown action."}
	}
	me, err := s.me(ctx)
	if err != nil {
		return nil, err
	}
	if me == nil {
		return nil, errSignedOut
	}
	return s.Passkeys.Ask(ctx, browser(ctx), me.ID, in.Action+" "+in.Target)
}

func (s *Server) beginPasskey(ctx context.Context, me *account, in newPasskey) (any, error) {
	if _, err := cleanName(in.Name); err != nil {
		return nil, err
	}
	if err := s.confirm(ctx, me, addPasskey, "", in.answered); err != nil {
		return nil, err
	}
	return s.Passkeys.Register(ctx, browser(ctx), me.ID, store.Permit{Session: me.Session})
}

type newPasskey struct {
	answered
	Name string `json:"name"`
}

func (s *Server) finishPasskey(ctx context.Context, me *account, in newPasskey) (any, error) {
	return s.storePasskey(ctx, store.Permit{Session: me.Session}, in)
}

func (s *Server) storePasskey(ctx context.Context, by store.Permit, in newPasskey) (any, error) {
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
	return struct{}{}, nil
}

func cleanName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 60 {
		return "", problem{http.StatusBadRequest, "Give the passkey a name of up to 60 characters."}
	}
	return name, nil
}

type onPasskey struct {
	answered
	Passkey string `json:"passkey"`
	Name    string `json:"name"`
}

func (in onPasskey) key() []byte {
	id, _ := base64.RawURLEncoding.DecodeString(in.Passkey) // a bad ID matches nothing
	return id
}

func (s *Server) renamePasskey(ctx context.Context, me *account, in onPasskey) (any, error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.Store.RenamePasskey(ctx, me.ID, in.key(), name)
}

func (s *Server) removePasskey(ctx context.Context, me *account, in onPasskey) (any, error) {
	if err := s.confirm(ctx, me, removePasskey, in.Passkey, in.answered); err != nil {
		return nil, err
	}
	if err := s.Store.RemovePasskey(ctx, me.ID, in.key()); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PasskeyRemoved, "person", me.ID)
	s.Sender.Changed()
	return struct{}{}, nil
}

// endSession ends one's own session, or with a fresh passkey, as an admin, anyone's.
func (s *Server) endSession(ctx context.Context, me *account, in struct {
	answered
	Session string `json:"session"`
},
) (any, error) {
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
			if err := s.confirm(ctx, me, endAnySession, in.Session, in.answered); err != nil {
				return nil, err
			}
		}
		s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "by", me.ID)
		if i < len(local) {
			return struct{}{}, s.Store.EndSession(ctx, session.Person, session.ID)
		}
		defer s.Sender.Changed()
		return struct{}{}, s.Store.EndOnReplica(ctx, session.ID)
	}
	return nil, store.ErrNotFound
}

func (s *Server) block(ctx context.Context, me *account, in struct {
	answered
	Person string `json:"person"`
},
) (any, error) {
	if !me.Admin {
		return nil, errAdminsOnly
	}
	if s.Config.People.ByID(in.Person) == nil {
		return nil, store.ErrNotFound
	}
	if err := s.confirm(ctx, me, block, in.Person, in.answered); err != nil {
		return nil, err
	}
	if err := s.Store.Block(ctx, in.Person); err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.PersonBlocked, "person", in.Person, "by", me.ID)
	s.Sender.Changed()
	return struct{}{}, nil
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

type recoveryText struct {
	Line string `json:"line"`
}

func (s *Server) recover(r *http.Request, in struct {
	recoveryText
	Name string `json:"name"`
},
) (any, error) {
	ctx := r.Context()
	line, person, err := s.line(ctx, in.Line)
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
		return map[string]any{"name": person.Name}, nil
	}
	if _, err := cleanName(in.Name); err != nil {
		return nil, err
	}
	prompt, err := s.Passkeys.Register(ctx, browser(ctx), person.ID, store.Permit{Line: line.ID})
	return map[string]any{"name": person.Name, "prompt": prompt}, err
}

func (s *Server) recoverPasskey(r *http.Request, in struct {
	newPasskey
	recoveryText
},
) (any, error) {
	ctx := r.Context()
	line, person, err := s.line(ctx, in.Line)
	if err != nil {
		return nil, err
	}
	if line.Purpose != recovery.AddPasskey {
		return nil, problem{http.StatusBadRequest, "That line is for something else."}
	}
	out, err := s.storePasskey(ctx, store.Permit{Line: line.ID}, in.newPasskey)
	if err == nil {
		s.Events.Record(ctx, telemetry.RecoveryUsed, "person", person.ID, "purpose", line.Purpose)
	}
	return out, err
}
