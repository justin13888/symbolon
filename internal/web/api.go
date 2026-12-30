package web

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// body is a JSON request or answer.
type body[T any] struct{ Body T }

// Empty is the answer of an action that has nothing to say.
type Empty struct{}

// newAPI returns an API on mux. Its description is committed as ui/openapi.json, and isn't served.
func newAPI(mux *http.ServeMux) huma.API {
	huma.DefaultArrayNullable = false // no answer has a null list
	c := huma.DefaultConfig("symbolon", "1")
	c.CreateHooks, c.OpenAPIPath, c.DocsPath, c.SchemasPath = nil, "", "", ""
	return humago.New(mux, c)
}

// Describe returns the OpenAPI description of both hosts' endpoints.
func Describe() ([]byte, error) {
	s, api := &Server{}, newAPI(http.NewServeMux())
	s.sharedAPI(api, false)
	s.signInAPI(api)
	s.portalAPI(api)
	raw, err := json.MarshalIndent(api.OpenAPI(), "", "  ")
	return append(raw, '\n'), err
}

// handle registers one operation. Its types are the contract: they check requests, and the pages' types come from them.
func handle[In, Out any](s *Server, api huma.API, method, path, id string, do func(context.Context, *In) (*Out, error)) {
	huma.Register(api, huma.Operation{OperationID: id, Method: method, Path: path, MaxBodyBytes: maxBody},
		func(ctx context.Context, in *In) (*body[Out], error) {
			out, err := do(ctx, in)
			if errors.Is(err, errAdminsOnly) { // which the page offers to nobody else, so whoever asks may have someone's session
				s.Events.Trace(ctx, telemetry.PortalRefused, "purpose", strings.TrimPrefix(path, "/api/"))
			}
			if err != nil {
				p := s.explain(ctx, err)
				return nil, huma.NewError(p.status, p.text)
			}
			return &body[Out]{*out}, nil
		})
}

// sharedAPI is what both hosts' pages need: signing in and out.
func (s *Server) sharedAPI(api huma.API, portal bool) {
	handle(s, api, http.MethodPost, "/api/sign-in/ask", "askSignIn", func(ctx context.Context, _ *struct{}) (*passkey.Question, error) {
		return s.Passkeys.Ask(ctx, browser(ctx), "", signIn)
	})
	handle(s, api, http.MethodPost, "/api/sign-in", "signIn", func(ctx context.Context, in *struct {
		Agent string `header:"User-Agent" hidden:"true"`
		Body  SignInAnswer
	},
	) (*Opened, error) {
		return s.startSession(ctx, in.Body, in.Agent, portal)
	})
	handle(s, api, http.MethodPost, "/api/sign-out", "signOut", func(ctx context.Context, in *body[OfSession]) (*Empty, error) {
		return s.signOut(ctx, in.Body.Session, portal)
	})
}

// Answered is a passkey's answer to a prompt.
type Answered struct {
	ID     string          `json:"id"`
	Answer json.RawMessage `json:"answer" doc:"What the browser's passkey API returned, as JSON."`
}

// SignInAnswer is an answer to a prompt for signing in.
type SignInAnswer struct {
	Answered
	Request string `json:"request,omitempty" doc:"The app's request that the prompt was for, if any. It must be that one."`
}

// OfSession names a session.
type OfSession struct {
	Session string `json:"session"`
}

// Opened is a new session.
type Opened = OfSession

// startSession checks a sign-in answer and starts a session with it.
func (s *Server) startSession(ctx context.Context, in SignInAnswer, agent string, portal bool) (*Opened, error) {
	shared, err := s.Store.Shared(ctx, browser(ctx))
	if err != nil {
		return nil, err
	}
	if in.Request != "" {
		_, _, _ = s.request(ctx, in.Request) // which notes the app, also if the passkey is refused
	}
	person, key, err := s.Passkeys.Check(ctx, browser(ctx), signInFor(in.Request), in.ID, in.Answer)
	if err != nil {
		return nil, err
	}
	renewed, err := s.renewBrowser(ctx)
	if err != nil {
		return nil, err
	}
	from := ""
	if client := telemetry.Client(ctx); client.IsValid() {
		from = client.String()
	}
	made, err := s.Store.CreateSession(ctx, store.SignIn{
		Browser: renewed, Shared: shared, Person: person.ID, Passkey: key, Agent: peers.AgentName(agent), Address: from, Portal: portal,
		Request: in.Request, Length: time.Duration(s.Config.Session),
	})
	if err != nil {
		return nil, err
	}
	s.saveCertificate(ctx, person.ID, made.ID)
	s.Events.Record(ctx, telemetry.SignedIn, "person", person.ID, "portal", portal, "device", made.Device, "new_device", made.New,
		"session", made.ID, "passkey", store.PasskeyHash(key))
	return &Opened{made.ID}, nil
}

// signOut ends every session of one person in this browser.
func (s *Server) signOut(ctx context.Context, id string, portal bool) (*Empty, error) {
	session, err := s.ownSession(ctx, id, portal)
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "by", session.Person)
	return &Empty{}, s.Store.EndBrowserSessions(ctx, browser(ctx), session.Person)
}

// problem is an error meant for the person at the page.
type problem struct {
	status int
	text   string
}

// Error is the text the person sees.
func (p problem) Error() string { return p.text }

// explain turns an error into what the page shows, and logs the ones that are the server's fault.
func (s *Server) explain(ctx context.Context, err error) problem {
	var known problem
	switch {
	case errors.As(err, &known):
		return known
	case errors.Is(err, passkey.ErrRefused):
		s.Events.Record(ctx, telemetry.SignInFailed, "error", err)
		return problem{http.StatusForbidden, "That passkey wasn't accepted. Try again."}
	case errors.Is(err, store.ErrBlocked):
		s.Events.Record(ctx, telemetry.SignInFailed, "error", err, "reason", "blocked")
		return problem{http.StatusForbidden, "This account is blocked. Ask an admin."}
	case errors.Is(err, provider.ErrNoAccess):
		return problem{http.StatusForbidden, "This account has no access to that app. Ask an admin."}
	case errors.Is(err, provider.ErrTooOld):
		return problem{http.StatusConflict, "This app wants a fresh sign-in. Reload the page."}
	case errors.Is(err, store.ErrTooFew):
		return problem{http.StatusConflict, "You need at least two passkeys. Add another first."}
	case errors.Is(err, store.ErrTooMany):
		return problem{http.StatusConflict, "You have as many passkeys as allowed. Remove one first."}
	case errors.Is(err, store.ErrKnown):
		return problem{http.StatusConflict, "That passkey is already saved. Make a new one in another password manager or on another device."}
	case errors.Is(err, store.ErrUsed):
		return problem{http.StatusConflict, "This was already used."}
	case errors.Is(err, store.ErrNotFound):
		return problem{http.StatusNotFound, "That no longer exists. Reload the page."}
	case errors.Is(err, store.ErrBusy):
		return problem{http.StatusTooManyRequests, "Too many people are signing in. Try again in a moment."}
	case errors.Is(err, store.ErrTaken):
		return problem{http.StatusConflict, "Another account has that username or email, or this ID belongs to the other kind of account."}
	case errors.Is(err, store.ErrPending):
		return problem{http.StatusConflict, "Another change of this account waits for approval. Cancel it first, or have it approved."}
	case errors.Is(err, store.ErrWaiting):
		return problem{http.StatusConflict, "This server waits until an admin approves the list of all accounts. Blocking people and removing passkeys works meanwhile."}
	case errors.Is(err, store.ErrPartial):
		return problem{http.StatusConflict, "This account has something that only a newer version can read. Upgrade this server first."}
	case errors.Is(err, store.ErrTooLong):
		return problem{http.StatusBadRequest, "The request is too long."}
	}
	slog.ErrorContext(ctx, "request failed", "error", err)
	return problem{http.StatusInternalServerError, "Something went wrong. Try again."}
}
