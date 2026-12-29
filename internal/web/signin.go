package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// account is someone signed in on this browser.
type account struct {
	*accounts.Account
	Session string
}

// Account is what the pages show of someone signed in on this browser.
type Account struct {
	Session  string `json:"session"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

// view leaves out what the page doesn't need, such as who is an admin.
func (a account) view() Account { return Account{a.Session, a.Name, a.Username, a.Email} }

// signInPages serves the issuer's host: the protocol, and the pages people sign in on.
func (s *Server) signInPages() http.Handler {
	mux := http.NewServeMux()
	s.Provider.Handle(mux)
	mux.HandleFunc("GET /{$}", s.page("accounts"))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /device", s.page("device"))
	api := newAPI(mux)
	s.sharedAPI(api, false)
	s.signInAPI(api)
	return s.common(mux)
}

// signInAPI is what only the sign-in pages need.
func (s *Server) signInAPI(api huma.API) {
	handle(s, api, http.MethodGet, "/api/accounts", "accounts", s.signedInHere)
	handle(s, api, http.MethodGet, "/api/requests/{id}", "request", s.describeRequest)
	handle(s, api, http.MethodPost, "/api/requests/{id}/ask", "askRequest", s.askFor)
	handle(s, api, http.MethodPost, "/api/requests/{id}/continue", "continue", s.continueTo)
	handle(s, api, http.MethodPost, "/api/requests/{id}/cancel", "cancel", s.cancel)
	handle(s, api, http.MethodPost, "/api/device/ask", "askDevice", s.askDevice)
	handle(s, api, http.MethodPost, "/api/device", "answerDevice", s.answerDevice)
}

// accounts lists each signed-in person once, by their newest session.
func (s *Server) accounts(ctx context.Context, sessions []store.Session) ([]account, error) {
	var list []account
	seen := map[string]bool{}
	for _, session := range sessions {
		if seen[session.Person] {
			continue
		}
		seen[session.Person] = true
		person, err := s.Store.Account(ctx, session.Person)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		list = append(list, account{person, session.ID})
	}
	return list, nil
}

// views turns accounts into what the pages show.
func views(list []account) []Account {
	shown := make([]Account, len(list))
	for i, a := range list {
		shown[i] = a.view()
	}
	return shown
}

// Accounts is who is signed in on this browser.
type Accounts struct {
	Accounts []Account `json:"accounts"`
}

// signedInHere lists everyone signed in on this browser.
func (s *Server) signedInHere(ctx context.Context, _ *struct{}) (*Accounts, error) {
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		return nil, err
	}
	list, err := s.accounts(ctx, sessions)
	return &Accounts{views(list)}, err
}

// request returns an app's request that still waits for someone to continue.
func (s *Server) request(ctx context.Context, id string) (*provider.Request, *config.App, error) {
	request, app, err := s.Provider.Request(ctx, id)
	if provider.IsFault(err) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, problem{http.StatusBadRequest, "This sign-in has expired, or began in another browser. Open the app and try again."}
	}
	telemetry.Note(ctx, "app", app.ID, "request", request.ID, "redirect", request.RedirectURI)
	if request.Done() {
		return nil, nil, problem{http.StatusConflict, "This sign-in is already finished. Open the app."}
	}
	return request, app, nil
}

// loginPage answers a silent request at once, and shows the page for every other.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if request, app, err := s.request(ctx, r.FormValue("request")); err == nil && request.Silent {
		sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
		if err != nil {
			slog.ErrorContext(ctx, "silent sign-in", "error", err)
		}
		s.Provider.Silent(w, r, request, app, sessions) // without sessions, the app is told to show a page
		return
	}
	s.page("login")(w, r)
}

// SignInRequest is an app waiting for someone to sign in.
type SignInRequest struct {
	App string `json:"app"`
	// Stays means that the app, and those that learn through it, hear of changes too, for as long as the person is signed in.
	Stays bool `json:"stays"`
	// Accounts can continue without another passkey prompt.
	Accounts []Choice `json:"accounts"`
}

// Choice is an account to continue to an app with, and what that tells apps.
type Choice struct {
	Account
	provider.Learned
}

// describeRequest returns the app that waits, who may continue to it, and what apps then learn. Nothing else that the app sent is shown,
// so none of its words can pass for this server's.
func (s *Server) describeRequest(ctx context.Context, in *struct {
	ID string `path:"id"`
},
) (*SignInRequest, error) {
	request, app, err := s.request(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		return nil, err
	}
	list, err := s.accounts(ctx, s.Provider.Usable(request, app, sessions))
	choices := make([]Choice, len(list))
	for i, a := range list {
		choices[i] = Choice{a.view(), s.Provider.Learned(a.Account, app, request.Scopes)}
	}
	return &SignInRequest{app.Name, request.Stays(), choices}, err
}

// signInFor is the purpose of a prompt for one app's request, or for none if it's empty.
func signInFor(request string) string {
	if request == "" {
		return signIn
	}
	return signIn + " " + request
}

// askFor prompts for a passkey to answer one app's request. Only its answer counts for an app that wants a fresh sign-in.
func (s *Server) askFor(ctx context.Context, in *struct {
	ID string `path:"id"`
},
) (*passkey.Question, error) {
	if _, _, err := s.request(ctx, in.ID); err != nil {
		return nil, err
	}
	return s.Passkeys.Ask(ctx, browser(ctx), "", signInFor(in.ID))
}

// Next is where the browser goes now.
type Next struct {
	Next string `json:"next"`
}

// continueTo signs one of this browser's sessions in to the app that waits.
func (s *Server) continueTo(ctx context.Context, in *struct {
	ID   string `path:"id"`
	Body OfSession
},
) (*Next, error) {
	request, app, err := s.request(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	session, err := s.ownSession(ctx, in.Body.Session, false)
	if err != nil {
		return nil, err
	}
	next, err := s.Provider.Continue(ctx, request, app, *session)
	return &Next{next}, err
}

// cancel sends the browser back to the app that waits, without signing anyone in.
func (s *Server) cancel(ctx context.Context, in *struct {
	ID string `path:"id"`
},
) (*Next, error) {
	request, app, err := s.request(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	next, err := s.Provider.Cancel(ctx, request, app)
	if err == nil {
		s.Events.Trace(ctx, telemetry.SignInCanceled)
	}
	return &Next{next}, err
}

// noteSession notes who does what the request asks for.
func noteSession(ctx context.Context, s store.Session) {
	telemetry.Note(ctx, "person", s.Person, "session", s.ID, "device", s.Device, "passkey", s.Passkey)
}

// ownSession returns a session of this browser that it can still use.
func (s *Server) ownSession(ctx context.Context, id string, portal bool) (*store.Session, error) {
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), portal)
	if err != nil {
		return nil, err
	}
	for _, session := range sessions {
		if session.ID == id {
			noteSession(ctx, session)
			return &session, nil
		}
	}
	return nil, problem{http.StatusUnauthorized, "That account is no longer signed in here. Reload the page."}
}
