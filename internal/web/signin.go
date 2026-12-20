package web

import (
	"context"
	"net/http"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/store"
)

// account is someone signed in on this browser.
type account struct {
	*config.Person
	Session string
}

func (s *Server) signInPages() http.Handler {
	mux := http.NewServeMux()
	s.Provider.Handle(mux)
	mux.HandleFunc("GET /{$}", s.accountsPage)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /passkey/ask", call(s, func(r *http.Request, _ struct{}) (any, error) {
		return s.Passkeys.Ask(r.Context(), browser(r.Context()), "", signIn)
	}))
	mux.HandleFunc("POST /passkey/sign-in", call(s, s.startSession))
	mux.HandleFunc("POST /continue", call(s, s.continueTo))
	mux.HandleFunc("POST /sign-out", call(s, s.signOut))
	return s.common(mux)
}

// accounts lists each signed-in person once, by their newest session.
func (s *Server) accounts(sessions []store.Session) []account {
	var list []account
	seen := map[string]bool{}
	for _, session := range sessions {
		person := s.Config.People.ByID(session.Person)
		if person == nil || seen[person.ID] {
			continue
		}
		seen[person.ID] = true
		list = append(list, account{person, session.ID})
	}
	return list
}

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.Store.BrowserSessions(r.Context(), browser(r.Context()), false)
	if err != nil {
		s.renderError(w, r, err)
		return
	}
	s.render(w, r, "accounts.html", "Signed in", s.accounts(sessions))
}

// request returns an app's request that still waits for someone to continue.
func (s *Server) request(ctx context.Context, id string) (*provider.Request, *config.App, error) {
	request, app, err := s.Provider.Request(ctx, id)
	if err != nil {
		return nil, nil, problem{http.StatusBadRequest, "This sign-in has expired, or began in another browser. Open the app and try again."}
	}
	if request.Done() {
		return nil, nil, problem{http.StatusConflict, "This sign-in is already finished. Open the app."}
	}
	return request, app, nil
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	request, app, err := s.request(ctx, r.FormValue("request"))
	if err != nil {
		s.renderError(w, r, err)
		return
	}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		s.renderError(w, r, err)
		return
	}
	if request.Silent {
		s.Provider.Silent(w, r, request, app, sessions)
		return
	}
	data := struct {
		Request, App string
		Accounts     []account
		// Chosen is set right after a passkey was used.
		Chosen *account
	}{Request: request.ID, App: app.Name, Accounts: s.accounts(s.Provider.Usable(request, app, sessions))}
	for i, a := range data.Accounts {
		if a.Session == r.FormValue("as") {
			data.Chosen = &data.Accounts[i]
		}
	}
	s.render(w, r, "login.html", "Sign in to "+app.Name, data)
}

func (s *Server) continueTo(r *http.Request, in struct {
	Request string `json:"request"`
	Session string `json:"session"`
},
) (any, error) {
	ctx := r.Context()
	request, app, err := s.request(ctx, in.Request)
	if err != nil {
		return nil, err
	}
	session, err := s.ownSession(ctx, in.Session, false)
	if err != nil {
		return nil, err
	}
	next, err := s.Provider.Continue(ctx, request, app, *session)
	return map[string]string{"next": next}, err
}

// ownSession returns a session of this browser that it can still use.
func (s *Server) ownSession(ctx context.Context, id string, portal bool) (*store.Session, error) {
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), portal)
	if err != nil {
		return nil, err
	}
	for _, session := range sessions {
		if session.ID == id {
			return &session, nil
		}
	}
	return nil, problem{http.StatusUnauthorized, "That account is no longer signed in here. Reload the page."}
}
