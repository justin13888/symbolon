// Package web serves the pages people see: signing in, and the portal.
package web

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/snapshot"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

//go:embed assets templates
var files embed.FS

const (
	maxBody = 64 << 10
	signIn  = "sign-in"
)

// Server serves one server's pages and its OpenID Connect endpoints.
type Server struct {
	Config   *config.Config
	Store    *store.Store
	Passkeys *passkey.Service
	Provider *provider.Provider
	Sender   *snapshot.Sender
	Events   *telemetry.Recorder

	templates *template.Template
	brand     string
}

// Handler returns the public handler. It answers only for the configured hosts.
func (s *Server) Handler() (http.Handler, error) {
	var err error
	if s.templates, err = template.New("").Funcs(template.FuncMap{
		"iso":     func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) },
		"utc":     func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2 Jan 2006 15:04 UTC") },
		"initial": func(name string) string { return strings.ToUpper(string([]rune(name)[:1])) },
		"app":     s.appName,
	}).ParseFS(files, "templates/*.html"); err != nil {
		return nil, err
	}
	s.brand = brandCSS(s.Config.Brand.Accent)

	hosts := map[string]http.Handler{host(s.Config.Issuer): s.signInPages()}
	if s.Config.Portal != nil {
		hosts[host(s.Config.Portal.URL)] = s.portalPages()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages, ok := hosts[r.Host]
		if !ok {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		pages.ServeHTTP(w, r)
	}), nil
}

func host(origin string) string {
	u, _ := url.Parse(origin) // checked by config
	return u.Host
}

// common adds what both hosts serve, and wraps mux in what every answer needs.
func (s *Server) common(mux *http.ServeMux) http.Handler {
	assets, _ := fs.Sub(files, "assets") // embedded, so it's there
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))
	mux.HandleFunc("GET /assets/brand.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = fmt.Fprint(w, s.brand)
	})
	// Only the pages below change anything on a cookie's word, and no other site may make them.
	guarded := http.NewCrossOriginProtection()
	for _, open := range []string{"POST /authorize", "POST /end_session", "POST /oauth/token", "POST /userinfo"} {
		guarded.AddInsecureBypassPattern(open)
	}
	return s.headers(guarded.Handler(withBrowser(mux)))
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "+
			"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			h.Set("Cache-Control", "public, max-age=300")
		}
		if !s.Config.Insecure() {
			h.Set("Strict-Transport-Security", "max-age=63072000")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		answer := &watched{ResponseWriter: w}
		next.ServeHTTP(answer, r)
		if answer.status >= http.StatusInternalServerError {
			s.Events.Record(r.Context(), telemetry.InternalError, "path", r.URL.Path)
		}
	})
}

// watched remembers the status.
type watched struct {
	http.ResponseWriter
	status int
}

func (w *watched) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

const (
	// The __Host- prefix stops other subdomains from setting this cookie.
	cookie = "__Host-browser"
	// It's set again on every visit. Browsers allow no longer, and it must outlast every session.
	cookieLifetime = 400 * 24 * time.Hour
)

// withBrowser gives each browser a random ID, which everything it starts is tied to.
func withBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if c, err := r.Cookie(cookie); err == nil {
			id = c.Value
		}
		if len(id) != len(rand.Text()) {
			id = rand.Text()
		}
		if r.Method == http.MethodGet && r.Header.Get("Authorization") == "" && !strings.HasPrefix(r.URL.Path, "/assets/") {
			http.SetCookie(w, &http.Cookie{
				Name: cookie, Value: id, Path: "/", MaxAge: int(cookieLifetime.Seconds()),
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		}
		next.ServeHTTP(w, r.WithContext(provider.WithBrowser(r.Context(), id)))
	})
}

func browser(ctx context.Context) string { return provider.Browser(ctx) }

// problem is an error meant for the person at the page.
type problem struct {
	status int
	text   string
}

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
		s.Events.Record(ctx, telemetry.SignInFailed, "error", err)
		return problem{http.StatusForbidden, "This account is blocked. Ask an admin."}
	case errors.Is(err, provider.ErrNoAccess):
		return problem{http.StatusForbidden, "This account has no access to that app. Ask an admin."}
	case errors.Is(err, provider.ErrTooOld):
		return problem{http.StatusConflict, "This app wants a fresh sign-in. Reload the page."}
	case errors.Is(err, store.ErrTooFew):
		return problem{http.StatusConflict, "You need at least two passkeys. Add another first."}
	case errors.Is(err, store.ErrTooMany):
		return problem{http.StatusConflict, "You have as many passkeys as allowed. Remove one first."}
	case errors.Is(err, store.ErrUsed):
		return problem{http.StatusConflict, "This was already used."}
	case errors.Is(err, store.ErrNotFound):
		return problem{http.StatusNotFound, "That no longer exists. Reload the page."}
	case errors.Is(err, store.ErrTooLong):
		return problem{http.StatusBadRequest, "The request is too long."}
	}
	slog.ErrorContext(ctx, "request failed", "error", err)
	return problem{http.StatusInternalServerError, "Something went wrong. Try again."}
}

// call turns a function into a JSON endpoint.
func call[In any](s *Server, do func(*http.Request, In) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in In
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		err := decoder.Decode(&in)
		var out any
		if err != nil {
			err = problem{http.StatusBadRequest, "The request couldn't be read."}
		} else {
			out, err = do(r, in)
		}
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			p := s.explain(r.Context(), err)
			w.WriteHeader(p.status)
			out = map[string]string{"error": p.text}
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			slog.WarnContext(r.Context(), "answering", "error", err)
		}
	}
}

// page is what every template gets.
type page struct {
	Brand, Title string
	Data         any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.ExecuteTemplate(w, name, page{s.Config.Brand.Name, title, data}); err != nil {
		slog.ErrorContext(r.Context(), "rendering", "page", name, "error", err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, err error) {
	p := s.explain(r.Context(), err)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(p.status)
	s.render(w, r, "error.html", "Can't sign in", p.text)
}

func (s *Server) appName(id string) string {
	if app := s.Config.App(id); app != nil {
		return app.Name
	}
	return id
}

// answered is a passkey's answer to a prompt.
type answered struct {
	ID     string          `json:"id"`
	Answer json.RawMessage `json:"answer"`
}

// startSession checks a sign-in answer and starts a session with it.
func (s *Server) startSession(r *http.Request, in answered) (any, error) {
	ctx, portal := r.Context(), s.Config.Portal != nil && r.Host == host(s.Config.Portal.URL)
	person, key, err := s.Passkeys.Check(ctx, browser(ctx), signIn, in.ID, in.Answer)
	if err != nil {
		return nil, err
	}
	id, err := s.Store.CreateSession(ctx, browser(ctx), person.ID, key, agentName(r.UserAgent()), portal, time.Duration(s.Config.Session))
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.SignedIn, "person", person.ID, "portal", portal)
	return map[string]string{"session": id}, nil
}

// signOut ends a session of this browser.
func (s *Server) signOut(r *http.Request, in struct {
	Session string `json:"session"`
},
) (any, error) {
	ctx := r.Context()
	for _, portal := range []bool{false, true} {
		own, err := s.Store.BrowserSessions(ctx, browser(ctx), portal)
		if err != nil {
			return nil, err
		}
		for _, session := range own {
			if session.ID == in.Session {
				s.Events.Record(ctx, telemetry.SessionEnded, "person", session.Person, "by", session.Person)
				return struct{}{}, s.Store.EndBrowserSessions(ctx, browser(ctx), session.Person)
			}
		}
	}
	return nil, store.ErrNotFound
}
