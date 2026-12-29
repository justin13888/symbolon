// Package web serves the pages people see: signing in, and the portal.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/provider"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/ui"
)

const (
	// maxBody bounds every request body, in bytes.
	maxBody = 64 << 10
	// maxCommas bounds how many things are in one, since a few bytes of JSON can take hundreds in memory. An account can't have as many.
	maxCommas = 4 << 10
	// signIn is the purpose of a passkey prompt that starts a session. One for an app's request names that too.
	signIn = "sign-in"
)

// Server serves one server's pages and its OpenID Connect endpoints.
type Server struct {
	Config   *config.Config
	Store    *store.Store
	Passkeys *passkey.Service
	Provider *provider.Provider
	Peers    *peers.Peers
	Events   *telemetry.Recorder
	// Version is what this build tells the approver it's called.
	Version string

	shell  *template.Template
	assets http.Handler
}

// Handler returns the public handler. It answers only for the configured hosts.
func (s *Server) Handler() (http.Handler, error) {
	built, err := fs.Sub(ui.Files, "dist")
	if err != nil {
		return nil, err
	}
	s.assets = http.FileServerFS(built)
	if s.shell, err = template.ParseFS(built, "index.html"); err != nil {
		return nil, err
	}
	hosts := map[string]http.Handler{host(s.Config.Issuer): s.signInPages()}
	if s.Config.Portal != nil {
		hosts[host(s.Config.Portal.URL)] = s.portalPages()
	}
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages, ok := hosts[r.Host]
		if !ok {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		pages.ServeHTTP(w, r)
	})
	return telemetry.Clients(s.Config.TrustedProxies, telemetry.Certificates(s.Config.TrustedProxies, s.Config.Beta.DeviceHeader, serve)), nil
}

// host returns the host and port of an origin.
func host(origin string) string {
	u, _ := url.Parse(origin) // checked by config
	return u.Host
}

// common adds what both hosts serve, and wraps mux in what every answer needs.
func (s *Server) common(mux *http.ServeMux) http.Handler {
	mux.Handle("GET /assets/", s.assets)
	mux.Handle("GET /icon.svg", s.assets)
	css := brandCSS(s.Config.Brand.Accent)
	mux.HandleFunc("GET /brand.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = fmt.Fprint(w, css)
	})
	// Only the pages below change anything on a cookie's word, and no other site may make them.
	guarded := http.NewCrossOriginProtection()
	for _, open := range []string{"POST /authorize", "POST /end_session", "POST /oauth/token", "POST /userinfo"} {
		guarded.AddInsecureBypassPattern(open)
	}
	return s.headers(guarded.Handler(withBrowser(mux)))
}

// headers sets the security headers, bounds the body, and counts the server's own failures.
func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "+
			"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), display-capture=(), geolocation=(), hid=(), microphone=(), midi=(), payment=(), serial=(), usb=(), "+
			"publickey-credentials-create=(self), publickey-credentials-get=(self)")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache") // which RFC 6749 section 5.1 still asks for
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable") // their names change with their content
		}
		if !s.Config.Insecure() {
			h.Set("Strict-Transport-Security", "max-age=63072000")
		}
		if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
			http.Error(w, "can't read the address", http.StatusBadRequest)
			return
		}
		// The mux would send it on to the clean path, where what was posted, such as a secret, has no business following.
		if r.Method != http.MethodGet && path.Clean(r.URL.Path) != r.URL.Path {
			http.NotFound(w, r)
			return
		}
		// Another site can't read an answer, but asking would keep an idle portal signed in.
		if from := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && (from == "same-site" || from == "cross-site") {
			http.Error(w, "only for this site's own pages", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		// Read it here, or Huma reports a connection that broke as the server's own failure.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			body, err := io.ReadAll(r.Body)
			if err != nil || bytes.Count(body, []byte(",")) > maxCommas {
				http.Error(w, "can't read the request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		answer := &watched{ResponseWriter: w}
		next.ServeHTTP(answer, r)
		if answer.status >= http.StatusInternalServerError && r.Context().Err() == nil { // not if the client left
			s.Events.Record(r.Context(), telemetry.InternalError, "path", r.URL.Path)
		}
	})
}

// watched remembers the status, and lets no redirect repeat what was posted.
type watched struct {
	http.ResponseWriter
	status int
}

// WriteHeader notes the status and passes it on. Go's own redirects, for a path that isn't clean, become a 303 like every other.
func (w *watched) WriteHeader(status int) {
	if status/100 == 3 && status != http.StatusNotModified {
		status = http.StatusSeeOther
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

const (
	// The __Host- prefix stops other subdomains from setting this cookie.
	cookie = "__Host-browser"
)

// withBrowser gives each browser a random ID, which everything it starts is tied to.
func withBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remember := func(id string) {
			http.SetCookie(w, &http.Cookie{
				Name: cookie, Value: id, Path: "/", MaxAge: int(store.CookieLifetime.Seconds()),
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		}
		id := ""
		if c, err := r.Cookie(cookie); err == nil {
			id = c.Value
		}
		if len(id) != len(rand.Text()) {
			id = rand.Text()
			// Never send back an ID the browser has: a sign-in in another tab may be replacing it right now.
			if r.Method == http.MethodGet && r.Header.Get("Authorization") == "" && !strings.HasPrefix(r.URL.Path, "/assets/") {
				remember(id)
			}
		}
		ctx := context.WithValue(provider.WithBrowser(r.Context(), id), rememberKey{}, remember)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// rememberKey is where a context keeps the function that sets the cookie.
type rememberKey struct{}

// renewBrowser gives the browser a new ID, so that a copy of its cookie made before a sign-in never gains from it.
func (s *Server) renewBrowser(ctx context.Context) (string, error) {
	id, err := s.Store.RenewBrowser(ctx, browser(ctx))
	if err == nil {
		ctx.Value(rememberKey{}).(func(string))(id)
	}
	return id, err
}

// browser returns the ID of the browser that sent the request.
func browser(ctx context.Context) string { return provider.Browser(ctx) }

// page serves the one HTML file, which asks the API for what the named page shows.
func (s *Server) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.shell.Execute(w, struct{ Brand, Page string }{s.Config.Brand.Name, name}); err != nil {
			slog.ErrorContext(r.Context(), "rendering", "page", name, "error", err)
		}
	}
}
