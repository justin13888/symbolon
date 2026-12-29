package provider

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// endSession signs someone out for an app (OpenID Connect RP-Initiated Logout), and sends the browser on.
func (p *Provider) endSession(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if err := once(query); err != nil {
		p.refuse(w, r, err)
		return
	}
	next, err := p.leave(r.Context(), known(query))
	if err != nil {
		tell(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// leave does the work of endSession, and returns where to go. It signs the person out of this browser if the app proved who they are.
// Otherwise they choose on the page of signed-in accounts, rather than think they're signed out.
func (p *Provider) leave(ctx context.Context, query url.Values) (string, error) {
	id, person, home := query.Get("client_id"), "", p.config.Issuer+"/"
	if text := query.Get("id_token_hint"); text != "" {
		said, err := p.readHint(text)
		if err != nil {
			return "", &Error{invalidRequest, "id_token_hint invalid", err}
		}
		if id != "" && id != said.App {
			return "", refusal(invalidRequest, "client_id does not match azp of id_token_hint")
		}
		id, person = said.App, said.Person
	}
	next := home
	if id != "" {
		app, to := p.config.App(id), query.Get("post_logout_redirect_uri")
		if app == nil {
			return "", refusal(invalidClient, "unknown client")
		}
		if to != "" {
			if !leads(app, app.PostLogoutRedirectURIs, to) {
				return "", refusal(invalidRequest, "post_logout_redirect_uri invalid")
			}
			next = to
		}
	}
	if state := query.Get("state"); state != "" {
		next = extend(next, url.Values{"state": {state}})
	}
	var err error
	if person == "" {
		var sessions []store.Session
		if sessions, err = p.store.BrowserSessions(ctx, Browser(ctx), false); len(sessions) > 0 {
			next = home
		}
	} else if err = p.store.EndBrowserSessions(ctx, Browser(ctx), person); err == nil {
		p.events.Record(ctx, telemetry.SessionEnded, "person", person, "by", id, "app", id)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", &Error{serverError, "error terminating session", err}
	}
	return next, nil
}
