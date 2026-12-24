package provider

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// introspection is where an app asks what a token is worth (RFC 7662).
const introspection = "/oauth/introspect"

// machineToken gives a machine access to one app for a short time, in return for its secret.
func (p *Provider) machineToken(w http.ResponseWriter, r *http.Request) {
	ctx, db := r.Context(), p.storage.store
	refuse := func(err error) { p.refuse(w, r, err) }
	username, text, err := credentials(r)
	if err != nil {
		refuse(err)
		return
	}
	machine, err := db.FindAccount(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		refuse(oidc.ErrServerError().WithParent(err))
		return
	}
	if err != nil {
		machine = &accounts.Account{}
	}
	secret, ok := machine.Secret(text)
	if !ok {
		p.storage.events.Record(ctx, telemetry.MachineRefused, "person", machine.ID)
		refuse(oidc.ErrInvalidClient().WithDescription("wrong client ID or secret"))
		return
	}
	// A token works at one app only, so that no app can use it at another.
	app := r.PostFormValue("audience")
	if p.storage.config.App(app) == nil || !machine.CanUse(app) {
		p.storage.events.Record(ctx, telemetry.AppRefused, "person", machine.ID, "app", app)
		refuse(oidc.ErrAccessDenied().WithDescription("audience must be the ID of an app this account may use"))
		return
	}
	token, err := db.CreateMachineToken(ctx, machine.ID, secret, app, tokenLifetime)
	if errors.Is(err, store.ErrBlocked) {
		refuse(oidc.ErrAccessDenied().WithDescription("this account is blocked"))
		return
	}
	if errors.Is(err, store.ErrBusy) {
		refuse(err)
		return
	}
	if err != nil {
		refuse(oidc.ErrServerError().WithParent(err))
		return
	}
	p.storage.events.Record(ctx, telemetry.AppOpened, "person", machine.ID, "app", app)
	answer(w, r, oidc.AccessTokenResponse{
		AccessToken: token, TokenType: oidc.BearerToken, ExpiresIn: uint64(tokenLifetime / time.Second),
	})
}

// Introspection tells an app whose token it holds. An inactive token gets no other field.
type Introspection struct {
	Active     bool              `json:"active"`
	App        string            `json:"aud,omitempty"`
	Issuer     string            `json:"iss,omitempty"`
	Subject    string            `json:"sub,omitempty"`
	Username   string            `json:"username,omitempty"`
	Name       string            `json:"name,omitempty"`
	Email      string            `json:"email,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Expires    int64             `json:"exp,omitempty"`
	// Client and Scope are set for a person's token: the app they signed in to, and what it asked for.
	Client string `json:"client_id,omitempty"`
	Scope  string `json:"scope,omitempty"`
	// Type and Bound are set if the token works only with a key. The app that asks must check the proof that came with it.
	Type  string `json:"token_type,omitempty"`
	Bound *Bound `json:"cnf,omitempty"`
}

// Bound names the key that a token works with, by its thumbprint (RFC 9449 section 6.2).
type Bound struct {
	Key string `json:"jkt"`
}

// introspect answers an app about a machine's token for it, or a person's from an app that has it as an audience. Any
// other token is worth nothing to it.
func (p *Provider) introspect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := readForm(r); err != nil {
		p.refuse(w, r, err)
		return
	}
	asker, err := p.authenticate(r)
	if err == nil && asker.Public {
		err = oidc.ErrInvalidClient().WithDescription("a public app can't ask about tokens")
	}
	if err != nil {
		p.refuse(w, r, err)
		return
	}
	app := asker.ID
	token := strings.TrimSpace(r.PostFormValue("token"))
	machine, expires, err := p.storage.store.MachineToken(ctx, token, app)
	if errors.Is(err, store.ErrNotFound) {
		var about Introspection
		if about, err = p.introspectPerson(ctx, token, app); err == nil {
			answer(w, r, about)
			return
		}
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		answer(w, r, Introspection{})
	case err != nil:
		op.RequestError(w, r, oidc.ErrServerError().WithParent(err), nil)
	default:
		answer(w, r, Introspection{
			Active: true, App: app, Issuer: p.storage.config.Issuer, Subject: machine.ID, Username: machine.Username, Name: machine.Name,
			Groups: machine.Apps[app], Attributes: machine.Attributes, Expires: expires / 1000,
		})
	}
}

// answer sends JSON.
func answer(w http.ResponseWriter, r *http.Request, body any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.WarnContext(r.Context(), "answering an app", "error", err)
	}
}
