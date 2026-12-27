package provider

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// introspection is where an app asks what a token is worth (RFC 7662).
const introspection = "/oauth/introspect"

// machineToken gives a machine access to one app for a short time, in return for its secret.
func (p *Provider) machineToken(w http.ResponseWriter, r *http.Request) {
	ctx, db := r.Context(), p.store
	refuse := func(err error) { p.refuse(w, r, err) }
	machine, secret, why, err := p.machine(r)
	if err != nil {
		refuse(err)
		return
	}
	if why != "" {
		p.refuseMachine(w, r, machine, secret, why)
		return
	}
	// A token works at one app only, so that no app can use it at another.
	app := r.PostFormValue("audience")
	if p.config.App(app) == nil || !machine.CanUse(app) {
		p.events.Record(ctx, telemetry.AppRefused, "person", machine.ID, "app", app, "secret", secret.Name())
		refuse(refusal(accessDenied, "audience must be the ID of an app this account may use"))
		return
	}
	token, err := db.CreateMachineToken(ctx, machine.ID, secret.Hash, app, tokenLifetime, p.config.MachineTokens)
	if errors.Is(err, store.ErrBlocked) {
		refuse(refusal(accessDenied, "this account is blocked"))
		return
	}
	if errors.Is(err, store.ErrTokens) {
		p.events.Record(ctx, telemetry.MachineRefused, "person", machine.ID, "reason", tooManyTokens, "secret", secret.Name())
		refuse(refusal(accessDenied, "this machine has as many tokens as it may. Use each until it ends"))
		return
	}
	if errors.Is(err, store.ErrBusy) {
		refuse(err)
		return
	}
	if err != nil {
		refuse(failure(err))
		return
	}
	p.events.Record(ctx, telemetry.AppOpened, "person", machine.ID, "app", app, "secret", secret.Name())
	answer(w, r, tokens{
		Access: token, Type: "Bearer", Lasts: int64(tokenLifetime / time.Second),
	})
}

// Why a machine is refused, for the event only.
const (
	secretUnknown   = "unknown"
	secretEnded     = "ended"
	secretElsewhere = "for_another_server"
	fromElsewhere   = "from_another_address"
	tooManyTokens   = "too_many_tokens"
)

// machine returns the machine that a request names, the secret that it sent, and why that doesn't prove it, or nothing. Neither the account
// nor the secret is nil, but each is empty if there's none.
func (p *Provider) machine(r *http.Request) (*accounts.Account, *accounts.Secret, string, error) {
	none := &accounts.Secret{}
	username, text, err := credentials(r)
	if err != nil {
		return nil, none, "", err
	}
	machine, err := p.store.FindAccount(r.Context(), username)
	if errors.Is(err, store.ErrNotFound) {
		machine, err = &accounts.Account{}, nil
	}
	if err != nil {
		return nil, none, "", failure(err)
	}
	why, secret := "", machine.Secret(text)
	switch {
	case secret == nil:
		why, secret = secretUnknown, none
	case secret.Ended():
		why = secretEnded
	case !secret.WorksAt(p.config.Name()):
		why = secretElsewhere
	case !machine.CallsFrom(telemetry.Client(r.Context())):
		why = fromElsewhere
	}
	return machine, secret, why, nil
}

// refuseMachine records why a machine didn't prove itself. The answer is the same whatever that is, or a thief would learn it. Anyone can make
// up a name, so what names no machine counts apart.
func (p *Provider) refuseMachine(w http.ResponseWriter, r *http.Request, machine *accounts.Account, secret *accounts.Secret, why string) {
	event := telemetry.MachineRefused
	if !machine.Machine {
		event = telemetry.MachineUnknown
	}
	p.events.Record(r.Context(), event, "person", machine.ID, "reason", why, "secret", secret.Name())
	p.refuse(w, r, refusal(invalidClient, "wrong client ID or secret"))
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
	// Machine tells a machine's token from a person's.
	Machine bool `json:"machine,omitempty"`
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
		err = refusal(invalidClient, "a public app can't ask about tokens")
	}
	if err != nil {
		p.refuse(w, r, err)
		return
	}
	app := asker.ID
	token := strings.TrimSpace(r.PostFormValue("token"))
	machine, expires, err := p.store.MachineToken(ctx, token, app, p.config.Name())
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
		tell(w, r, failure(err))
	default:
		answer(w, r, Introspection{
			Active: true, App: app, Issuer: p.config.Issuer, Subject: machine.ID, Username: machine.Username, Name: machine.Name,
			Groups: machine.Apps[app], Attributes: machine.Attributes, Expires: expires / 1000, Machine: true,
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
