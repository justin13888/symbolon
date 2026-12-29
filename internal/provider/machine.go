package provider

import (
	"crypto/ed25519"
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

// machineToken gives a machine access to one app for a short time. One that proved itself with a key must prove one here too, which the token
// then works only with (RFC 9449).
func (p *Provider) machineToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	refuse := func(err error) { p.refuse(w, r, err) }
	by, err := p.machine(r)
	if err != nil {
		refuse(err)
		return
	}
	if by.why != "" {
		p.refuseMachine(w, r, by)
		return
	}
	// A token works at one app only, so that no app can use it at another.
	app := r.PostFormValue("audience")
	if p.config.App(app) == nil || !by.CanUse(app) {
		p.events.Record(ctx, telemetry.AppRefused, "person", by.ID, "app", app, "unknown", p.config.App(app) == nil, by.kind, by.name)
		refuse(refusal(accessDenied, "audience must be the ID of an app this account may use"))
		return
	}
	telemetry.Note(ctx, "app", app)
	out := tokens{Type: "Bearer", Lasts: int64(tokenLifetime / time.Second)}
	access := store.MachineAccess{Account: by.ID, Credential: by.credential, App: app}
	if by.assertion != nil {
		sent, err := p.readProof(r, "")
		if err == nil && sent == nil {
			err = badProof(proofMissing, "a machine with a key must send a proof")
		}
		if err != nil {
			refuse(err)
			return
		}
		out.Type, access.Key, access.Proofs = "DPoP", sent.Key, []store.Proof{*by.assertion, {ID: sent.id, Expires: sent.expires, Used: badProof(proofReplayed, "already used")}}
	}
	out.Access, err = p.store.CreateMachineToken(ctx, access, tokenLifetime, p.config.MachineTokens)
	var why reason
	switch {
	case errors.As(err, &why):
		p.events.Record(ctx, telemetry.ProofReplayed)
		if by.why = string(why); why == assertionReplayed {
			p.refuseMachine(w, r, by)
			return
		}
		refuse(err)
	case errors.Is(err, store.ErrBlocked):
		refuse(refusal(accessDenied, "this account is blocked"))
	case errors.Is(err, store.ErrTokens):
		p.events.Record(ctx, telemetry.MachineRefused, "person", by.ID, "reason", tooManyTokens, by.kind, by.name)
		refuse(refusal(accessDenied, "this machine has as many tokens as it may. Use each until it ends"))
	case errors.Is(err, store.ErrBusy):
		refuse(err)
	case err != nil:
		refuse(failure(err))
	default:
		p.events.Record(ctx, telemetry.AppOpened, "person", by.ID, "app", app, by.kind, by.name)
		answer(w, r, out)
	}
}

// Why a machine is refused, for the event only. For one that signs, it's a reason.
const (
	secretUnknown   = "unknown"
	secretEnded     = "ended"
	secretElsewhere = "for_another_server"
	fromElsewhere   = "from_another_address"
	tooManyTokens   = "too_many_tokens"
)

// caller is the machine that a request names, and what it sent to prove that.
type caller struct {
	// Account is empty if there's no such machine.
	*accounts.Account
	// kind is "secret" or "key", and name is what the events call that one. It's empty if the account has no such.
	kind, name string
	// credential is what the account keeps of it.
	credential string
	// assertion is still to be used up. A caller with a secret has none.
	assertion *store.Proof
	// why says why all this doesn't prove it, or nothing.
	why string
}

// machine returns who a request says it's from, or an error if it says nothing that could be checked.
func (p *Provider) machine(r *http.Request) (*caller, error) {
	if asserts(r) {
		return p.machineByAssertion(r)
	}
	username, text, err := credentials(r)
	if err != nil {
		return nil, err
	}
	by, err := p.named(r, username, "secret")
	if err != nil {
		return nil, err
	}
	secret := by.Secret(text)
	if secret == nil {
		by.why = secretUnknown
		return by, nil
	}
	by.name, by.credential = secret.Name(), secret.Hash
	telemetry.Note(r.Context(), "person", by.ID, by.kind, by.name)
	switch {
	case secret.Ended():
		by.why = secretEnded
	case !secret.WorksAt(p.config.Name()):
		by.why = secretElsewhere
	case !by.CallsFrom(telemetry.Client(r.Context())):
		by.why = fromElsewhere
	}
	return by, nil
}

// named finds the account that a machine says it has.
func (p *Provider) named(r *http.Request, username, kind string) (*caller, error) {
	found, err := p.store.FindAccount(r.Context(), username)
	if errors.Is(err, store.ErrNotFound) {
		found, err = &accounts.Account{}, nil
	}
	if err != nil {
		return nil, failure(err)
	}
	return &caller{Account: found, kind: kind}, nil
}

// machineByAssertion is machine for one that signs, with the checks that an app's assertion gets.
func (p *Provider) machineByAssertion(r *http.Request) (*caller, error) {
	token, claims, err := readAssertion(r)
	if err != nil {
		return nil, err
	}
	by, err := p.named(r, claims.Subject, "key")
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for _, key := range by.Keys {
		public, err := key.Public()
		if err != nil {
			return nil, failure(err)
		}
		keys = append(keys, public)
	}
	signer, err := p.checkAssertion(r, token, claims, keys)
	if err != nil {
		var why reason
		errors.As(err, &why)
		by.why = string(why)
		return by, nil
	}
	by.name, by.credential = by.Keys[signer].Name(), string(by.Keys[signer])
	telemetry.Note(r.Context(), "person", by.ID, by.kind, by.name)
	by.assertion = &store.Proof{ID: "machine assertion " + by.ID + " " + claims.ID, Expires: claims.Expires.Time(), Used: badAssertion(assertionReplayed, "already used")}
	if !by.CallsFrom(telemetry.Client(r.Context())) {
		by.why = fromElsewhere
	}
	return by, nil
}

// refuseMachine records why a machine didn't prove itself. The answer is the same whatever that is, or a thief would learn it. Anyone can make
// up a name, so what names no machine counts apart.
func (p *Provider) refuseMachine(w http.ResponseWriter, r *http.Request, by *caller) {
	event := telemetry.MachineRefused
	if !by.Machine {
		event = telemetry.MachineUnknown
	}
	p.events.Record(r.Context(), event, "person", by.ID, "reason", by.why, by.kind, by.name)
	p.refuse(w, r, refusal(invalidClient, "wrong client ID or %s", by.kind))
}

// Told is what Introspection says about the person or machine.
type Told struct {
	Subject    string            `json:"sub,omitempty"`
	Username   string            `json:"username,omitempty"`
	Name       string            `json:"name,omitempty"`
	Email      string            `json:"email,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Introspection tells an app whose token it holds. An inactive token gets no other field.
type Introspection struct {
	Active bool   `json:"active"`
	App    string `json:"aud,omitempty"`
	Issuer string `json:"iss,omitempty"`
	Told
	Expires int64 `json:"exp,omitempty"`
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
	found, err := p.store.MachineToken(ctx, token, app, p.config.Name())
	if errors.Is(err, store.ErrNotFound) {
		var about Introspection
		if about, err = p.introspectPerson(ctx, token, app); err == nil {
			answer(w, r, about)
			return
		}
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		p.events.Trace(ctx, telemetry.AppRequestRefused, "app", app, "reason", string(tokenEnded))
		answer(w, r, Introspection{})
	case err != nil:
		tell(w, r, failure(err))
	default:
		machine := found.Machine
		p.events.Trace(ctx, telemetry.TokenUsed, "person", machine.ID, "app", app, "by", app)
		about := Introspection{
			Active: true, App: app, Issuer: p.config.Issuer, Expires: found.Expires / 1000, Machine: true,
			Told: Told{Subject: machine.ID, Username: machine.Username, Name: machine.Name, Groups: machine.Apps[app], Attributes: machine.Attributes},
		}
		if found.Key != "" {
			about.Type, about.Bound = "DPoP", &Bound{found.Key}
		}
		answer(w, r, about)
	}
}

// answer sends JSON.
func answer(w http.ResponseWriter, r *http.Request, body any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.WarnContext(r.Context(), "answering an app", "error", err)
	}
}
