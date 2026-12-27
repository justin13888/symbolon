package provider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/store"
)

// pushing is where an app sends its sign-in request ahead (RFC 9126), so that the browser can neither read nor change it.
const pushing = "/oauth/par"

// requestURI comes before the name of a pushed request.
const requestURI = "urn:ietf:params:oauth:request_uri:"

// asked is what's known of a sign-in request beside what the library reads.
type asked struct {
	// Pushed is the store's ID of the pushed request it came from, or empty.
	Pushed string
	// Key is the thumbprint of the only key that may use the code, or empty.
	Key string

	// why is set if this server refused the request, and not the library.
	why error
}

// askedKey is where a context keeps asked.
type askedKey struct{}

// push stores an app's sign-in request, after every check that opening it would make, and answers with a name for it.
func (p *Provider) push(w http.ResponseWriter, r *http.Request) {
	name, err := p.pushed(r)
	if errors.Is(err, store.ErrTooLong) {
		http.Error(w, "the request is too long", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		p.refuse(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	answer(w, r, struct {
		URI     string `json:"request_uri"`
		Expires int    `json:"expires_in"`
	}{requestURI + name, int(store.PushedLifetime / time.Second)})
}

// pushed does the work of push, and returns the name.
func (p *Provider) pushed(r *http.Request) (string, error) {
	if err := readForm(r); err != nil {
		return "", err
	}
	ctx, form := r.Context(), r.PostForm
	app, err := p.authenticate(r)
	if err != nil {
		return "", err
	}
	if app.Public {
		return "", oidc.ErrInvalidClient().WithDescription("a public app can't push, since nothing proves the request is its own")
	}
	if form.Get("request_uri") != "" || form.Get("request") != "" {
		return "", oidc.ErrInvalidRequest().WithDescription("send the parameters themselves")
	}
	sent, err := p.readProof(r, "")
	if err != nil {
		return "", err
	}
	if sent != nil {
		if key := form.Get("dpop_jkt"); key != "" && key != sent.Key {
			return "", badProof(proofWrongKey, "dpop_jkt is another key")
		}
		form.Set("dpop_jkt", sent.Key)
	}
	form.Set("client_id", app.ID)
	for name := range form {
		// The library reads names in any case, and must find the same thing now as when it's opened.
		if name == "client_secret" || strings.HasPrefix(name, "client_assertion") || name != strings.ToLower(name) {
			form.Del(name)
		}
	}
	r.Form = form
	request, err := op.ParseAuthorizeRequest(r, p.op.Decoder())
	if err != nil {
		return "", err
	}
	if _, err := op.ValidateAuthRequestClient(ctx, request, client{app}, p.op.IDTokenHintVerifier(ctx)); err != nil {
		return "", err
	}
	if err := allowed(app, request); err != nil {
		return "", err
	}
	if err := p.use(ctx, app, sent); err != nil {
		return "", err
	}
	name, err := p.storage.store.Push(ctx, app.ID, form.Encode())
	if errors.Is(err, store.ErrTooLong) || errors.Is(err, store.ErrBusy) {
		return "", err
	}
	return name, p.storage.fault(ctx, err)
}

// authorize starts a sign-in. With a request_uri, only what the app pushed counts, and nothing else in the address.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	query, ctx := r.URL.Query(), r.Context()
	if err := once(query); err != nil {
		p.count(query.Get("client_id"), err)
		http.Error(w, "a parameter is there more than once", http.StatusBadRequest)
		return
	}
	app := query.Get("client_id")
	about := &asked{Key: query.Get("dpop_jkt")}
	if query.Get("request_uri") != "" {
		name, ours := strings.CutPrefix(query.Get("request_uri"), requestURI)
		id, data, err := p.storage.store.Pushed(ctx, name, query.Get("client_id"))
		if err = p.storage.fault(ctx, err); err != nil || !ours {
			p.count(app, because(pushedEnded, nil))
			http.Error(w, "This sign-in has expired or was already used. Open the app and try again.", http.StatusBadRequest)
			return
		}
		r = r.Clone(ctx)
		r.URL.RawQuery, r.Form = data, nil
		about = &asked{Pushed: id, Key: r.URL.Query().Get("dpop_jkt")}
	}
	sent := known(r.URL.Query())
	if to := p.storage.config.App(sent.Get("client_id")); to != nil && !onlyPort(to.RedirectURIs, sent.Get("redirect_uri")) {
		p.count(app, because(badRequest, nil)) // before the library, which sends its own errors there
		http.Error(w, "the redirect_uri isn't one of the app's", http.StatusBadRequest)
		return
	}
	op.Authorize(w, r.WithContext(context.WithValue(ctx, askedKey{}, about)), p.op)
	if about.why == nil && !strings.HasPrefix(w.Header().Get("Location"), "/login?") {
		about.why = because(badRequest, nil) // the library's own checks, such as of the redirect URI
	}
	if about.why != nil {
		p.count(app, about.why)
	}
}
