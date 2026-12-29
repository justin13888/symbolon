package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/store"
)

// pushing is where an app sends its sign-in request ahead (RFC 9126), so that the browser can neither read nor change it.
const pushing = "/oauth/par"

// requestURI comes before the name of a pushed request.
const requestURI = "urn:ietf:params:oauth:request_uri:"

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
	ctx, form := r.Context(), known(r.PostForm) // so that opening it finds what this checks
	app, err := p.authenticate(r)
	if err != nil {
		return "", err
	}
	if app.Public {
		return "", refusal(invalidClient, "a public app can't push, since nothing proves the request is its own")
	}
	if form.Get("request_uri") != "" || form.Get("request") != "" {
		return "", refusal(invalidRequest, "send the parameters themselves")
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
		if name == "client_secret" || strings.HasPrefix(name, "client_assertion") {
			form.Del(name)
		}
	}
	if _, err := p.read(app, form); err != nil {
		return "", err
	}
	if err := p.use(ctx, app, sent); err != nil {
		return "", err
	}
	name, err := p.store.Push(ctx, app.ID, form.Encode())
	if errors.Is(err, store.ErrTooLong) || errors.Is(err, store.ErrBusy) {
		return "", err
	}
	return name, p.fault(ctx, err)
}

// authorize starts a sign-in. With a request_uri, only what the app pushed counts, and nothing else in the address.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	query, ctx := r.URL.Query(), r.Context()
	if err := once(query); err != nil {
		p.count(ctx, query.Get("client_id"), err)
		http.Error(w, "a parameter is there more than once", http.StatusBadRequest)
		return
	}
	query = known(query)
	id, pushed := query.Get("client_id"), ""
	if uri := query.Get("request_uri"); uri != "" {
		name, ours := strings.CutPrefix(uri, requestURI)
		found, data, err := p.store.Pushed(ctx, name, id)
		if err == nil {
			query, err = url.ParseQuery(data)
		}
		if err = p.fault(ctx, err); err != nil || !ours {
			p.count(ctx, id, because(pushedEnded, nil))
			if errors.Is(err, errFault) {
				tell(w, r, err)
				return
			}
			http.Error(w, "This sign-in has expired or was already used. Open the app and try again.", http.StatusBadRequest)
			return
		}
		pushed = found
	}
	app := p.config.App(id)
	if app == nil {
		p.count(ctx, "", because(badRequest, nil))
		tellPerson(w, r, refusal(invalidRequest, "unable to retrieve client by id"))
		return
	}
	request, err := p.read(app, query)
	if request == nil {
		p.count(ctx, id, err)
		tellPerson(w, r, err)
		return
	}
	request.Pushed = pushed
	if err == nil && pushed == "" && app.MustPush() {
		err = because(notPushed, refusal(invalidRequest, "this app must push its requests"))
	}
	if err == nil {
		err = p.keep(ctx, request)
	}
	if err != nil {
		p.count(ctx, id, err)
		p.tellApp(w, r, request, err)
		return
	}
	http.Redirect(w, r, "/login?request="+request.ID, http.StatusSeeOther)
}

// keep stores a request for this browser, and gives it its ID.
func (p *Provider) keep(ctx context.Context, request *Request) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	request.ID, err = p.store.CreateRequest(ctx, Browser(ctx), string(raw))
	if errors.Is(err, store.ErrTooLong) {
		return refusal(invalidRequest, "the request is too long")
	}
	if errors.Is(err, store.ErrBusy) {
		return refusal(serverError, "too many sign-ins at once")
	}
	return p.fault(ctx, err)
}

// finish gives the app its code, once someone has continued.
func (p *Provider) finish(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	request, err := p.request(ctx, r.URL.Query().Get("id"))
	if err != nil {
		tellPerson(w, r, err)
		return
	}
	code := store.NewToken()
	switch {
	case !request.Done():
		err = refusal(interactionRequired, "Unfortunately, the user may be not logged in and/or additional interaction is required.")
	case p.config.App(request.App) == nil:
		err = refusal(invalidClient, "unknown client")
	default:
		err = p.fault(ctx, p.store.SaveCode(ctx, request.ID, code))
	}
	if err != nil {
		p.tellApp(w, r, request, err)
		return
	}
	http.Redirect(w, r, p.reply(request, url.Values{"code": {code}}), http.StatusSeeOther) //nolint:gosec // leads checked it
}
