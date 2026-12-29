package provider

import (
	"cmp"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// Request is an app's sign-in request.
type Request struct {
	ID          string   `json:"-"`
	App         string   `json:"app"`
	RedirectURI string   `json:"redirect_uri"`
	State       string   `json:"state"`
	Nonce       string   `json:"nonce"`
	Scopes      []string `json:"scopes"`
	Challenge   string   `json:"challenge"`
	// Pushed and Key are asked's.
	Pushed string `json:"pushed,omitempty"`
	Key    string `json:"key,omitempty"`
	// Silent means the app wants an answer without showing a page.
	Silent bool `json:"silent"`
	// MaxAge is how many seconds ago the passkey may have been used, unless it was for this very request. It's 0
	// for prompt=login.
	MaxAge *uint `json:"max_age"`
	// Person is the only one the app accepts, if it named someone.
	Person string `json:"person"`

	// fragment means the app looks for an error behind a "#", since it asked for a flow that answers there.
	fragment bool

	grant  *store.Grant
	person *accounts.Account
}

// ownPrompt is how long the answer to a request's own prompt counts as fresh for it. It's time to press Continue, not to
// leave the browser and have someone else press it.
const ownPrompt = 2 * time.Minute

// accepts reports whether a session can answer the request without another passkey prompt. With a MaxAge, the passkey must
// have answered this request's own prompt within ownPrompt of now, or have been used within MaxAge of now, whatever for.
// So a MaxAge of 0 leaves only its own prompt. That a passkey was used since the request began proves nothing: someone
// else may have left the request waiting in this browser, for its owner to sign in to another app.
func (r *Request) accepts(app *config.App, s store.Session) bool {
	age := time.Now().UnixMilli() - s.Created
	recent := r.MaxAge == nil || age >= 0 &&
		(s.Request == r.ID && age < ownPrompt.Milliseconds() || age/1000 < int64(min(*r.MaxAge, 1<<31))) //nolint:gosec // bounded
	return recent && age < app.SessionLength().Milliseconds() && (r.Person == "" || r.Person == s.Person)
}

// Stays reports whether the app goes on learning about the person, by renewing its tokens.
func (r *Request) Stays() bool { return slices.Contains(r.Scopes, scopeOffline) }

// Done reports whether someone has continued.
func (r *Request) Done() bool { return r.grant != nil }

// The scopes that do something. An app may also ask for "phone" and "address", which are granted and give nothing.
const (
	scopeOpenID  = "openid"
	scopeProfile = "profile"
	scopeEmail   = "email"
	scopeOffline = "offline_access"
)

// telling is the scopes by which an app learns something. "openid" is one, since the groups go with it.
var telling = []string{scopeOpenID, scopeProfile, scopeEmail, scopeOffline}

// read returns the sign-in request that an app sent, whether by the browser or pushed. If it returns none, the app's address is
// missing or wrong, or the request can't be read, so only the person may be told why. The app may be told of any other error.
func (p *Provider) read(app *config.App, sent url.Values) (*Request, error) {
	request := &Request{
		App: app.ID, RedirectURI: sent.Get("redirect_uri"), State: sent.Get("state"), Nonce: sent.Get("nonce"),
		Challenge: sent.Get("code_challenge"), Key: sent.Get("dpop_jkt"),
	}
	mode, kind := sent.Get("response_mode"), sent.Get("response_type")
	request.fragment = mode == "fragment" || mode != "query" && (kind == "id_token" || kind == "id_token token")
	if sent.Has("max_age") {
		age, err := strconv.ParseUint(cmp.Or(sent.Get("max_age"), "0"), 10, strconv.IntSize)
		if err != nil {
			return nil, refusal(invalidRequest, "cannot parse auth request")
		}
		request.MaxAge = new(uint(age))
	}
	if request.RedirectURI == "" {
		return nil, refusal(invalidRequest, "The redirect_uri is missing in the request. Please ensure it is added to the request. "+contactAdministrator)
	}
	if !leads(app, app.RedirectURIs, request.RedirectURI) {
		return nil, refusal(invalidRequest, "The requested redirect_uri is missing in the client configuration. "+contactAdministrator)
	}
	return request, p.check(app, sent, request)
}

// check fills in the rest of a request, and refuses what this server doesn't do.
func (p *Provider) check(app *config.App, sent url.Values, request *Request) error {
	prompts := strings.Split(sent.Get("prompt"), " ")
	if request.Silent = slices.Contains(prompts, "none"); request.Silent && len(prompts) > 1 {
		return refusal(invalidRequest, "The prompt parameter `none` must only be used as a single value")
	}
	if slices.Contains(prompts, "login") {
		request.MaxAge = new(uint)
	}
	for _, scope := range strings.Split(sent.Get("scope"), " ") {
		if slices.Contains(append([]string{"phone", "address"}, telling...), scope) && !slices.Contains(request.Scopes, scope) {
			request.Scopes = append(request.Scopes, scope)
		}
	}
	method := sent.Get("code_challenge_method")
	switch kind := sent.Get("response_type"); {
	case !sent.Has("scope"):
		return refusal(invalidRequest, "The scope of your request is missing. Please ensure some scopes are requested. "+contactAdministrator)
	case kind == "":
		return refusal(invalidRequest, "The response type is missing in your request. "+contactAdministrator)
	case kind != "code":
		return refusal(unauthorizedClient, "The requested response type is missing in the client configuration. "+contactAdministrator)
	case request.Challenge != "" && !slices.Contains([]string{"", "plain", "S256"}, method):
		return refusal(invalidRequest, "The code_challenge_method is not supported. "+contactAdministrator)
	}
	if text := sent.Get("id_token_hint"); text != "" {
		said, err := p.readHint(text)
		if err != nil {
			return &Error{loginRequired, "The id_token_hint is invalid. " + contactAdministrator, err}
		}
		request.Person = said.Person
	}
	mode := sent.Get("response_mode")
	switch {
	case sent.Get("request") != "":
		return refusal(requestNotSupported, "")
	case !slices.Contains(request.Scopes, scopeOpenID):
		return refusal(invalidScope, "openid is required")
	case mode != "" && mode != "query":
		return refusal(invalidRequest, "only response_mode=query is supported")
	case request.Challenge == "" && !app.LegacyWithoutPKCE:
		return because(noPKCE, refusal(invalidRequest, "code_challenge is required"))
	case request.Challenge != "" && method != "S256":
		return refusal(invalidRequest, "code_challenge_method must be S256")
	}
	return nil
}

// leads reports whether an address is one of those registered for the app. A public app on this device may use any port of its own
// (RFC 8252 section 7.3), but nothing else may differ, since that could lead to another program.
func leads(app *config.App, registered []string, address string) bool {
	if slices.Contains(registered, address) {
		return true
	}
	portless := func(address string) (string, bool) {
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
			return "", false
		}
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
		return u.String(), true
	}
	own, local := portless(address)
	return app.Public && local && slices.ContainsFunc(registered, func(one string) bool {
		other, _ := portless(one)
		return other == own
	})
}

// extend adds to an address's query.
func extend(address string, more url.Values) string {
	u, err := url.Parse(address)
	if err != nil {
		return address // it's one that leads let through, so it can be read
	}
	query := u.Query()
	if more.Has("iss") {
		query.Del("iss") // there must be one, and it's this server's
	}
	for name, values := range more {
		query[name] = append(query[name], values...)
	}
	u.RawQuery = query.Encode()
	return u.String()
}

// reply returns the app's address with an answer to its request, without what's empty. It says whose answer it is, so that no other
// server's passes for it (RFC 9207).
func (p *Provider) reply(r *Request, answer url.Values) string {
	answer.Set("iss", p.config.Issuer)
	answer.Set("state", r.State)
	maps.DeleteFunc(answer, func(name string, _ []string) bool { return answer.Get(name) == "" })
	if r.fragment {
		return r.RedirectURI + "#" + answer.Encode()
	}
	return extend(r.RedirectURI, answer)
}
