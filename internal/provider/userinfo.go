package provider

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/justin13888/symbolon/internal/store"
)

// userinfo tells an app about the person whose access token it holds. A token that's bound to a key works only with a proof of
// that key, so it's refused as a bearer token.
func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.URL.Query().Has("access_token") {
		http.Error(w, "send the token in the header", http.StatusBadRequest) // an address ends up in logs
		return
	}
	if err := r.ParseForm(); err != nil || once(r.PostForm) != nil {
		p.count("", because(repeated, nil))
		http.Error(w, "can't read the form, or a parameter is there more than once", http.StatusBadRequest)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if scheme == "" {
		scheme, token = "Bearer", r.PostFormValue("access_token")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		unauthorized(w, "", "send an access token")
		return
	}
	access, err := p.storage.store.ByToken(ctx, token)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			p.count("", because(tokenEnded, nil))
			unauthorized(w, "invalid_token", "the access token has ended")
			return
		}
		p.refuse(w, r, p.storage.fault(ctx, err))
		return
	}
	app := p.storage.config.App(access.App)
	if app == nil {
		unauthorized(w, "invalid_token", "the app is gone")
		return
	}
	if access.Key == "" && !strings.EqualFold(scheme, "Bearer") || access.Key != "" && !strings.EqualFold(scheme, "DPoP") {
		p.count(access.App, because(tokenType, nil))
		unauthorized(w, "invalid_token", "the access token is of the other type")
		return
	}
	if access.Key != "" {
		sent, err := p.readProof(r, token)
		if err == nil && sent == nil {
			err = badProof(proofMissing, "a proof is required")
		}
		if err == nil && sent.Key != access.Key {
			p.count(access.App, because(proofWrongKey, nil))
			unauthorized(w, "invalid_token", "the access token belongs to another key")
			return
		}
		if err == nil {
			err = p.proving.take(access.Person, func() error { return p.use(ctx, app, sent) })
		}
		if errors.Is(err, store.ErrBusy) {
			p.count(access.App, err)
			tooMany(w)
			return
		}
		if err != nil {
			var known *oidc.Error
			if !errors.As(err, &known) || known.ErrorType == oidc.ServerError {
				p.refuse(w, r, err)
				return
			}
			p.count(access.App, err)
			unauthorized(w, string(known.ErrorType), known.Description)
			return
		}
	}
	person, err := p.storage.person(ctx, access.Grant)
	if errors.Is(err, oidc.ErrServerError()) {
		p.refuse(w, r, err)
		return
	}
	if err != nil {
		p.count(access.App, because(tokenEnded, nil))
		unauthorized(w, "invalid_token", "the person has no access to this app any more")
		return
	}
	info := new(oidc.UserInfo)
	claims(info, person, app, access.Scopes)
	answer(w, r, info)
}

// unauthorized says how to present a token, and what was wrong with the one that came, if any (RFC 6750 section 3 and RFC 9449
// section 7.1).
func unauthorized(w http.ResponseWriter, code, why string) {
	about := ""
	if code != "" {
		about = fmt.Sprintf(`, error=%q, error_description=%q`, code, why)
	}
	w.Header().Add("WWW-Authenticate", `Bearer realm="userinfo"`+about)
	w.Header().Add("WWW-Authenticate", `DPoP algs="EdDSA"`+about)
	http.Error(w, why, http.StatusUnauthorized)
}
