package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/justin13888/symbolon/internal/telemetry"
)

// Error is what an app gets in place of what it asked for (RFC 6749 sections 4.1.2.1 and 5.2).
type Error struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`

	// why is for the log and the metrics only.
	why error
}

// The codes come from RFC 6749, OpenID Connect Core and RFC 9449.
const (
	invalidRequest       = "invalid_request"
	invalidClient        = "invalid_client"
	invalidGrant         = "invalid_grant"
	invalidScope         = "invalid_scope"
	invalidProof         = "invalid_dpop_proof"
	unauthorizedClient   = "unauthorized_client"
	unsupportedGrant     = "unsupported_grant_type"
	accessDenied         = "access_denied"
	loginRequired        = "login_required"
	interactionRequired  = "interaction_required"
	requestNotSupported  = "request_not_supported"
	serverError          = "server_error"
	contactAdministrator = "If you have any questions, you may contact the administrator of the application."
)

// Error says everything, so it isn't for the app.
func (e *Error) Error() string { return fmt.Sprintf("%s: %s (%v)", e.Code, e.Description, e.why) }

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.why }

// refusal returns an error for an app. The text may be empty.
func refusal(code, text string, args ...any) *Error {
	return &Error{Code: code, Description: fmt.Sprintf(text, args...)}
}

// failure returns the error for an app when something of this server's failed.
func failure(why error) *Error { return &Error{Code: serverError, why: why} }

// errFault stands for a failure that's already in the log.
var errFault = failure(nil)

// IsFault reports whether an error is this server's, and not the request's.
func IsFault(err error) bool {
	var known *Error
	return errors.As(err, &known) && known.Code == serverError
}

// told returns what an app may know of an error, and logs the rest. what is the kind of request.
func told(r *http.Request, what string, err error) *Error {
	known := &Error{Code: serverError, Description: err.Error(), why: err}
	errors.As(err, &known)
	level := slog.LevelWarn
	if known.Code == serverError {
		level = slog.LevelError
	}
	slog.Log(r.Context(), level, what, slog.Group("oidc_error", "parent", known.why, "description", known.Description, "type", known.Code))
	return known
}

// tell answers an app that called this server itself.
func tell(w http.ResponseWriter, r *http.Request, err error) {
	known, status := told(r, "request error", err), http.StatusBadRequest
	switch {
	case known == errFault: // an app that took this for the end of its code or token would end a good session
		known, status = refusal(serverError, "something went wrong here, not with the request"), http.StatusInternalServerError
	case known.Code == serverError:
		status = http.StatusInternalServerError
	case known.Code == invalidClient:
		status = http.StatusUnauthorized
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(known) // who asked is gone if it fails
}

// tellPerson answers in the browser, where there's no app to send someone back to.
func tellPerson(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errFault) {
		tell(w, r, err)
		return
	}
	http.Error(w, told(r, "auth request", err).Description, http.StatusBadRequest)
}

// tellApp sends the browser back to the app that made the request, with an error.
func (p *Provider) tellApp(w http.ResponseWriter, r *http.Request, request *Request, err error) {
	if errors.Is(err, errFault) { // nothing else counts it, since the answer is a redirect
		p.events.Record(r.Context(), telemetry.InternalError, "path", r.URL.Path)
	}
	known := told(r, "auth request", err)
	next := p.reply(request, url.Values{"error": {known.Code}, "error_description": {known.Description}})
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // leads checked it
}
