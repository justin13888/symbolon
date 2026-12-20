package provider

import (
	"bytes"
	"context"
	"net/http"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/justin13888/symbolon/internal/telemetry"
)

// failedKey is where a context keeps whether this server failed while answering.
type failedKey struct{}

// held keeps an answer back until it's known to be right.
type held struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

// WriteHeader notes the first status.
func (h *held) WriteHeader(status int) {
	if h.status == 0 {
		h.status = status
	}
}

// Write keeps the text.
func (h *held) Write(text []byte) (int, error) {
	h.WriteHeader(http.StatusOK)
	return h.body.Write(text)
}

// answering makes an answer say that this server failed, if it did. The library would blame the app's code or token, and
// the app would end a good session.
func (p *Provider) answering(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		failed := false
		h := &held{ResponseWriter: w}
		handler(h, r.WithContext(context.WithValue(r.Context(), failedKey{}, &failed)))
		if failed && h.status != http.StatusFound {
			op.RequestError(w, r, oidc.ErrServerError().WithDescription("something went wrong here, not with the request"), nil)
			return
		}
		if failed { // the redirect tells the app, so nothing else counts it
			p.storage.events.Record(r.Context(), telemetry.InternalError, "path", r.URL.Path)
		}
		if h.status != 0 {
			w.WriteHeader(h.status)
		}
		_, _ = w.Write(h.body.Bytes()) //nolint:gosec // the library escaped it
	}
}
