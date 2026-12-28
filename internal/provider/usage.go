package provider

import (
	"context"
	"errors"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// These name what the metrics count. Every label is an app from the configuration, or a word from this file.

// authentications counts how an app proved itself: with a key, a secret or not at all.
func authentications(app *config.App, method, algorithm string) string {
	return telemetry.Series("symbolon_app_authentications_total", "app", app.ID, "method", method, "alg", algorithm)
}

// proofs counts valid DPoP proofs.
func proofs(app *config.App, algorithm string) string {
	return telemetry.Series("symbolon_dpop_proofs_total", "app", app.ID, "alg", algorithm)
}

// idTokens counts ID tokens, at sign-ins and renewals.
func idTokens(app *config.App) string {
	return telemetry.Series("symbolon_id_tokens_total", "app", app.ID, "alg", string(app.Algorithm()))
}

// accessTokens counts people's access tokens, at sign-ins and renewals.
func accessTokens(app *config.App, bound bool) string {
	return telemetry.Series("symbolon_access_tokens_total", "app", app.ID, "bound", yes(bound))
}

// signIns counts sign-ins that an app finished, with the forms each took.
func signIns(app *config.App, pushed, pkce, bound bool) string {
	return telemetry.Series("symbolon_sign_ins_total", "app", app.ID, "id_token_alg", string(app.Algorithm()), "pushed", yes(pushed), "pkce", yes(pkce), "bound", yes(bound))
}

// yes writes a label.
func yes(is bool) string {
	if is {
		return "yes"
	}
	return "no"
}

// fallback is a setting that allows a weaker form.
type fallback string

// Each is named as in the configuration.
const (
	withSecret     fallback = "secret_sha256" //nolint:gosec // a setting's name
	public         fallback = "public"
	withoutPAR     fallback = "legacy_without_par"
	withoutDPoP    fallback = "legacy_without_dpop"
	withoutPKCE    fallback = "legacy_without_pkce"
	olderAlgorithm fallback = "id_token_algorithm"
)

// allows reports whether the app's configuration has the fallback.
func (f fallback) allows(app *config.App) bool {
	switch f {
	case withSecret:
		return !app.Public && len(app.Keys) == 0
	case public:
		return app.Public
	case withoutPAR:
		return !app.MustPush()
	case withoutDPoP:
		return !app.MustProve()
	case withoutPKCE:
		return app.LegacyWithoutPKCE
	default:
		return app.Algorithm() == "RS256"
	}
}

// uses names the count of a fallback's uses, and the time of the last.
func (f fallback) uses(app *config.App) (count, last string) {
	return telemetry.Series("symbolon_fallback_uses_total", "app", app.ID, "fallback", string(f)),
		telemetry.Series("symbolon_fallback_used_timestamp_seconds", "app", app.ID, "fallback", string(f))
}

// weaker counts a request that really used a fallback. One that's allowed but never used can go.
func (p *Provider) weaker(app *config.App, f fallback) {
	count, last := f.uses(app)
	p.events.Use(count)
	p.events.Now(last)
}

// signedIn counts a sign-in that an app finished.
func (p *Provider) signedIn(app *config.App, request *Request, sent *proof) {
	pushed, pkce := request.Pushed != "", request.Challenge != ""
	p.events.Use(signIns(app, pushed, pkce, sent != nil))
	if !pushed {
		p.weaker(app, withoutPAR)
	}
	if !pkce {
		p.weaker(app, withoutPKCE)
	}
}

// reason is why this server refused an app. As an error's cause it goes to the log, and never to the app.
type reason string

// Error returns the reason as it's counted.
func (r reason) Error() string { return string(r) }

// Each is worded for a query.
const (
	wrongCredentials   reason = "wrong_credentials" //nolint:gosec // a reason
	twoMethods         reason = "two_methods"
	assertionMalformed reason = "assertion_malformed"
	assertionWrongKey  reason = "assertion_wrong_key"
	assertionClaims    reason = "assertion_claims"
	assertionTime      reason = "assertion_time"
	assertionReplayed  reason = "assertion_replayed"
	proofMissing       reason = "proof_missing"
	proofMalformed     reason = "proof_malformed"
	proofElsewhere     reason = "proof_for_another_request"
	proofTime          reason = "proof_time"
	proofReplayed      reason = "proof_replayed"
	proofWrongKey      reason = "proof_wrong_key"
	notPushed          reason = "not_pushed"
	pushedEnded        reason = "pushed_request_ended"
	noPKCE             reason = "no_pkce"
	repeated           reason = "repeated_parameter"
	tokenEnded         reason = "token_ended"
	tokenType          reason = "token_type"
	badRequest         reason = "invalid_request"
	badGrant           reason = "invalid_grant"
	badScope           reason = "invalid_scope"
	busy               reason = "too_many_at_once"
	other              reason = "other"
)

// reasons are all of them.
var reasons = []reason{
	wrongCredentials, twoMethods, assertionMalformed, assertionWrongKey, assertionClaims, assertionTime, assertionReplayed,
	proofMissing, proofMalformed, proofElsewhere, proofTime, proofReplayed, proofWrongKey, notPushed, pushedEnded, noPKCE, repeated,
	tokenEnded, tokenType, badRequest, badGrant, badScope, busy, other,
}

// because gives an error its reason. Without an error, it's only to be counted.
func because(why reason, err *Error) error {
	if err == nil {
		return why
	}
	err.why = why
	return err
}

// refusals counts what an app was refused, by reason.
func refusals(app string, why reason) string {
	return telemetry.Series("symbolon_app_refusals_total", "app", app, "reason", string(why))
}

// count counts a refusal, which is in the trail too unless the request already put something else there. id is what the request says, so it
// counts only if it's an app here.
func (p *Provider) count(ctx context.Context, id string, err error) {
	if p.config.App(id) == nil {
		id = ""
	}
	var known *Error
	why := other
	switch {
	case errors.As(err, &why):
	case errors.Is(err, store.ErrBusy):
		why = busy
	case errors.As(err, &known):
		switch known.Code {
		case invalidRequest, unauthorizedClient, loginRequired, requestNotSupported:
			why = badRequest
		case invalidGrant:
			why = badGrant
		case invalidScope:
			why = badScope
		}
	}
	p.events.Use(refusals(id, why))
	if telemetry.Traced(ctx) {
		return
	}
	if id != "" { // or what was noted of the token says more
		telemetry.Note(ctx, "app", id)
	}
	p.events.Trace(ctx, telemetry.AppRequestRefused, "reason", string(why))
}

// declare lists every series at zero.
func (p *Provider) declare() {
	events := p.events
	for _, why := range reasons {
		events.Declare(refusals("", why))
	}
	for _, app := range p.config.Apps {
		for _, why := range reasons {
			events.Declare(refusals(app.ID, why))
		}
		switch {
		case app.Public:
			events.Declare(authentications(app, "none", ""))
		case len(app.Keys) > 0:
			for _, algorithm := range algorithms {
				events.Declare(authentications(app, "key", string(algorithm)))
			}
		default:
			events.Declare(authentications(app, "secret", ""))
		}
		for _, algorithm := range algorithms {
			events.Declare(proofs(app, string(algorithm)))
		}
		events.Declare(idTokens(app))
		if app.BackchannelLogoutURI != "" {
			events.Declare(logouts(app, "taken"), logouts(app, "failed"), logouts(app, "missed"))
		}
		for _, f := range []fallback{withSecret, public, withoutPAR, withoutDPoP, withoutPKCE, olderAlgorithm} {
			if f.allows(app) {
				count, last := f.uses(app)
				events.Declare(count, last)
			}
		}
		for _, bound := range either(!app.MustProve()) {
			events.Declare(accessTokens(app, bound))
			for _, pushed := range either(!app.MustPush()) {
				for _, pkce := range either(app.LegacyWithoutPKCE) {
					events.Declare(signIns(app, pushed, pkce, bound))
				}
			}
		}
	}
}

// either returns the strict form, and the weaker one if it's allowed.
func either(weaker bool) []bool {
	if weaker {
		return []bool{true, false}
	}
	return []bool{true}
}
