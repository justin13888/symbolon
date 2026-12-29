package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

// metric returns a series' value as text, or nothing if it isn't there.
func (s *Server) metric(t *testing.T, name string, labels ...string) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	_, after, _ := strings.Cut(w.Body.String(), "\n"+telemetry.Series(name, labels...)+" ")
	value, _, _ := strings.Cut(after, "\n")
	return value
}

func TestUseIsCounted(t *testing.T) {
	s, b, session := signedIn(t)
	want := func(value, name string, labels ...string) {
		t.Helper()
		if got := s.metric(t, name, labels...); got != value {
			t.Errorf("%s: got %q, want %s", telemetry.Series(name, labels...), got, value)
		}
	}
	strict := []string{"app", "ledger", "id_token_alg", "EdDSA", "pushed", "yes", "pkce", "yes", "bound", "yes"}
	want("0", "symbolon_sign_ins_total", strict...)
	want("0", "symbolon_fallback_uses_total", "app", "notes", "fallback", "legacy_without_par")

	_, got := s.redeem(t, []string{prove(t, key(), "POST", "/oauth/token")}, s.ledger(t, b, session))
	want("1", "symbolon_sign_ins_total", strict...)
	want("1", "symbolon_dpop_proofs_total", "app", "ledger", "alg", "EdDSA")
	want("2", "symbolon_app_authentications_total", "app", "ledger", "method", "key", "alg", "EdDSA") // pushing, and redeeming
	s.call(t, "/oauth/token", []string{prove(t, key(), "POST", "/oauth/token")}, append(asLedger(t), "grant_type", "refresh_token", "refresh_token", got["refresh_token"].(string))...)
	want("1", "symbolon_sign_ins_total", strict...)
	want("2", "symbolon_id_tokens_total", "app", "ledger", "alg", "EdDSA")
	want("2", "symbolon_access_tokens_total", "app", "ledger", "bound", "yes")
	want("", "symbolon_access_tokens_total", "app", "ledger", "bound", "no")
	want("", "symbolon_fallback_uses_total", "app", "ledger", "fallback", "legacy_without_dpop")

	s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	want("1", "symbolon_sign_ins_total", "app", "notes", "id_token_alg", "RS256", "pushed", "no", "pkce", "yes", "bound", "no")
	for _, fallback := range []string{"secret_sha256", "legacy_without_par", "legacy_without_dpop", "id_token_algorithm"} {
		want("1", "symbolon_fallback_uses_total", "app", "notes", "fallback", fallback)
		if last := s.metric(t, "symbolon_fallback_used_timestamp_seconds", "app", "notes", "fallback", fallback); last == "" || last == "0" {
			t.Errorf("%s was last used at %q", fallback, last)
		}
	}
	// An app that may do without a proof, but sends one, doesn't use the fallback.
	s.call(t, "/oauth/token", []string{prove(t, key(), "POST", "/oauth/token")}, "client_id", "notes", "client_secret", testkit.Secret,
		"grant_type", "authorization_code", "code", b.open(b.begin(), session), "redirect_uri", callback, "code_verifier", verifier)
	want("1", "symbolon_fallback_uses_total", "app", "notes", "fallback", "legacy_without_dpop")

	want("1", "symbolon_passkeys", "alg", "ES256")
	want("1", "symbolon_passkey_uses_total", "alg", "ES256")
	want("0", "symbolon_passkey_uses_total", "alg", "other")
}

func TestRefusalsAreCounted(t *testing.T) {
	s, b, session := signedIn(t)
	proof := prove(t, key(), "POST", "/oauth/token")
	s.redeem(t, []string{proof}, s.ledger(t, b, session))
	s.redeem(t, []string{proof}, s.ledger(t, b, session))
	s.redeem(t, nil, s.ledger(t, b, session))
	s.redeem(t, nil, "x", "client_assertion", asLedger(t, "aud", "https://evil.example.com")[5])
	b.get(authorize("client_id", "ledger", "redirect_uri", ledgerCallback))
	b.get(authorize("redirect_uri", "https://evil.example.com/"))
	s.person(t, "DPoP", "x")
	// Nothing that anyone sends becomes a label.
	const evil = "\"} 1\nevil"
	s.call(t, "/oauth/token", nil, "client_id", evil, "client_secret", evil, "grant_type", evil)
	s.call(t, "/oauth/token", nil, "client_id", "notes", "client_secret", testkit.Secret, "grant_type", evil)
	b.get(authorize("client_id", "evil"))

	for _, tt := range [][2]string{
		{"ledger", "proof_replayed"},
		{"ledger", "proof_missing"},
		{"ledger", "assertion_claims"},
		{"ledger", "not_pushed"},
		{"notes", "invalid_request"},
		{"notes", "other"},
		{"", "invalid_request"},
		{"", "token_ended"},
	} {
		if got := s.metric(t, "symbolon_app_refusals_total", "app", tt[0], "reason", tt[1]); got == "" || got == "0" {
			t.Errorf("%v: got %q", tt, got)
		}
	}
	w := httptest.NewRecorder()
	s.Internal.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "evil") {
		t.Error("a request chose a label")
	}
}

// What an app did wrong counts as invalid_request, also if the error it gets has another name. What failed here never does.
func TestRefusalsSayWhoseFaultItIs(t *testing.T) {
	s := start(t)
	want := func(app, wrong, other string) {
		t.Helper()
		for reason, count := range map[string]string{"invalid_request": wrong, "other": other} {
			if got := s.metric(t, "symbolon_app_refusals_total", "app", app, "reason", reason); got != count {
				t.Errorf("%s, %s: got %q, want %s", app, reason, got, count)
			}
		}
	}
	_, got := s.call(t, "/oauth/par", nil, append(request("response_type", "code id_token"), asLedger(t)...)...)
	if got["error"] != "unauthorized_client" {
		t.Errorf("a wrong response_type: %v", got)
	}
	want("ledger", "1", "0")
	_, got = s.call(t, "/oauth/par", nil, append(request("id_token_hint", "x"), asLedger(t)...)...)
	if got["error"] != "login_required" {
		t.Errorf("a wrong id_token_hint: %v", got)
	}
	want("ledger", "2", "0")

	s.write(t, "CREATE TRIGGER no BEFORE INSERT ON requests BEGIN SELECT raise(ABORT, 'no'); END")
	if _, next, body := newBrowser(t, s.Server).get(authorize()); next == nil || next.Query().Get("error") != "server_error" {
		t.Errorf("a sign-in that can't be stored: to %v: %s", next, body)
	}
	want("notes", "0", "1")
}

// What someone sends instead of a grant's name goes into an answer and the log, so it's short and can't start a line of its own.
func TestUnknownGrantIsCut(t *testing.T) {
	s := start(t)
	out := logged(t)
	status, got := s.call(t, "/oauth/token", nil, "client_id", "notes", "client_secret", testkit.Secret, "grant_type", "evil\n\""+strings.Repeat("x", 5000))
	if want := `"evil\n\"` + strings.Repeat("x", 34) + `" is not supported`; status != 400 || got["error"] != "unsupported_grant_type" || got["error_description"] != want {
		t.Errorf("got %d %v, want %s", status, got, want)
	}
	if log := out.String(); !strings.Contains(log, "unsupported_grant_type") || strings.Contains(log, "evil\n") || strings.Contains(log, strings.Repeat("x", 35)) {
		t.Errorf("the log says %s", log)
	}
}

// Signatures that resist quantum computers take 3 to 5 kB, and so do some keys. Nothing here may stand in the way of one.
func TestLongSignaturesFit(t *testing.T) {
	s, b, session := signedIn(t)
	long := strings.Repeat("x", 5000)
	mine := key()
	_, got := s.redeem(t, []string{prove(t, mine, "POST", "/oauth/token", "x", long)}, s.ledger(t, b, session), "client_assertion", asLedger(t, "x", long)[5])
	access, _ := got["access_token"].(string)
	if status, _, _ := s.person(t, "DPoP", access, prove(t, mine, "GET", "/userinfo", "ath", ath(access), "x", long)); status != 200 {
		t.Errorf("userinfo: %d, %v", status, got)
	}
	// The one long thing that goes through the browser's address.
	hint := sign(t, jose.EdDSA, s.config.SigningKey(jose.EdDSA).Signer, nil, fields{"iss": testkit.Issuer, "sub": "1", "aud": "notes", "azp": "notes", "exp": 1, "x": long})
	b.open(b.enter(s.push(t, nil, "id_token_hint", hint)), session)
	if _, next, body := b.get(testkit.Issuer + "/end_session?id_token_hint=" + hint); next == nil {
		t.Errorf("signing out: %s", body)
	}
}

func TestPasskeyAlgorithms(t *testing.T) {
	s, _, _ := signedIn(t)
	_, state, _, err := s.store.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state.Passkeys[0].Credential = "{}"
	if got := passkey.Count(state.Passkeys); got["other"] != 1 || len(got) != len(passkey.Algorithms) {
		t.Errorf("got %v", got)
	}
}
