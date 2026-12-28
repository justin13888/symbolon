package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// readLogout checks a token's signature, with the key and algorithm that the app's ID tokens have.
func readLogout(t *testing.T, c *config.Config, app, token string) (jose.Header, fields) {
	t.Helper()
	algorithm := c.App(app).Algorithm()
	parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{algorithm})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parsed.Verify(c.SigningKey(algorithm).Public())
	if err != nil {
		t.Fatal(err)
	}
	var claims fields
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return parsed.Signatures[0].Header, claims
}

// sidOf returns the claim in an ID token.
func sidOf(t *testing.T, c *config.Config, app, token string) string {
	t.Helper()
	_, claims := readLogout(t, c, app, token)
	sid, _ := claims["sid"].(string)
	if len(sid) != 32 {
		t.Fatalf("sid %q in %v", sid, claims)
	}
	return sid
}

// An app's own log has only the sid. It leads to the sign-in and the passkey, and two apps can't compare theirs.
func TestSidLeadsToTheSignIn(t *testing.T) {
	out := logged(t)
	s, b, session := signedIn(t)
	first := s.token(t, testkit.Secret, "code", b.open(b.begin(), session))
	sid := sidOf(t, s.config, "notes", first.ID)
	again := s.token(t, testkit.Secret, "grant_type", "refresh_token", "refresh_token", first.Refresh)
	if got := sidOf(t, s.config, "notes", again.ID); got != sid {
		t.Errorf("a renewal changed it from %s to %s", sid, got)
	}
	if got := sidOf(t, s.config, "notes", s.token(t, testkit.Secret, "code", b.open(b.begin(), session)).ID); got != sid {
		t.Errorf("another visit changed it from %s to %s", sid, got)
	}
	device := "http://127.0.0.1:1/"
	_, answer := postForm(t, s.Server, "/oauth/token", nil, "client_id", "phone", "grant_type", "authorization_code",
		"code", b.open(b.begin("client_id", "phone", "redirect_uri", device), session), "redirect_uri", device, "code_verifier", verifier)
	other := sidOf(t, s.config, "phone", answer["id_token"].(string))
	if other == sid || strings.Contains(first.ID+out.String(), "sid\":\""+session) || sid == session {
		t.Errorf("two apps got %s and %s for session %s", sid, other, session)
	}

	if err := s.store.EndSession(t.Context(), "1", session); err != nil { // the log is all that's left
		t.Fatal(err)
	}
	keys, err := s.store.Passkeys(t.Context(), "1")
	if err != nil || len(keys) != 1 {
		t.Fatalf("%d passkeys, %v", len(keys), err)
	}
	for app, sid := range map[string]string{"notes": sid, "phone": other} {
		found := 0
		for line := range strings.Lines(out.String()) {
			var said fields
			if json.Unmarshal([]byte(line), &said) != nil || said["sid"] != sid {
				continue
			}
			found++
			if said["event"] != "app_opened" || said["app"] != app || said["person"] != "1" || said["session"] != session || said["passkey"] != store.PasskeyHash(keys[0].ID) {
				t.Errorf("%s leads to %v", sid, said)
			}
		}
		if found == 0 {
			t.Errorf("nothing says what %s is", sid)
		}
	}
}
