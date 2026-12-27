package facts_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

// FuzzVerify tries a text as a line, which nobody signed, and then as the content of one that the line key did sign.
func FuzzVerify(f *testing.F) {
	key := testkit.MadeUp("fuzz")
	const start = `{"audience":"example.com","id":"x","time":1,`
	const credential = `"credential":"{\"id\":\"eA==\",\"publicKey\":\"eA==\"}"`
	for _, seed := range []string{
		"", "{}", "symbolon-line-v4.e30.e30",
		start + `"purpose":"set-account","account":{"id":"1","username":"ada","name":"Ada","email":"ada@example.com","apps":{"notes":["editor"]}}}`,
		start + `"purpose":"set-account","account":{"id":"3","username":"backup","name":"Backup","machine":true,"from":["10.0.0.0/8"],"secrets":[{"hash":"` + strings.Repeat("a1", 32) + `","expires":"2099-01-01T00:00:00Z","servers":["auth.example.com"]}]}}`,
		start + `"purpose":"add-passkey","who":"1","passkey":{"id":"eA==","person":"1",` + credential + `}}`,
		start + `"purpose":"start-over","who":"1","lifts":["b"],"passkey":{"id":"eA==","person":"1",` + credential + `}}`,
		start + `"purpose":"unblock","who":"1","lifts":["b"]}`,
		start + `"purpose":"invite","who":"ada","replace":true}`,
		start + `"purpose":"baseline","baseline":{"accounts":[{"id":"1","username":"ada","name":"Ada","email":"ada@example.com"}],"passkeys":[{"id":"eA==","person":"1",` + credential + `}],"waits":["w"]}}`,
	} {
		f.Add("symbolon-line-v2." + base64.RawURLEncoding.EncodeToString([]byte(seed)) + "." + strings.Repeat("A", base64.RawURLEncoding.EncodedLen(hybrid.SignatureSize)))
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if l, err := facts.Verify(key, "example.com", text); err == nil || errors.Is(err, facts.ErrLater) && !errors.Is(err, facts.ErrLaterUnsigned) {
			t.Fatalf("nobody signed %+v", l)
		}
		version := "symbolon-line-v2"
		if strings.Contains(text, `"from"`) || strings.Contains(text, `"servers"`) {
			version = facts.Restricted
		}
		signature, err := key.Sign(version, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		signed := version + "." + base64.RawURLEncoding.EncodeToString([]byte(text)) + "." + base64.RawURLEncoding.EncodeToString(signature)
		l, err := facts.Verify(key, "example.com", signed)
		if err != nil {
			return
		}
		if l.Audience != "example.com" || l.Text != signed || l.Check() != nil {
			t.Fatalf("got %+v", l)
		}
		again, err := facts.Read(signed)
		if err != nil || again.Content() != l.Content() {
			t.Fatalf("read again: %+v, %v", again, err)
		}
		if _, err := facts.Verify(key, "example.org", signed); !errors.Is(err, facts.ErrAudience) {
			t.Fatalf("for another deployment: %v", err)
		}
		if l.Purpose == facts.Invite {
			return
		}
		one, twice := facts.Set{}, facts.Set{}
		one.Learn([]facts.Line{*l}, nil, facts.State{})
		twice.Learn([]facts.Line{*l, *l}, nil, facts.State{})
		if one.Hash() != twice.Hash() {
			t.Fatal("the same line twice says something else")
		}
		one.State()
	})
}
