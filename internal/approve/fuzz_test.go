package approve

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

// FuzzCheckHeader tries a text as a header, which nobody signed, and then as what the line key did sign. NOW in it is the time.
func FuzzCheckHeader(f *testing.F) {
	key := testkit.MadeUp("fuzz")
	for _, seed := range []string{
		"", ".", `{}`, `null`,
		`{"portal":"` + testkit.Portal + `","time":NOW,"body":"x"}`, `{"portal":"` + testkit.Portal2 + `","time":NOW,"body":"x"}`,
		`{"portal":"` + testkit.Portal + `","time":1,"body":"x"}`, `{"portal":"` + testkit.Portal + `","time":-9223372036854775808}`,
	} {
		now := strings.ReplaceAll(seed, "NOW", fmt.Sprint(time.Now().UnixMilli()))
		f.Add(encoding.EncodeToString([]byte(now)) + "." + strings.Repeat("A", encoding.EncodedLen(hybrid.SignatureSize)))
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if body, _, err := CheckHeader(key, testkit.Portal, text); err == nil {
			t.Fatalf("nobody signed %q", body)
		}
		payload := []byte(strings.ReplaceAll(text, "NOW", fmt.Sprint(time.Now().UnixMilli())))
		signature, err := key.Sign(purpose, payload)
		if err != nil {
			t.Fatal(err)
		}
		header := encoding.EncodeToString(payload) + "." + encoding.EncodeToString(signature)
		body, _, err := CheckHeader(key, testkit.Portal, header)
		if err != nil {
			return
		}
		var said proof
		if json.Unmarshal(payload, &said) != nil || said.Portal != testkit.Portal || said.Body != body || time.Since(time.UnixMilli(said.Time)).Abs() > 2*time.Minute {
			t.Fatalf("got %q for %s", body, payload)
		}
		if _, _, err := CheckHeader(key, testkit.Portal2, header); err == nil {
			t.Fatal("it counts at another portal too")
		}
	})
}

// FuzzRequest reads a request that someone carried here, as it is and as the content of one. Whatever is in it, what's shown stays
// between its quotes.
func FuzzRequest(f *testing.F) {
	now := time.UnixMilli(1_000_000_000_000)
	const start = `{"name":"a","rpId":"example.com","now":1000000000000,"pending":[{"by":"1","line":`
	for _, seed := range []string{
		"", requestPrefix, `{"pending":[{}]}`,
		start + `{"purpose":"set-account","account":{"id":"2","username":"ben","name":"Ben","email":"ben@example.com","admin":true,"apps":{"notes":["reader"]},"attributes":{"team":"\u001b[2J\u202e"}}}}]}`,
		start + `{"purpose":"set-account","account":{"id":"3","username":"backup","name":"Backup","machine":true,"secrets":[{"hash":"` + strings.Repeat("a1", 32) + `","expires":"2099-01-01T00:00:00Z"}]}}}]}`,
		start + `{"purpose":"add-passkey","who":"2","passkey":{"id":"eA==","person":"2","name":"x  y","credential":"{\"id\":\"eA==\",\"publicKey\":\"eA==\"}","created":1}}}]}`,
		start + `{"purpose":"start-over","who":"2","passkey":{"id":"eA==","person":"2","credential":"{\"id\":\"eA==\",\"publicKey\":\"eA==\"}"}}}],"refusals":[{"kind":"block","account":"2","id":"` + testkit.BlockID("x") + `"}],"blocks":[{"kind":"block","account":"2","id":"` + testkit.BlockID("x") + `","at":1}]}`,
		start + `{"purpose":"unblock","who":"2"}}],"refusals":[{"kind":"block","account":"2","id":"` + testkit.BlockID("x") + `"}]}`,
		start + `{"purpose":"remove-account","who":"2"}}],"lines":["symbolon-line-v3.e30.e30","x"]}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, request := range []string{text, requestPrefix + encoding.EncodeToString([]byte(text))} {
			held, err := ReadRequest(request)
			if err != nil {
				continue
			}
			w, err := Merge(testkit.LineKey().Public(), []*Held{held}, now)
			if err != nil {
				continue
			}
			w.Alone = true
			changes, problems := w.Changes()
			for _, c := range changes {
				problems = append(problems, c.Title, c.Text)
			}
			for _, shown := range append(problems, w.Problems...) {
				if i := strings.IndexFunc(shown, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }); i >= 0 {
					t.Fatalf("this could look like something else: %q", shown)
				}
			}
			for _, c := range changes {
				if err := c.line.Check(); err != nil {
					t.Fatalf("shown, but can't be signed: %v", err)
				}
			}
		}
	})
}
