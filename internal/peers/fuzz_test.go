package peers

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
)

// FuzzMessage has a proven peer send anything, as a question and as an answer. It lets nobody in, changes no account and brings no
// line that wasn't signed.
func FuzzMessage(f *testing.F) {
	c := testkit.Servers(f, 2)[0]
	s, err := store.Open(f.Context(), c.Database)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = s.Close() })
	if err := s.Trust(f.Context(), c.LineKey, c.RPID); err != nil {
		f.Fatal(err)
	}
	var own []facts.Line
	for _, a := range testkit.Accounts() {
		own = append(own, testkit.Sign(f, facts.Line{Purpose: facts.SetAccount, Account: &a}))
	}
	passkey := testkit.FakePasskey("1", "x")
	own = append(own, testkit.Sign(f, facts.Line{Purpose: facts.AddPasskey, Who: "1", Passkey: &passkey}))
	if err := s.Learn(f.Context(), own, nil); err != nil {
		f.Fatal(err)
	}
	_, before, _, err := s.Facts(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	p := New(c, s, &telemetry.Recorder{})
	from := p.links[0]
	p.config.Beta = config.Beta{DeviceHeader: "X-Device", DeviceJoin: true}

	block := `{"kind":"block","account":"2","id":"` + testkit.BlockID("x") + `"}`
	session := `{"id":"s","person":"1","passkey":"0123456789abcdef","agent":"Firefox on Linux","apps":["notes"],"created":1,"used":1,"certificate":"` + strings.Repeat("a1", 16) + `","joined":"b2"}`
	// Two words of its own in place of the marks. Each is as long as two marks are together.
	words := strings.NewReplacer(strings.Repeat("a1", 16), strings.Repeat("word", 16), "b2", strings.Repeat("text", 16)).Replace(session)
	for _, seed := range []string{
		`{}`, `{"hash":"x"}`, `{"told":true,"refusals":[` + block + `]}`, `{"told":true,"refusals":[{"kind":"passkey","account":"2","id":"x"}]}`,
		`{"told":true,"lines":["symbolon-line-v2.e30.e30"],"later":["symbolon-line-v4.e30.e30"]}`,
		`{"end":["s"],"sessions":[` + session + `],"wait":"` + testkit.BlockID("w") + `"}`,
		`{"sessions":[` + words + `]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		said, err := decode(raw)
		if err != nil {
			return
		}
		for _, one := range plausible(said.Sessions, before.Accounts, p.config.Beta) {
			if len(one.ID) > maxID || one.Agent != unknownAgent && !slices.Contains(agentNames, one.Agent) || !passkeyHash.MatchString(one.Passkey) ||
				one.Certificate != "" && !mark.MatchString(one.Certificate) || one.Joined != "" && !mark.MatchString(one.Joined) {
				t.Fatalf("a session that can't be: %+v", one)
			}
		}
		answer, err := p.answer(t.Context(), from, said)
		if err != nil {
			t.Fatal(err)
		}
		sent, err := encode(answer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decode(sent); err != nil {
			t.Fatalf("a peer wouldn't take the answer: %v", err)
		}
		known, held, wait, err := s.Facts(t.Context())
		if err != nil || wait != "" || len(known.Lines) != len(own) || len(known.Later) != 0 {
			t.Fatalf("it has %d lines and %d later ones, waits for %q: %v", len(known.Lines), len(known.Later), wait, err)
		}
		if !reflect.DeepEqual(held.Accounts, before.Accounts) {
			t.Fatalf("the accounts changed: %+v", held.Accounts)
		}
		if len(held.Passkeys) > len(before.Passkeys) {
			t.Fatalf("a passkey too many: %+v", held.Passkeys)
		}
	})
}

// FuzzTrail has a proven peer send anything about its trail, as if it had signed that. It stores at most what it may, in plain text, and nothing
// anywhere else.
func FuzzTrail(f *testing.F) {
	c := testkit.Servers(f, 2)[0]
	s, err := store.Open(f.Context(), c.Database)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = s.Close() })
	first, err := (&trail.Entry{Number: 1, ID: "x", Time: time.Now(), Event: "signed_in"}).Text()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(`{"server":"auth2.example.com","has":0,"first":1,"last":1,"keep":86400,"end":"` + trail.End(1, trail.Hash(first)) + `"}` + "\n\n" + first)
	f.Add(`{"has":1,"hash":"` + trail.Hash(first) + `","first":1,"last":9,"end":"9 ` + trail.Hash("") + `","wrong":true}` + "\n")
	f.Add(`{"has":0,"first":9223372036854775807,"last":-1,"keep":-9223372036854775808,"end":"0 "}` + "\n\n{}\n" + `{"number":3}`)
	f.Fuzz(func(t *testing.T, raw string) {
		m, err := trail.ReadMessage(raw)
		if err != nil {
			return
		}
		number, _, err := s.Followed(t.Context(), "auth2.example.com")
		if err != nil {
			t.Fatal(err)
		}
		m.Has = number // or most are for another place
		if _, _, _, err := s.Follow(t.Context(), "auth2.example.com", m, 10000, time.Hour, time.Minute); err != nil {
			t.Fatal(err)
		}
		size := 0
		if _, _, err := s.Trail(t.Context(), "auth2.example.com", func(text string) error {
			if size += len(text); strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("it stores %q", text)
			}
			return nil
		}); err != nil || size > 10000 {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if own, err := s.TrailSize(t.Context()); err != nil || own != 0 {
			t.Fatalf("%d entries in its own trail: %v", own, err)
		}
	})
}
