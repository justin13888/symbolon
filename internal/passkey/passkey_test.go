package passkey

import (
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

const browser = "browser"

func setup(t *testing.T) *Service {
	t.Helper()
	c := testkit.Servers(t, 1)[0]
	s, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := errors.Join(s.Trust(t.Context(), c.LineKey, c.RPID), s.Learn(t.Context(), testkit.Seed(t), nil)); err != nil {
		t.Fatal(err)
	}
	service, err := New(c, s, &telemetry.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// permit makes a link.
func permit(t *testing.T, s *Service, person string) store.Permit {
	t.Helper()
	secret := rand.Text()
	if err := s.store.NewInvite(t.Context(), person, false, secret, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	return store.Permit{Invite: secret}
}

func register(t *testing.T, s *Service, person string) *testkit.Passkey {
	t.Helper()
	p, by := testkit.NewPasskey(), permit(t, s, person)
	prompt, err := s.Register(t.Context(), browser, person, by, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Add(t.Context(), browser, by, prompt.ID, "key", p.Register(t, testkit.Portal, prompt.Options))
	if err != nil || got != person {
		t.Fatalf("registered for %q: %v", got, err)
	}
	pending, err := s.store.Pending(t.Context())
	if err != nil || len(pending) != 1 {
		t.Fatalf("%d wait, %v", len(pending), err)
	}
	if _, err := s.store.Enter(t.Context(), testkit.Sign(t, pending[0].Line)); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name            string
		origin, purpose string
		browser         string
		change          func(*testkit.Passkey)
		ok              bool
	}{
		{"on the sign-in page", testkit.Issuer, "a", browser, nil, true},
		{"on the portal", testkit.Portal, "a", browser, nil, true},
		{"on another site", "https://evil.example.com", "a", browser, nil, false},
		{"for another purpose", testkit.Issuer, "b", browser, nil, false},
		{"in another browser", testkit.Issuer, "a", "other", nil, false},
		{"without verifying the user", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserNotVerified = true }, false},
		{"on a page that isn't embedded", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"crossOrigin": false} }, true},
		{"embedded in another site", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Page = map[string]any{"crossOrigin": true} }, false},
		{"embedded in a site it names", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			p.Page = map[string]any{"crossOrigin": true, "topOrigin": "https://evil.example.com"}
		}, false},
		{"embedded in the portal", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			p.Page = map[string]any{"crossOrigin": true, "topOrigin": testkit.Portal}
		}, false},
		{"claiming another person", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("2") }, false},
		{"claiming a machine", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("3") }, false},
		{"claiming nobody", testkit.Issuer, "a", browser, func(p *testkit.Passkey) { p.Options.UserHandle = []byte("9") }, false},
		{"not registered", testkit.Issuer, "a", browser, func(p *testkit.Passkey) {
			*p = *testkit.NewPasskey()
			p.Options.UserHandle = []byte("1")
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := setup(t)
			p := register(t, s, "1")
			register(t, s, "2")
			if tt.change != nil {
				tt.change(p)
			}
			prompt, err := s.Ask(t.Context(), browser, "", "a")
			if err != nil {
				t.Fatal(err)
			}
			answer := p.Answer(t, tt.origin, prompt.Options)
			person, _, err := s.Check(t.Context(), tt.browser, tt.purpose, prompt.ID, answer)
			if tt.ok {
				if err != nil || person.ID != "1" {
					t.Fatalf("got %+v, %v", person, err)
				}
				if _, _, err = s.Check(t.Context(), tt.browser, tt.purpose, prompt.ID, answer); err == nil {
					t.Error("the same answer worked twice")
				}
			}
			if !errors.Is(err, ErrRefused) {
				t.Errorf("got %v, want %v", err, ErrRefused)
			}
		})
	}
}

func TestOnlyKnownTransportsAreKept(t *testing.T) {
	got := knownTransports([]protocol.AuthenticatorTransport{"usb", "made-up", "internal", "usb"})
	if want := []protocol.AuthenticatorTransport{"internal", "usb"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The device keeps what it creates, so it isn't asked to make what would be refused.
func TestNoPromptForWhoIsBlocked(t *testing.T) {
	s := setup(t)
	by := permit(t, s, "1")
	if err := s.store.Block(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(t.Context(), browser, "1", by, false); !errors.Is(err, store.ErrBlocked) {
		t.Errorf("got %v", err)
	}
}

func TestAddNeedsItsPermit(t *testing.T) {
	s := setup(t)
	p := testkit.NewPasskey()
	prompt, err := s.Register(t.Context(), browser, "1", permit(t, s, "1"), false)
	if err != nil {
		t.Fatal(err)
	}
	answer := p.Register(t, testkit.Portal, prompt.Options)
	if _, err := s.Add(t.Context(), browser, permit(t, s, "1"), prompt.ID, "key", answer); !errors.Is(err, ErrRefused) {
		t.Errorf("got %v, want %v", err, ErrRefused)
	}
}
