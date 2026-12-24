package passkey

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/testkit"
)

const browser = "browser"

func setup(t *testing.T) *Service {
	t.Helper()
	c, _, _ := testkit.Configs(t)
	s, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	testkit.Seed(t, func(a accounts.Account, line string) error {
		return s.SetAccount(t.Context(), a, store.Line{ID: line, Created: time.Now().Add(-time.Hour).UnixMilli()})
	})
	service, err := New(c, s, &telemetry.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func register(t *testing.T, s *Service, person string) *testkit.Passkey {
	t.Helper()
	p := testkit.NewPasskey()
	prompt, err := s.Register(t.Context(), browser, person, store.Permit{Line: store.Line{ID: person, Created: time.Now().UnixMilli()}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Add(t.Context(), browser, store.Permit{Line: store.Line{ID: person, Created: time.Now().UnixMilli()}}, prompt.ID, "key", p.Register(t, testkit.Portal, prompt.Options))
	if err != nil || got != person {
		t.Fatalf("registered for %q: %v", got, err)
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

func TestAddNeedsItsPermit(t *testing.T) {
	s := setup(t)
	p := testkit.NewPasskey()
	prompt, err := s.Register(t.Context(), browser, "1", store.Permit{Line: store.Line{ID: "line", Created: time.Now().UnixMilli()}})
	if err != nil {
		t.Fatal(err)
	}
	answer := p.Register(t, testkit.Portal, prompt.Options)
	if _, err := s.Add(t.Context(), browser, store.Permit{Line: store.Line{ID: "other"}}, prompt.ID, "key", answer); !errors.Is(err, ErrRefused) {
		t.Errorf("got %v, want %v", err, ErrRefused)
	}
}
