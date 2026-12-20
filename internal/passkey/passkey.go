// Package passkey runs the WebAuthn ceremonies: signing in with a passkey, and registering one.
package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

// ErrRefused is returned for any answer that isn't a valid use of a known passkey.
var ErrRefused = errors.New("passkey refused")

const (
	registering = "register "
	// maxKey fits every algorithm in use, ML-DSA-65 included. A huge RSA key would make each check cost seconds.
	maxKey = 2500
)

// Service runs ceremonies for one RP ID.
type Service struct {
	webauthn *webauthn.WebAuthn
	store    *store.Store
	people   *config.People
}

// New accepts passkeys used on the server's own pages only.
func New(c *config.Config, s *store.Store) (*Service, error) {
	origins := []string{c.Issuer}
	if c.Portal != nil {
		origins = append(origins, c.Portal.URL)
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:                  c.RPID,
		RPDisplayName:         c.Brand.Name,
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
	return &Service{w, s, c.People}, err
}

// Prompt is what the browser needs to ask for a passkey.
type Prompt struct {
	ID      string `json:"id"`
	Options any    `json:"options"`
}

// Ask prompts for any passkey, to allow purpose. person is who is signed in, or empty.
func (s *Service) Ask(ctx context.Context, browser, person, purpose string) (*Prompt, error) {
	options, session, err := s.webauthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	return s.prompt(ctx, browser, store.Ceremony{Purpose: purpose, Person: person}, options.Response, session)
}

// Check verifies the answer to a prompt for purpose, and returns who gave it and with which passkey.
func (s *Service) Check(ctx context.Context, browser, purpose, id string, answer []byte) (*config.Person, []byte, error) {
	_, session, err := s.take(ctx, browser, purpose, id)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return nil, nil, refused(err)
	}
	found, credential, err := s.webauthn.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		return s.user(ctx, string(handle))
	}, *session, parsed)
	if err != nil {
		return nil, nil, refused(err)
	}
	return found.(*user).Person, credential.ID, nil
}

// Register prompts for a new passkey for person, allowed by a portal session or a recovery line.
func (s *Service) Register(ctx context.Context, browser, person string, by store.Permit) (*Prompt, error) {
	u, err := s.user(ctx, person)
	if err != nil {
		return nil, err
	}
	// The device keeps what it creates, so find out now what would be refused then.
	blocked, err := s.store.Blocked(ctx)
	switch {
	case err != nil:
		return nil, err
	case slices.Contains(blocked, person):
		return nil, store.ErrBlocked
	case len(u.credentials) >= store.MaxPasskeys:
		return nil, store.ErrTooMany
	}
	options, session, err := s.webauthn.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.credentials).CredentialDescriptors()))
	if err != nil {
		return nil, err
	}
	return s.prompt(ctx, browser, store.Ceremony{Purpose: registering + by.String(), Person: person}, options.Response, session)
}

// Add verifies the answer to Register and stores the passkey under name. It needs the same permit, still valid.
func (s *Service) Add(ctx context.Context, browser string, by store.Permit, id, name string, answer []byte) (person string, err error) {
	ceremony, session, err := s.take(ctx, browser, registering+by.String(), id)
	if err != nil {
		return "", err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return "", refused(err)
	}
	u, err := s.user(ctx, ceremony.Person)
	if err != nil {
		return "", err
	}
	credential, err := s.webauthn.CreateCredential(u, *session, parsed)
	if err != nil {
		return "", refused(err)
	}
	if len(credential.PublicKey) > maxKey {
		return "", refused(errors.New("public key is too long"))
	}
	// Keep only what later checks use.
	raw, err := json.Marshal(webauthn.Credential{
		ID:            credential.ID,
		PublicKey:     credential.PublicKey,
		Transport:     knownTransports(credential.Transport),
		Flags:         credential.Flags,
		Authenticator: webauthn.Authenticator{AAGUID: credential.Authenticator.AAGUID},
	})
	if err != nil {
		return "", err
	}
	return u.ID, s.store.AddPasskey(ctx, store.Passkey{
		ID: credential.ID, Person: u.ID, Name: name, Credential: string(raw),
	}, by)
}

// knownTransports drops what the browser made up, since it goes into every snapshot.
func knownTransports(sent []protocol.AuthenticatorTransport) []protocol.AuthenticatorTransport {
	var known []protocol.AuthenticatorTransport
	for _, t := range []protocol.AuthenticatorTransport{protocol.Internal, protocol.Hybrid, protocol.USB, protocol.NFC, protocol.BLE, protocol.SmartCard} {
		if slices.Contains(sent, t) {
			known = append(known, t)
		}
	}
	return known
}

func (s *Service) prompt(ctx context.Context, browser string, c store.Ceremony, options any, session *webauthn.SessionData) (*Prompt, error) {
	raw, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	c.Data = string(raw)
	id, err := s.store.CreateCeremony(ctx, browser, c)
	return &Prompt{id, options}, err
}

func (s *Service) take(ctx context.Context, browser, purpose, id string) (store.Ceremony, *webauthn.SessionData, error) {
	c, err := s.store.TakeCeremony(ctx, browser, id)
	if err != nil {
		return c, nil, refused(err)
	}
	if c.Purpose != purpose {
		return c, nil, refused(errors.New("prompt was for another purpose"))
	}
	var session webauthn.SessionData
	return c, &session, json.Unmarshal([]byte(c.Data), &session)
}

func refused(err error) error {
	var detail *protocol.Error
	if errors.As(err, &detail) && detail.DevInfo != "" {
		return fmt.Errorf("%w: %w (%s)", ErrRefused, err, detail.DevInfo)
	}
	return fmt.Errorf("%w: %w", ErrRefused, err)
}

// user is a person with their passkeys, as the library wants them.
type user struct {
	*config.Person
	credentials []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.ID) }
func (u *user) WebAuthnName() string                       { return u.Email }
func (u *user) WebAuthnDisplayName() string                { return u.Name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func (s *Service) user(ctx context.Context, id string) (*user, error) {
	person := s.people.ByID(id)
	if person == nil {
		return nil, store.ErrNotFound
	}
	passkeys, err := s.store.Passkeys(ctx, id)
	if err != nil {
		return nil, err
	}
	u := &user{Person: person, credentials: make([]webauthn.Credential, len(passkeys))}
	for i, p := range passkeys {
		if err := json.Unmarshal([]byte(p.Credential), &u.credentials[i]); err != nil {
			return nil, err
		}
	}
	return u, nil
}
