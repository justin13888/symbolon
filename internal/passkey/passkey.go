// Package passkey runs the WebAuthn ceremonies: signing in with a passkey, and registering one.
package passkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// ErrRefused is returned for any answer that isn't a valid use of a known passkey.
var ErrRefused = errors.New("passkey refused")

const (
	// registering starts the purpose of every prompt for a new passkey.
	registering = "register "
	// maxKey fits every key that devices make: RSA with 4096 bits takes about 520 bytes. A huge RSA key would make each check cost seconds.
	maxKey = 2500
)

// Service runs ceremonies for one RP ID.
type Service struct {
	webauthn *webauthn.WebAuthn
	store    *store.Store
	events   *telemetry.Recorder
}

// New accepts passkeys used on the server's own pages only.
func New(c *config.Config, s *store.Store, events *telemetry.Recorder) (*Service, error) {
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
	for _, algorithm := range Algorithms {
		events.Declare(uses(algorithm))
	}
	return &Service{w, s, events}, err
}

// Question is what the browser needs to ask for a passkey.
type Question struct {
	ID      string                                     `json:"id"`
	Options protocol.PublicKeyCredentialRequestOptions `json:"options"`
}

// Creation is what the browser needs to make a passkey.
type Creation struct {
	ID      string                                      `json:"id"`
	Options protocol.PublicKeyCredentialCreationOptions `json:"options"`
}

// Ask prompts for any passkey, to allow purpose. person is who is signed in, or empty.
func (s *Service) Ask(ctx context.Context, browser, person, purpose string) (*Question, error) {
	options, session, err := s.webauthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	id, err := s.remember(ctx, browser, store.Ceremony{Purpose: purpose, Person: person}, session)
	if err == nil {
		kind, _, _ := strings.Cut(purpose, " ")
		s.events.Trace(ctx, telemetry.PasskeyAsked, "purpose", kind)
	}
	return &Question{id, options.Response}, err
}

// Check verifies the answer to a prompt for purpose, and returns who gave it and with which passkey. Either way, it notes what's known for the
// trail.
func (s *Service) Check(ctx context.Context, browser, purpose, id string, answer []byte) (*accounts.Account, []byte, error) {
	_, session, err := s.take(ctx, browser, purpose, id)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return nil, nil, refused(ctx, unreadable, err)
	}
	telemetry.Note(ctx, "passkey", store.PasskeyHash(parsed.RawID))
	why := unknownPasskey
	found, credential, err := s.webauthn.ValidatePasskeyLogin(func(id, handle []byte) (webauthn.User, error) {
		u, err := s.user(ctx, string(handle))
		if err == nil && slices.ContainsFunc(u.credentials, func(c webauthn.Credential) bool { return bytes.Equal(c.ID, id) }) {
			why = wrongAnswer
			telemetry.Note(ctx, "person", u.ID)
		}
		return u, err
	}, *session, parsed)
	if err != nil {
		return nil, nil, refused(ctx, why, err)
	}
	flags := parsed.Response.AuthenticatorData.Flags
	telemetry.Note(ctx, "synced", flags.HasBackupEligible(), "verified", flags.HasUserVerified())
	s.events.Use(uses(algorithm(credential.PublicKey)))
	return found.(*user).Account, credential.ID, nil
}

// Register prompts for a new passkey for person, allowed by one they have or a link.
func (s *Service) Register(ctx context.Context, browser, person string, by store.Permit, startOver bool) (*Creation, error) {
	u, err := s.user(ctx, person)
	if err != nil {
		return nil, err
	}
	// The device keeps what it creates, so find out now what would be refused then.
	if err := s.store.CanAdd(ctx, person, startOver); err != nil {
		return nil, err
	}
	// No exclusions: macOS hides Apple Passwords when the list holds another manager's passkey. The store refuses a
	// passkey it already has instead, after the device has made it.
	options, session, err := s.webauthn.BeginRegistration(u, webauthn.WithCredentialParameters(offered()))
	if err != nil {
		return nil, err
	}
	id, err := s.remember(ctx, browser, store.Ceremony{Purpose: registering + by.String(), Person: person}, session)
	return &Creation{id, options.Response}, err
}

// Add verifies the answer to Register, and has the passkey wait for approval under name. It needs the same permit, still valid.
func (s *Service) Add(ctx context.Context, browser string, by store.Permit, id, name string, answer []byte) (person string, err error) {
	ceremony, session, err := s.take(ctx, browser, registering+by.String(), id)
	if err != nil {
		return "", err
	}
	if by.Invite != "" {
		telemetry.Note(ctx, "person", ceremony.Person, "purpose", facts.Invite)
	}
	parsed, err := withoutAttestation(answer)
	if err != nil {
		return "", refused(ctx, unreadable, err)
	}
	u, err := s.user(ctx, ceremony.Person)
	if err != nil {
		return "", err
	}
	credential, err := s.webauthn.CreateCredential(u, *session, parsed)
	if err != nil {
		return "", refused(ctx, wrongAnswer, err)
	}
	if len(credential.PublicKey) > maxKey {
		return "", refused(ctx, wrongAnswer, errors.New("public key is too long"))
	}
	telemetry.Note(ctx, "target", store.PasskeyHash(credential.ID))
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
	return u.ID, s.store.SuggestPasskey(ctx, facts.Passkey{
		ID: credential.ID, Person: u.ID, Name: name, Credential: string(raw),
	}, by)
}

// withoutAttestation parses the answer to Register as if the device had sent no attestation. Nobody asked for one, but some
// send it anyway, and the library would read it, in seven formats with certificates of their own.
func withoutAttestation(answer []byte) (*protocol.ParsedCredentialCreationData, error) {
	var sent protocol.CredentialCreationResponse
	if err := json.Unmarshal(answer, &sent); err != nil {
		return nil, err
	}
	var kept struct {
		AuthData []byte `cbor:"authData"`
	}
	if err := webauthncbor.Unmarshal(sent.AttestationResponse.AttestationObject, &kept); err != nil {
		return nil, err
	}
	object, err := webauthncbor.Marshal(map[string]any{"fmt": protocol.AttestationFormatNone, "attStmt": struct{}{}, "authData": kept.AuthData})
	if err != nil {
		return nil, err
	}
	sent.AttestationResponse.AttestationObject = object
	return sent.Parse()
}

// knownTransports drops what the browser made up, since every server keeps it.
func knownTransports(sent []protocol.AuthenticatorTransport) []protocol.AuthenticatorTransport {
	var known []protocol.AuthenticatorTransport
	for _, t := range []protocol.AuthenticatorTransport{protocol.Internal, protocol.Hybrid, protocol.USB, protocol.NFC, protocol.BLE, protocol.SmartCard} {
		if slices.Contains(sent, t) {
			known = append(known, t)
		}
	}
	return known
}

// remember stores what's needed to check the answer, and returns the prompt's ID.
func (s *Service) remember(ctx context.Context, browser string, c store.Ceremony, session *webauthn.SessionData) (string, error) {
	raw, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	c.Data = string(raw)
	return s.store.CreateCeremony(ctx, browser, c)
}

// take returns what remember stored, once, and only for the same purpose.
func (s *Service) take(ctx context.Context, browser, purpose, id string) (store.Ceremony, *webauthn.SessionData, error) {
	c, err := s.store.TakeCeremony(ctx, browser, id)
	if errors.Is(err, store.ErrBusy) {
		return c, nil, err
	}
	if err != nil {
		return c, nil, refused(ctx, promptGone, err)
	}
	if c.Purpose != purpose {
		return c, nil, refused(ctx, otherPrompt, errors.New("prompt was for another purpose"))
	}
	var session webauthn.SessionData
	return c, &session, json.Unmarshal([]byte(c.Data), &session)
}

// Why an answer is refused, for the trail.
const (
	promptGone     = "prompt_gone" // answered before, expired, or another browser's
	otherPrompt    = "other_prompt"
	unreadable     = "unreadable"
	unknownPasskey = "unknown_passkey"
	wrongAnswer    = "wrong_answer"
)

// refused wraps an error as ErrRefused, with the library's details for the log, and notes why.
func refused(ctx context.Context, why string, err error) error {
	telemetry.Note(ctx, "reason", why)
	var detail *protocol.Error
	if errors.As(err, &detail) && detail.DevInfo != "" {
		return fmt.Errorf("%w: %w (%s)", ErrRefused, err, detail.DevInfo)
	}
	return fmt.Errorf("%w: %w", ErrRefused, err)
}

// user is a person with their passkeys, as the library wants them.
type user struct {
	*accounts.Account
	credentials []webauthn.Credential
}

// WebAuthnID returns the ID that a passkey stores and later names its owner by.
func (u *user) WebAuthnID() []byte { return []byte(u.ID) }

// WebAuthnName returns what the device lists the passkey under.
func (u *user) WebAuthnName() string { return u.Email }

// WebAuthnDisplayName returns the name a device may show beside it.
func (u *user) WebAuthnDisplayName() string { return u.Name }

// WebAuthnCredentials returns the passkeys a signature is checked against.
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// user returns a person with their passkeys, if they still have an account.
func (s *Service) user(ctx context.Context, id string) (*user, error) {
	person, err := s.store.Account(ctx, id)
	if err != nil {
		return nil, err
	}
	if person.Machine {
		return nil, store.ErrNotFound
	}
	passkeys, err := s.store.Passkeys(ctx, id)
	if err != nil {
		return nil, err
	}
	u := &user{Account: person, credentials: make([]webauthn.Credential, len(passkeys))}
	for i, p := range passkeys {
		if err := json.Unmarshal([]byte(p.Credential), &u.credentials[i]); err != nil {
			return nil, err
		}
	}
	return u, nil
}
