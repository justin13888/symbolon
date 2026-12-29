package web

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// Beta: joining the devices that one browser is at several sites. The browser goes from the portal to a sign-in page and back, and its owner's
// passkey says yes at both. What comes of it is only shown, so where it fails, all else goes on.

// errNoDevice refuses a sign-in that nothing tells the device of.
var errNoDevice = problem{http.StatusConflict, "This sign-in began at an older version. Sign out and in again first."}

// saveCertificate remembers which client certificate the browser showed at a sign-in, or that it showed none.
func (s *Server) saveCertificate(ctx context.Context, person, session string) {
	if s.Config.Beta.DeviceHeader == "" {
		return
	}
	mark := telemetry.Certificate(ctx)
	if mark != "" {
		mark = store.Mark(person, "certificate", mark)
	}
	if err := s.Store.SaveJoin(ctx, session, store.Join{Mark: mark}); err != nil {
		slog.ErrorContext(ctx, "leaving out a device's certificate", "error", err)
	}
}

// joinable returns the issuers of the servers whose sign-in pages take part, by name: this one, and those that said so last.
func (s *Server) joinable(ctx context.Context) map[string]string {
	all := map[string]string{}
	if !s.Config.Beta.DeviceJoin {
		return all
	}
	all[s.Config.Name()] = s.Config.Issuer
	for _, p := range s.Config.Peers {
		if said, err := s.Store.Peer(ctx, p.Name()); err == nil && !said.Lacks([]string{facts.DeviceJoin}) {
			all[p.Name()] = p.Issuer
		}
	}
	return all
}

// DeviceJoin names the server whose sign-in page this browser goes to, with proof.
type DeviceJoin struct {
	Answered
	Server string `json:"server"`
}

// joinDevice sends the browser to the other server's page with a value that only this browser can bring back.
func (s *Server) joinDevice(ctx context.Context, me *account, in DeviceJoin) (*Next, error) {
	issuer, found := s.joinable(ctx)[in.Server]
	if !found {
		return nil, store.ErrNotFound
	}
	if _, err := s.confirm(ctx, me, joinDevice, in.Server, in.Answered); err != nil {
		return nil, err
	}
	value, err := s.Store.StartJoin(ctx, browser(ctx), me.Session, me.ID, in.Server)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNoDevice
	}
	return &Next{issuer + "/device#" + url.Values{"from": {s.Config.Name()}, "person": {me.ID}, "value": {value}}.Encode()}, err
}

// JoinAnswer is what the other server's page sent back.
type JoinAnswer struct {
	Value  string `json:"value" maxLength:"26"`
	Answer string `json:"answer" maxLength:"26"`
}

// deviceJoined ends what joinDevice began, and asks the other server for its end soon. If that's another one, nothing is ever shown for it.
func (s *Server) deviceJoined(ctx context.Context, me *account, in JoinAnswer) (*Empty, error) {
	if !s.Config.Beta.DeviceJoin {
		return nil, store.ErrNotFound
	}
	server, err := s.Store.EndJoin(ctx, browser(ctx), me.Session, me.ID, s.Config.Name(), in.Value, in.Answer)
	if errors.Is(err, store.ErrNotFound) {
		return nil, problem{http.StatusConflict, "Nothing was joined: this browser didn't begin it here within the last minute. Start again."}
	}
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.DeviceJoined, "person", me.ID, "session", me.Session, "peer", server)
	s.Peers.Changed()
	return &Empty{}, nil
}

// DeviceQuestion is what a portal asks a sign-in page. Anyone can write one, and send it to someone.
type DeviceQuestion struct {
	From   string `json:"from" doc:"The name of the portal's server."`
	Person string `json:"person" doc:"The ID of the account whose devices they are."`
	Value  string `json:"value" maxLength:"26"`
}

// target is that of the passkey prompt, which allows nothing else.
func (q DeviceQuestion) target() string { return q.From + " " + q.Person + " " + q.Value }

// asked returns the URL of the portal that asks, as the configuration has it, and the session here of the person it's about.
func (s *Server) asked(ctx context.Context, q DeviceQuestion) (portal string, session store.Session, err error) {
	if q.From == s.Config.Name() && s.Config.Portal != nil {
		portal = s.Config.Portal.URL
	}
	for _, p := range s.Config.Peers {
		if p.Name() == q.From {
			portal = p.Portal
		}
	}
	if portal == "" || !s.Config.Beta.DeviceJoin {
		return "", session, problem{http.StatusNotFound, "This server knows no such portal, or doesn't join devices."}
	}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		return "", session, err
	}
	i := slices.IndexFunc(sessions, func(one store.Session) bool { return one.Person == q.Person })
	if i < 0 {
		return "", session, problem{http.StatusConflict, "The account that you came from isn't signed in here on this browser. Open an app that uses this server, then start again."}
	}
	if sessions[i].Device == "" {
		return "", session, errNoDevice
	}
	noteSession(ctx, sessions[i])
	return portal, sessions[i], nil
}

// DeviceAsked is a prompt for the passkey that says yes, and what to know before.
type DeviceAsked struct {
	passkey.Question
	Portal  string  `json:"portal" doc:"The host of the portal that asks."`
	Account Account `json:"account" doc:"Whose devices they are."`
}

// askDevice prompts the person it's about, if they're signed in here.
func (s *Server) askDevice(ctx context.Context, in *body[DeviceQuestion]) (*DeviceAsked, error) {
	portal, session, err := s.asked(ctx, in.Body)
	if err != nil {
		return nil, err
	}
	person, err := s.Store.Account(ctx, session.Person)
	if err != nil {
		return nil, err
	}
	question, err := s.Passkeys.Ask(ctx, browser(ctx), person.ID, joinDevice+" "+in.Body.target())
	if err != nil {
		return nil, err
	}
	who := account{person, session.ID}
	return &DeviceAsked{*question, host(portal), who.view()}, nil
}

// DeviceAnswer is a passkey's yes to the question.
type DeviceAnswer struct {
	Answered
	DeviceQuestion
}

// answerDevice marks the device that the passkey's owner has here, and sends the browser back to the portal.
func (s *Server) answerDevice(ctx context.Context, in *body[DeviceAnswer]) (*Next, error) {
	portal, session, err := s.asked(ctx, in.Body.DeviceQuestion)
	if err != nil {
		return nil, err
	}
	if _, err := s.confirm(ctx, &account{&accounts.Account{ID: session.Person}, session.ID}, joinDevice, in.Body.target(), in.Body.Answered); err != nil {
		return nil, err
	}
	answer, err := s.Store.AnswerJoin(ctx, session.ID, session.Person, in.Body.From, s.Config.Name(), in.Body.Value)
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.DeviceJoined, "person", session.Person, "device", session.Device, "peer", in.Body.From)
	return &Next{portal + "/#" + url.Values{"device": {answer}, "value": {in.Body.Value}}.Encode()}, nil
}

// sameDevice returns what names the browser that a session is on, at every site. A server gives its name, or none for this one. Each session
// is compared with what this server recorded itself, so nothing that one says can join two devices that others saw. For that, a join counts
// before a certificate: one that says both would link the devices of two others.
func (s *Server) sameDevice(ctx context.Context) func(server string, one store.Session) string {
	beta := s.Config.Beta
	all, err := s.Store.Joins(ctx, beta.DeviceJoin, beta.DeviceHeader != "")
	if err != nil {
		slog.ErrorContext(ctx, "leaving out which devices are one", "error", err)
	}
	if err != nil || beta == (config.Beta{}) {
		return func(string, store.Session) string { return "" }
	}
	type end struct{ server, person, mark string }
	portals, here, certificates := map[end]string{}, map[string]string{}, map[string]string{}
	for _, j := range all {
		switch {
		case j.Server == "":
			certificates[j.Device] = j.Mark
		case j.Portal:
			portals[end{j.Server, j.Person, j.Mark}] = j.Device
		case j.Server == s.Config.Name():
			here[j.Device] = j.Mark
		}
	}
	return func(server string, one store.Session) string {
		certificate, device := one.Certificate, ""
		if server == "" {
			server, one.Joined, certificate, device = s.Config.Name(), here[one.Device], certificates[one.Device], one.Device
		}
		if beta.DeviceHeader == "" {
			certificate = "" // from when it was on
		}
		if joined, found := portals[end{server, one.Person, one.Joined}]; found {
			certificate, device = certificates[joined], joined
		}
		return cmp.Or(certificate, device)
	}
}
