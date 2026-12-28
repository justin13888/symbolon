package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/justin13888/symbolon/internal/passkey"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/telemetry"
)

// Beta: joining the devices that one browser is at several sites. The browser goes from the portal to a sign-in page and back, and its owner's
// passkey says yes at both. What comes of it is only shown.

// joinWait is how long the portal waits to hear of a join from the other server.
const joinWait = 5 * time.Second

// site returns the origins of a server that devices can be joined with, or nothing. The portal's is empty if it has none.
func (s *Server) site(name string) (issuer, portal string) {
	if !s.Config.Beta.DeviceJoin {
		return "", ""
	}
	if name == s.Config.Name() {
		if s.Config.Portal != nil {
			portal = s.Config.Portal.URL
		}
		return s.Config.Issuer, portal
	}
	for _, p := range s.Config.Peers {
		if p.Name() == name {
			return p.Issuer, p.Portal
		}
	}
	return "", ""
}

// joinable names the servers that site knows.
func (s *Server) joinable() []string {
	if !s.Config.Beta.DeviceJoin {
		return nil
	}
	all := []string{s.Config.Name()}
	for _, p := range s.Config.Peers {
		all = append(all, p.Name())
	}
	return all
}

// DeviceJoin names the server whose sign-in page this browser goes to, with proof.
type DeviceJoin struct {
	Answered
	Server string `json:"server"`
}

// joinDevice sends the browser to the other server's page with a value that only this session can use.
func (s *Server) joinDevice(ctx context.Context, me *account, in DeviceJoin) (*Next, error) {
	issuer, _ := s.site(in.Server)
	if issuer == "" {
		return nil, store.ErrNotFound
	}
	if _, err := s.confirm(ctx, me, joinDevice, in.Server, in.Answered); err != nil {
		return nil, err
	}
	value, err := s.Store.StartJoin(ctx, me.Session, in.Server)
	if errors.Is(err, store.ErrNotFound) {
		return nil, problem{http.StatusConflict, "This sign-in began at an older version. Sign out and in again first."}
	}
	return &Next{issuer + "/device#" + url.Values{"from": {s.Config.Name()}, "value": {value}}.Encode()}, err
}

// JoinAnswer is what the other server's page sent back.
type JoinAnswer struct {
	Answer string `json:"answer" maxLength:"26"`
}

// deviceJoined ends what joinDevice began. If the browser, the person or the other end is another one, nothing is ever shown for it.
func (s *Server) deviceJoined(ctx context.Context, me *account, in JoinAnswer) (*Empty, error) {
	if !s.Config.Beta.DeviceJoin {
		return nil, store.ErrNotFound
	}
	server, err := s.Store.EndJoin(ctx, me.Session, s.Config.Name(), in.Answer)
	if errors.Is(err, store.ErrNotFound) {
		return nil, problem{http.StatusConflict, "Nothing was joined: this browser didn't begin it here within the last minute. Start again."}
	}
	if err != nil {
		return nil, err
	}
	s.Events.Record(ctx, telemetry.DeviceJoined, "person", me.ID, "session", me.Session, "server", server)
	ctx, cancel := context.WithTimeout(ctx, joinWait)
	defer cancel()
	_ = s.Peers.Talk(ctx, server) // so that the page has it at once. If that fails, it's heard later
	return &Empty{}, nil
}

// DeviceQuestion is what a portal asks a sign-in page. Anyone can write one, and send it to someone.
type DeviceQuestion struct {
	From  string `json:"from" doc:"The name of the portal's server."`
	Value string `json:"value" maxLength:"26"`
}

// purpose is that of the passkey prompt, which allows nothing else.
func (q DeviceQuestion) purpose() string { return joinDevice + " " + q.From + " " + q.Value }

// askDevice prompts whoever is signed in here for the passkey that says yes.
func (s *Server) askDevice(ctx context.Context, in *body[DeviceQuestion]) (*passkey.Question, error) {
	if _, portal := s.site(in.Body.From); portal == "" {
		return nil, problem{http.StatusNotFound, "This server knows no such portal, or doesn't join devices."}
	}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		return nil, err
	}
	if len(sessions) == 0 {
		return nil, problem{http.StatusConflict, "Nobody is signed in here on this browser. Open an app that uses this server, then start again."}
	}
	return s.Passkeys.Ask(ctx, browser(ctx), sessions[0].Person, in.Body.purpose())
}

// DeviceAnswer is a passkey's yes to the question.
type DeviceAnswer struct {
	Answered
	DeviceQuestion
}

// answerDevice marks the device that the passkey's owner has here, and sends the browser back to the portal that the configuration has.
func (s *Server) answerDevice(ctx context.Context, in *body[DeviceAnswer]) (*Next, error) {
	_, portal := s.site(in.Body.From)
	if portal == "" {
		return nil, store.ErrNotFound
	}
	person, _, err := s.Passkeys.Check(ctx, browser(ctx), in.Body.purpose(), in.Body.ID, in.Body.Answer)
	if err != nil {
		return nil, err
	}
	sessions, err := s.Store.BrowserSessions(ctx, browser(ctx), false)
	if err != nil {
		return nil, err
	}
	for _, one := range sessions {
		if one.Person != person.ID || one.Device == "" {
			continue
		}
		answer, err := s.Store.AnswerJoin(ctx, one.Device, person.ID, in.Body.From, s.Config.Name(), in.Body.Value)
		if err != nil {
			return nil, err
		}
		s.Events.Record(ctx, telemetry.DeviceJoined, "person", person.ID, "device", one.Device, "server", in.Body.From)
		return &Next{portal + "/#device=" + answer}, nil
	}
	return nil, problem{http.StatusConflict, "That passkey's owner isn't signed in here on this browser. Open an app that uses this server, then start again."}
}

// sameDevice returns what names the browser that a session is on, at every site. A server gives its name, or none for this one. Each session
// is compared with what this server recorded itself, so nothing that one says can join two devices that others saw.
func (s *Server) sameDevice(ctx context.Context) (func(server string, one store.Session) string, error) {
	if !s.Config.Beta.DeviceJoin && s.Config.Beta.DeviceHeader == "" {
		return func(string, store.Session) string { return "" }, nil
	}
	type end struct{ server, person, mark string }
	portals, here := map[end]store.Join{}, map[string]string{}
	if s.Config.Beta.DeviceJoin {
		all, err := s.Store.Joins(ctx)
		if err != nil {
			return nil, err
		}
		for _, j := range all {
			if j.Portal {
				portals[end{j.Server, j.Person, j.Mark}] = j
			} else if j.Server == s.Config.Name() {
				here[j.Device] = j.Mark
			}
		}
	}
	certified := func(certificate, otherwise string) string {
		if s.Config.Beta.DeviceHeader == "" {
			return otherwise
		}
		return cmp.Or(certificate, otherwise)
	}
	return func(server string, one store.Session) string {
		device := ""
		if server == "" {
			server, one.Joined, device = s.Config.Name(), here[one.Device], one.Device
		}
		if j, joined := portals[end{server, one.Person, one.Joined}]; joined {
			return certified(j.Certificate, j.Device)
		}
		return certified(one.Certificate, device)
	}, nil
}
