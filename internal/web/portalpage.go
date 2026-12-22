package web

import (
	"cmp"
	"context"
	"encoding/base64"
	"slices"

	"github.com/BurntSushi/toml"

	"github.com/justin13888/symbolon/internal/store"
)

// Passkey is one of one's own passkeys.
type Passkey struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created" doc:"Unix milliseconds."`
	Used    int64  `json:"used" doc:"Unix milliseconds, or 0 if never used on this server."`
}

// Session is one sign-in, on either server.
type Session struct {
	ID      string   `json:"id"`
	Agent   string   `json:"agent"`
	Where   string   `json:"where"`
	Created int64    `json:"created" doc:"Unix milliseconds."`
	Used    int64    `json:"used" doc:"When it was last used, at most a minute behind, in Unix milliseconds."`
	Passkey string   `json:"passkey" doc:"The name of the passkey it began with, or the start of its hash. Empty if the replica doesn't say."`
	Current bool     `json:"current"`
	Apps    []string `json:"apps"`
}

// Person is a person or machine an admin looks after.
type Person struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Email    string    `json:"email" doc:"A machine's username instead."`
	Passkeys int       `json:"passkeys"`
	Blocked  bool      `json:"blocked"`
	Self     bool      `json:"self"`
	Machine  bool      `json:"machine"`
	Record   string    `json:"record" doc:"The whole account as TOML, to edit and sign again."`
	Sessions []Session `json:"sessions"`
}

// Portal is everything the portal shows.
type Portal struct {
	Me       Account   `json:"me"`
	Passkeys []Passkey `json:"passkeys"`
	Sessions []Session `json:"sessions"`
	People   []Person  `json:"people,omitempty" doc:"For admins only."`
}

// SignedIn is the portal of whoever is signed in.
type SignedIn struct {
	Portal *Portal `json:"portal,omitempty" doc:"Absent if nobody is."`
}

// Status is what changes while the portal is open. The page asks for it again and again.
type Status struct {
	Replica *Replica `json:"replica,omitempty" doc:"Absent if there is none."`
}

// Replica is the second server, as this one last saw it.
type Replica struct {
	Name      string `json:"name"`
	Reachable bool   `json:"reachable" doc:"Whether it answered the last try, and proved who it is."`
	InStep    bool   `json:"inStep" doc:"Whether it had every change when it last answered."`
	Checked   int64  `json:"checked" doc:"When this server last tried, in Unix milliseconds, or 0 if it hasn't yet."`
}

// status tells anyone signed in to the portal how the replica is.
func (s *Server) status(ctx context.Context, _ *struct{}) (*Status, error) {
	if _, _, err := s.peek(ctx); err != nil {
		return nil, err
	}
	target := s.Config.Portal.Target
	if target == nil {
		return &Status{}, nil
	}
	now, err := s.Sender.Status(ctx)
	return &Status{&Replica{host(target.Issuer), now.Reachable, now.InStep, now.Checked}}, err
}

// portal collects what someone may see.
func (s *Server) portal(ctx context.Context, me *account) (*Portal, error) {
	sessions, err := s.allSessions(ctx, me)
	if err != nil {
		return nil, err
	}
	passkeys, err := s.Store.Passkeys(ctx, me.ID)
	if err != nil {
		return nil, err
	}
	out := &Portal{Me: me.view(), Passkeys: []Passkey{}, Sessions: orEmpty(sessions[me.ID])}
	for _, p := range passkeys {
		out.Passkeys = append(out.Passkeys, Passkey{base64.RawURLEncoding.EncodeToString(p.ID), p.Name, p.Created, p.Used})
	}
	if !me.Admin {
		return out, nil
	}
	blocked, err := s.Store.Blocked(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.Store.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, person := range all {
		passkeys, err := s.Store.Passkeys(ctx, person.ID)
		if err != nil {
			return nil, err
		}
		record, err := toml.Marshal(person)
		if err != nil {
			return nil, err
		}
		row := Person{
			ID: person.ID, Name: person.Name, Email: cmp.Or(person.Email, person.Username), Passkeys: len(passkeys),
			Blocked: slices.Contains(blocked, person.ID), Self: person.ID == me.ID, Machine: person.Machine, Record: string(record), Sessions: []Session{},
		}
		if !row.Self {
			row.Sessions = orEmpty(sessions[person.ID])
		}
		out.People = append(out.People, row)
	}
	return out, nil
}

// allSessions returns both servers' sessions by person, newest first.
func (s *Server) allSessions(ctx context.Context, me *account) (map[string][]Session, error) {
	local, err := s.Store.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	var remote []store.Session
	if s.Config.Portal.Target != nil {
		if remote, err = s.Store.ReplicaSessions(ctx); err != nil {
			return nil, err
		}
	}
	names, err := s.Store.PasskeyNames(ctx)
	if err != nil {
		return nil, err
	}
	byPerson := map[string][]Session{}
	for i, session := range append(local, remote...) {
		where := host(s.Config.Issuer)
		switch {
		case i >= len(local):
			where = host(s.Config.Portal.Target.Issuer)
		case session.Portal:
			where = host(s.Config.Portal.URL)
		}
		apps := make([]string, len(session.Apps))
		for i, app := range session.Apps {
			apps[i] = s.appName(app)
		}
		byPerson[session.Person] = append(byPerson[session.Person],
			Session{
				session.ID, session.Agent, where, session.Created, max(session.Used, session.Created),
				cmp.Or(names[session.Person][session.Passkey], session.Passkey), session.ID == me.Session, apps,
			})
	}
	for _, list := range byPerson {
		slices.SortStableFunc(list, func(a, b Session) int { return cmp.Compare(b.Created, a.Created) })
	}
	return byPerson, nil
}

// appName returns an app's name, or its ID if this server doesn't have it.
func (s *Server) appName(id string) string {
	if app := s.Config.App(id); app != nil {
		return app.Name
	}
	return id
}

// orEmpty makes a missing list an empty one, since JSON would call it null.
func orEmpty(list []Session) []Session {
	if list == nil {
		return []Session{}
	}
	return list
}
