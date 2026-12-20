package web

import (
	"cmp"
	"context"
	"encoding/base64"
	"slices"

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
	Current bool     `json:"current"`
	Apps    []string `json:"apps"`
}

// Person is someone an admin looks after.
type Person struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Email    string    `json:"email"`
	Passkeys int       `json:"passkeys"`
	Blocked  bool      `json:"blocked"`
	Self     bool      `json:"self"`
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
	for _, person := range s.Config.People.All() {
		passkeys, err := s.Store.Passkeys(ctx, person.ID)
		if err != nil {
			return nil, err
		}
		row := Person{person.ID, person.Name, person.Email, len(passkeys), slices.Contains(blocked, person.ID), person.ID == me.ID, []Session{}}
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
			Session{session.ID, session.Agent, where, session.Created, session.ID == me.Session, apps})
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
