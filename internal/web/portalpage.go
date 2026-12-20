package web

import (
	"cmp"
	"context"
	"encoding/base64"
	"net/http"
	"slices"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
)

type passkeyRow struct {
	store.Passkey
	Key string
}

type sessionRow struct {
	store.Session
	Where   string
	Current bool
}

type personRow struct {
	*config.Person
	Passkeys int
	Blocked  bool
	Sessions []sessionRow
}

type portalData struct {
	Me       *account
	Passkeys []passkeyRow
	Sessions []sessionRow
	// People is for admins only.
	People []personRow
}

func (s *Server) portalPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	me, err := s.me(ctx)
	if err != nil {
		s.renderError(w, r, err)
		return
	}
	if me == nil {
		s.render(w, r, "portal-login.html", "Your account", nil)
		return
	}
	data, err := s.portalData(ctx, me)
	if err != nil {
		s.renderError(w, r, err)
		return
	}
	s.render(w, r, "portal.html", "Your account", data)
}

func (s *Server) portalData(ctx context.Context, me *account) (*portalData, error) {
	sessions, err := s.allSessions(ctx, me)
	if err != nil {
		return nil, err
	}
	data := &portalData{Me: me, Sessions: sessions[me.ID]}
	passkeys, err := s.Store.Passkeys(ctx, me.ID)
	if err != nil {
		return nil, err
	}
	for _, p := range passkeys {
		data.Passkeys = append(data.Passkeys, passkeyRow{p, base64.RawURLEncoding.EncodeToString(p.ID)})
	}
	if !me.Admin {
		return data, nil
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
		row := personRow{person, len(passkeys), slices.Contains(blocked, person.ID), nil}
		if person.ID != me.ID {
			row.Sessions = sessions[person.ID]
		}
		data.People = append(data.People, row)
	}
	return data, nil
}

// allSessions returns both servers' sessions by person, newest first.
func (s *Server) allSessions(ctx context.Context, me *account) (map[string][]sessionRow, error) {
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
	byPerson := map[string][]sessionRow{}
	for i, session := range append(local, remote...) {
		where := host(s.Config.Issuer)
		switch {
		case i >= len(local):
			where = host(s.Config.Portal.Target.Issuer)
		case session.Portal:
			where = host(s.Config.Portal.URL)
		}
		byPerson[session.Person] = append(byPerson[session.Person], sessionRow{session, where, session.ID == me.Session})
	}
	for _, rows := range byPerson {
		slices.SortStableFunc(rows, func(a, b sessionRow) int { return cmp.Compare(b.Created, a.Created) })
	}
	return byPerson, nil
}
