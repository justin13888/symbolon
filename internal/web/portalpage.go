package web

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/peers"
	"github.com/justin13888/symbolon/internal/store"
)

// Passkey is one of one's own passkeys.
type Passkey struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created" doc:"Unix milliseconds."`
	Used    int64  `json:"used" doc:"Unix milliseconds, or 0 if never used on this server."`
}

// Session is one sign-in, on any server.
type Session struct {
	ID      string   `json:"id"`
	Agent   string   `json:"agent"`
	Where   string   `json:"where"`
	Created int64    `json:"created" doc:"Unix milliseconds."`
	Used    int64    `json:"used" doc:"When it was last used, at most a minute behind, in Unix milliseconds."`
	Passkey string   `json:"passkey" doc:"The name of the passkey it began with, or the start of its hash. Empty if the server doesn't say."`
	Current bool     `json:"current"`
	Apps    []string `json:"apps" doc:"Names in one's own sessions, or an ID if this server doesn't have the app. In other people's, always IDs."`
	Address string   `json:"address,omitempty" doc:"Where the sign-in came from. Only for sessions on this server."`
	Device  *Device  `json:"device,omitempty" doc:"Absent if the server doesn't say, as for a sign-in at an older version. Such a session is on its own: nothing else shows that two share a device."`
}

// Device is one browser, as one person uses it on one server's sign-in page or portal. Its sessions have the same ID and Where.
type Device struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty" doc:"What one calls it. Absent for other people's, and on other servers."`
	Since int64  `json:"since" doc:"When they first signed in there, in Unix milliseconds."`
	New   bool   `json:"new" doc:"That was within the last week."`
	Here  bool   `json:"here" doc:"It's one's own and on this server, so it can be renamed."`
	One   string `json:"one,omitempty" doc:"Beta. Devices of a person's with the same are one browser, at several sites."`
	Said  bool   `json:"said,omitempty" doc:"Another server says that it's that one, and only its word is behind it."`
}

// newFor is how long the portal says that a device is new.
const newFor = 7 * 24 * time.Hour

// Person is a person or machine an admin looks after.
type Person struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Email    string          `json:"email" doc:"A machine's username instead."`
	Passkeys int             `json:"passkeys"`
	Blocked  bool            `json:"blocked"`
	Self     bool            `json:"self"`
	Machine  bool            `json:"machine"`
	Clash    bool            `json:"clash" doc:"Another account has the same username or email, so neither can be used."`
	Record   Record          `json:"record" doc:"The whole account, to edit."`
	Sessions []Session       `json:"sessions"`
	Secrets  []MachineSecret `json:"secrets,omitempty" doc:"A machine's."`
	Keys     []MachineSecret `json:"keys,omitempty" doc:"A machine's, if it has those in place of secrets."`
}

// MachineSecret is what's known of a machine's secret or key beside what was signed.
type MachineSecret struct {
	Name string `json:"name" doc:"The start of a secret's hash or of a key, as in the logs."`
	Used int64  `json:"used" doc:"When it was last used on this server, in Unix milliseconds, or 0 if never."`
}

// Record is a whole account.
type Record accounts.Account

// AppName is an app of this server's.
type AppName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Change waits for approval.
type Change struct {
	ID      string  `json:"id"`
	Purpose string  `json:"purpose" enum:"set-account,remove-account,unblock,add-passkey,start-over"`
	Account string  `json:"account" doc:"The ID of the account it's about."`
	Name    string  `json:"name" doc:"The account's name now, or the new one's."`
	Passkey string  `json:"passkey,omitempty" doc:"The new passkey's name."`
	Record  *Record `json:"record,omitempty" doc:"The account as it would be."`
	Left    int64   `json:"left" doc:"How long it still waits, in milliseconds."`
}

// Portal is everything the portal shows.
type Portal struct {
	Me          Account   `json:"me"`
	Passkeys    []Passkey `json:"passkeys"`
	Sessions    []Session `json:"sessions"`
	Changes     []Change  `json:"changes" doc:"What waits for approval: for admins everything, and for others what's their own."`
	People      []Person  `json:"people,omitempty" doc:"For admins only."`
	Apps        []AppName `json:"apps,omitempty" doc:"For admins only."`
	Servers     []string  `json:"servers,omitempty" doc:"The name of each server, where a secret can work. For admins only."`
	Lacking     []string  `json:"lacking,omitempty" doc:"The servers that can't read yet where a machine calls from and its secrets work, so that no account can say it. For admins only."`
	LackingKeys []string  `json:"lackingKeys,omitempty" doc:"The servers that can't read yet that a machine has keys, so that no account can have any. For admins only."`
	Joinable    []string  `json:"joinable,omitempty" doc:"Beta. The servers with whose sign-in page this device can be joined, as they said last."`
	Version     string    `json:"version" doc:"As in Status, from just before the rest was read."`
}

// SignedIn is the portal of whoever is signed in.
type SignedIn struct {
	Portal *Portal `json:"portal,omitempty" doc:"Absent if nobody is."`
}

// Status is what changes while the portal is open. The page asks for it again and again.
type Status struct {
	Servers []Peer `json:"servers" doc:"Every server, by name. Empty if this is the only one."`
	Waits   bool   `json:"waits" doc:"This server waits for a list of every account."`
	Version string `json:"version" doc:"Changes when the page should be drawn again."`
}

// Peer is a server for these people, as this one last saw it.
type Peer struct {
	Name    string `json:"name"`
	Self    bool   `json:"self" doc:"It's this one."`
	Portal  string `json:"portal,omitempty" doc:"The URL of its portal, if it has one."`
	State   string `json:"state" enum:"checking,unreachable,outdated,unclear,behind,waits,in-step" doc:"Waits means for a list of every account. Outdated means that this server needs an upgrade to read all that's shared, and unclear that the one that answers does."`
	Checked int64  `json:"checked,omitempty" doc:"When this server last tried, in Unix milliseconds, or 0 if it hasn't yet."`
}

// status tells anyone signed in to the portal how the servers are.
func (s *Server) status(ctx context.Context, _ *struct{}) (*Status, error) {
	if _, _, err := s.peek(ctx); err != nil {
		return nil, err
	}
	all, err := s.Peers.Status(ctx)
	if err != nil {
		return nil, err
	}
	version, wait, err := s.Store.Version(ctx)
	if err != nil {
		return nil, err
	}
	out := &Status{Servers: []Peer{}, Waits: wait != "", Version: version}
	if len(all) == 0 {
		return out, nil
	}
	own := Peer{Name: host(s.Config.Issuer), Self: true, Portal: s.Config.Portal.URL, State: "in-step"}
	switch {
	case all[0].Partial:
		own.State = "outdated"
	case out.Waits:
		own.State = "waits"
	}
	out.Servers = append(out.Servers, own)
	for _, p := range all {
		state := "behind"
		switch {
		case p.Checked == 0:
			state = "checking"
		case p.Result == peers.Outdated:
			state = "outdated"
		case p.Result != peers.Reached:
			state = "unreachable"
		case p.Waits:
			state = "waits"
		case p.Partial:
			state = "unclear"
		case p.InStep:
			state = "in-step"
		}
		out.Servers = append(out.Servers, Peer{Name: p.Name, Portal: p.Portal, State: state, Checked: p.Checked})
	}
	slices.SortFunc(out.Servers, func(a, b Peer) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// portal collects what someone may see.
func (s *Server) portal(ctx context.Context, me *account) (*Portal, error) {
	version, _, err := s.Store.Version(ctx)
	if err != nil {
		return nil, err
	}
	sessions, err := s.allSessions(ctx, me)
	if err != nil {
		return nil, err
	}
	passkeys, err := s.Store.Passkeys(ctx, me.ID)
	if err != nil {
		return nil, err
	}
	out := &Portal{Me: me.view(), Passkeys: []Passkey{}, Sessions: orEmpty(sessions[me.ID]), Joinable: slices.Sorted(maps.Keys(s.joinable(ctx))), Version: version}
	for _, p := range passkeys {
		out.Passkeys = append(out.Passkeys, Passkey{base64.RawURLEncoding.EncodeToString(p.ID), p.Name, p.Created, p.Used})
	}
	if out.Changes, err = s.changes(ctx, me); err != nil || !me.Admin {
		return out, err
	}
	for _, app := range s.Config.Apps {
		out.Apps = append(out.Apps, AppName{app.ID, app.Name})
	}
	out.Servers = []string{s.Config.Name()}
	for _, p := range s.Config.Peers {
		out.Servers = append(out.Servers, p.Name())
	}
	if out.Lacking, err = s.lacking(ctx, []string{facts.Restricted}); err != nil {
		return nil, err
	}
	if out.LackingKeys, err = s.lacking(ctx, []string{facts.Keys}); err != nil {
		return nil, err
	}
	blocked, err := s.Store.Blocked(ctx)
	if err != nil {
		return nil, err
	}
	usable, err := s.Store.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	known, _, wait, err := s.Store.Facts(ctx)
	if err != nil {
		return nil, err
	}
	uses, err := s.Store.SecretUses(ctx)
	if err != nil {
		return nil, err
	}
	var clashes []accounts.Account
	if wait == "" {
		clashes = known.State().Clashes
	}
	for i, person := range append(usable, clashes...) {
		passkeys, err := s.Store.Passkeys(ctx, person.ID)
		if err != nil {
			return nil, err
		}
		row := Person{
			ID: person.ID, Name: person.Name, Email: cmp.Or(person.Email, person.Username), Passkeys: len(passkeys),
			Blocked: slices.Contains(blocked, person.ID), Self: person.ID == me.ID, Machine: person.Machine, Record: Record(person), Clash: i >= len(usable), Sessions: []Session{},
		}
		if !row.Self {
			row.Sessions = orEmpty(sessions[person.ID])
		}
		for _, secret := range person.Secrets {
			row.Secrets = append(row.Secrets, MachineSecret{secret.Name(), uses[store.SecretUse{Account: person.ID, Secret: secret.Hash}]})
		}
		for _, key := range person.Keys {
			row.Keys = append(row.Keys, MachineSecret{key.Name(), uses[store.SecretUse{Account: person.ID, Secret: string(key)}]})
		}
		out.People = append(out.People, row)
	}
	return out, nil
}

// changes returns what waits for approval, as far as someone may see it.
func (s *Server) changes(ctx context.Context, me *account) ([]Change, error) {
	pending, err := s.Store.Pending(ctx)
	if err != nil {
		return nil, err
	}
	out := []Change{}
	for _, p := range pending {
		if !me.Admin && p.By != me.ID {
			continue
		}
		c := Change{ID: p.ID, Purpose: string(p.Line.Purpose), Account: p.Account, Name: p.Account, Left: p.Expires - time.Now().UnixMilli()}
		if p.Line.Passkey != nil {
			c.Passkey = p.Line.Passkey.Name
		}
		if p.Line.Account != nil {
			record := Record(*p.Line.Account)
			c.Name, c.Record = p.Line.Account.Name, &record
		}
		if a, err := s.Store.Account(ctx, p.Account); err == nil {
			c.Name = a.Name
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// allSessions returns every server's sessions by person, newest first.
func (s *Server) allSessions(ctx context.Context, me *account) (map[string][]Session, error) {
	local, err := s.Store.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	all, where := local, make([]string, len(local))
	for i, session := range local {
		where[i] = s.where(session)
	}
	for _, p := range s.Config.Peers {
		peer, err := s.Store.Peer(ctx, p.Name())
		if err != nil {
			return nil, err
		}
		for _, session := range peer.Sessions {
			all, where = append(all, session), append(where, p.Name())
		}
	}
	names, err := s.Store.PasskeyNames(ctx)
	if err != nil {
		return nil, err
	}
	same := s.sameDevice(ctx)
	byPerson := map[string][]Session{}
	for i, session := range all {
		apps := orEmpty(session.Apps)
		if session.Person == me.ID {
			apps = make([]string, len(session.Apps))
			for i, app := range session.Apps {
				apps[i] = s.appName(app)
			}
		}
		var device *Device
		if session.Device != "" {
			device = &Device{ID: session.Device, Since: session.Since, New: time.Since(time.UnixMilli(session.Since)) < newFor}
			if i < len(local) {
				device.One = same("", session)
			} else {
				device.One = same(where[i], session)
				device.Said = device.One != ""
			}
			if session.Person == me.ID {
				device.Name, device.Here = session.Name, i < len(local)
			}
		}
		byPerson[session.Person] = append(byPerson[session.Person],
			Session{
				session.ID, session.Agent, where[i], session.Created, max(session.Used, session.Created),
				cmp.Or(names[session.Person][session.Passkey], session.Passkey), i < len(local) && session.ID == me.Session, apps, session.Address, device,
			})
	}
	for _, list := range byPerson {
		slices.SortStableFunc(list, func(a, b Session) int { return cmp.Compare(b.Created, a.Created) })
	}
	return byPerson, nil
}

// where names the site of this server's on which a session began.
func (s *Server) where(session store.Session) string {
	if session.Portal {
		return host(s.Config.Portal.URL)
	}
	return host(s.Config.Issuer)
}

// appName returns an app's name, or its ID if this server doesn't have it.
func (s *Server) appName(id string) string {
	if app := s.Config.App(id); app != nil {
		return app.Name
	}
	return id
}

// orEmpty makes a missing list an empty one, since JSON would call it null.
func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}
