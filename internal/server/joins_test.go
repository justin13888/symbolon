package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/web"
)

const (
	// proxy is the only address that the servers here trust.
	proxy = "10.0.0.1:1234"
	// shown is the header with the certificate's fingerprint.
	shown = "X-Device"
	auth  = "auth.example.com"
	auth2 = "auth2.example.com"
	auth3 = "auth3.example.com"
	// endless begins a query that never ends, of n's i.
	endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT "
)

// linked starts servers that reach each other, with all that's beta on. Only the first has accounts so far. change may change a configuration.
func linked(t *testing.T, count int, change func(i int, c *config.Config)) (sites []*site, talk func()) {
	t.Helper()
	all := testkit.Servers(t, count)
	for i, c := range all {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
		c.Beta = config.Beta{DeviceHeader: shown, DeviceJoin: true}
		if change != nil {
			change(i, c)
		}
		s := &site{run(t, c), c}
		sites = append(sites, s)
		link := httptest.NewUnstartedServer(s.Link.Handler)
		link.TLS = s.Link.TLSConfig
		for _, other := range all {
			for _, p := range other.Peers {
				if p.Name() == c.Name() {
					p.Address = link.Listener.Addr().String()
				}
			}
		}
		link.StartTLS()
		t.Cleanup(link.Close)
	}
	sites[0].seed(t)
	return sites, func() {
		t.Helper()
		for _, p := range sites[0].config.Peers {
			if err := sites[0].peers.Talk(t.Context(), p.Name()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// everywhere has one browser reach several servers, each by its own names, from an address and with headers.
func everywhere(sites []*site, from string, headers ...string) trip {
	return func(r *http.Request) (*http.Response, error) {
		r.RemoteAddr = from
		for _, value := range headers {
			r.Header.Add(shown, value)
		}
		for _, s := range sites {
			if r.URL.Host == s.config.Name() || s.config.Portal != nil && "https://"+r.URL.Host == s.config.Portal.URL {
				return s.RoundTrip(r)
			}
		}
		return sites[0].RoundTrip(r)
	}
}

// leaves starts a join at a portal, and returns the status and where the browser goes.
func (b *browser) leaves(portal, server string, key *testkit.Passkey) (int, string) {
	b.t.Helper()
	in := b.prove(portal, "join-device", server, key)
	in["server"] = server
	var out web.Next
	return b.post(portal+"/api/devices/join", in, &out), out.Next
}

// question reads what a portal's address asks a server's page.
func question(t *testing.T, address string) (origin string, asked fields) {
	t.Helper()
	page, asks, _ := strings.Cut(address, "/device#")
	q, err := url.ParseQuery(asks)
	if err != nil || q.Get("from") == "" {
		t.Fatalf("got %q, %v", address, err)
	}
	return page, fields{"from": q.Get("from"), "person": q.Get("person"), "value": q.Get("value")}
}

// says answers a server's page with a passkey, and returns the status and where the browser goes.
func (b *browser) says(address string, key *testkit.Passkey) (int, string) {
	b.t.Helper()
	origin, in := question(b.t, address)
	var p prompt
	if status := b.post(origin+"/api/device/ask", in, &p); status != http.StatusOK {
		return status, ""
	}
	in["id"], in["answer"] = p.ID, json.RawMessage(key.Answer(b.t, origin, p.Options))
	var out web.Next
	return b.post(origin+"/api/device", in, &out), out.Next
}

// returns brings a page's answer back to the portal.
func (b *browser) returns(address string) int {
	b.t.Helper()
	portal, back, _ := strings.Cut(address, "/#")
	q, err := url.ParseQuery(back)
	if err != nil || q.Get("device") == "" {
		b.t.Fatalf("got %q, %v", address, err)
	}
	return b.post(portal+"/api/devices/joined", fields{"answer": q.Get("device"), "value": q.Get("value")}, nil)
}

// joins goes all the way, from the first portal.
func (b *browser) joins(server string, key *testkit.Passkey) {
	b.t.Helper()
	left, there := b.leaves(testkit.Portal, server, key)
	said, back := b.says(there, key)
	if came := b.returns(back); left != http.StatusOK || said != http.StatusOK || came != http.StatusOK {
		b.t.Fatalf("joining %s: %d, %d, %d", server, left, said, came)
	}
}

// browsers returns the places at which the portal shows each browser of someone's sessions, those that another server says so of with a "?".
func browsers(sessions []web.Session) []string {
	var order []string
	places := map[string][]string{}
	for _, one := range sessions {
		name, place := one.Where+" "+one.ID, one.Where
		if one.Device != nil && one.Device.One != "" {
			name = one.Device.One
			if one.Device.Said {
				place += "?"
			}
		}
		if places[name] == nil {
			order = append(order, name)
		}
		if !slices.Contains(places[name], place) {
			places[name] = append(places[name], place)
		}
	}
	out := []string{}
	for _, name := range order {
		slices.Sort(places[name])
		out = append(out, strings.Join(places[name], " "))
	}
	slices.Sort(out)
	return out
}

// opens signs someone in at a server, and opens apps there. It returns the ID tokens' sids by app.
func (b *browser) opens(s *site, key *testkit.Passkey, apps ...string) map[string]string {
	b.t.Helper()
	status, session := b.signIn(s.config.Issuer, key)
	if status != http.StatusOK {
		b.t.Fatalf("signing in: %d", status)
	}
	sids := map[string]string{}
	for _, app := range apps {
		var out web.Next
		redirect := map[string]string{"notes": callback, "phone": "http://127.0.0.1:1/"}[app]
		_, next, _ := b.get(strings.Replace(authorize("client_id", app, "redirect_uri", redirect), testkit.Issuer, s.config.Issuer, 1))
		if next == nil || b.post(s.config.Issuer+"/api/requests/"+next.Query().Get("request")+"/continue", fields{"session": session}, &out) != http.StatusOK {
			b.t.Fatalf("opening %s: %v", app, next)
		}
		sids[app] = store.SID(session, app)
	}
	return sids
}

// Ada signs in at the portal, and at two servers with three apps, on one browser. It shows as one device, by either way or both.
func TestOneBrowserAtTwoServers(t *testing.T) {
	const print = "AB:" // a proxy may write it like this
	certificate := strings.Repeat(print, 31) + "AB"
	for name, tt := range map[string]struct {
		headers []string
		join    bool
	}{"by its certificate": {headers: []string{certificate}}, "by a join": {join: true}, "by both": {[]string{certificate}, true}} {
		t.Run(name, func(t *testing.T) {
			sites, talk := linked(t, 2, nil)
			first, second := sites[0], sites[1]
			_, key := first.member(t, "ada@example.com")
			ben, benKey := first.member(t, "ben@example.com")
			talk()
			out := logged(t)
			ada := newBrowser(t, first.Server)
			ada.client.Transport = everywhere(sites, proxy, tt.headers...)
			ada.signIn(testkit.Portal, key)
			ada.opens(first, key, "notes", "phone")
			sid := ada.opens(second, key, "notes")["notes"]
			// Someone else in the same browser, and one of Ada's that says nothing.
			ada.opens(second, benKey)
			elsewhere := newBrowser(t, first.Server)
			elsewhere.client.Transport = everywhere(sites, proxy)
			elsewhere.opens(second, key)
			if tt.join {
				ada.joins(auth, key)
				ada.joins(auth2, key)
			}
			talk()

			portal := ada.portal()
			if got := browsers(portal.Sessions); !slices.Equal(got, []string{"account.example.com auth.example.com auth2.example.com?", "auth2.example.com"}) {
				t.Errorf("the portal shows %q", got)
			}
			apps := 0
			device := ""
			for _, one := range portal.Sessions {
				if one.Device.One == portal.Sessions[len(portal.Sessions)-1].Device.One {
					if apps += len(one.Apps); one.Where == auth2 {
						device = one.Device.ID
					}
				}
			}
			if apps != 3 {
				t.Errorf("%d apps are under it", apps)
			}
			// The app's log has the sid, and the server's says which device that is.
			if !strings.Contains(out.String(), `"sid":"`+sid+`"`) || device == "" {
				t.Fatalf("no trail from %s to %q", sid, device)
			}
			for line := range strings.Lines(out.String()) {
				if strings.Contains(line, `"sid":"`+sid+`"`) && !strings.Contains(line, `"device":"`+device+`"`) {
					t.Errorf("%s leads elsewhere: %s", sid, line)
				}
			}
			// Nobody hears who else uses it.
			ben.client.Transport = everywhere(sites, proxy)
			ben.signIn(testkit.Portal, benKey)
			for _, one := range ben.portal().Sessions {
				for _, hers := range portal.Sessions {
					if one.Device.One == hers.Device.One && one.Device.One != "" {
						t.Error("Ben sees that Ada uses the same browser")
					}
				}
			}
		})
	}
}

// Whoever sends the header without being the proxy makes it up, as does one whose proxy lets theirs through. It gets nobody in either way.
func TestForgedCertificateIsIgnored(t *testing.T) {
	sites, _ := linked(t, 2, nil)
	s := sites[0]
	_, key := s.member(t, "ada@example.com")
	const real = "11"
	certificate := strings.Repeat(real, 32)
	at := func(from string, headers ...string) {
		t.Helper()
		b := newBrowser(t, s.Server)
		b.client.Transport = everywhere(sites, from, headers...)
		if status, _ := b.signIn(testkit.Issuer, key); status != http.StatusOK {
			t.Fatalf("signing in: %d", status)
		}
	}
	at(proxy, certificate)
	at("[::ffff:10.0.0.1]:1", certificate)
	for _, forged := range []struct {
		from    string
		headers []string
	}{
		{"10.0.0.2:1234", []string{certificate}},
		{"192.0.2.1:1234", []string{certificate}},
		{proxy, []string{certificate, certificate}},
		{proxy, []string{certificate, strings.Repeat("22", 32)}},
		{proxy, []string{certificate + ", " + certificate}},
		{proxy, []string{certificate[2:]}},
		{proxy, []string{""}},
	} {
		at(forged.from, forged.headers...)
	}
	b := newBrowser(t, s.Server)
	b.client.Transport = everywhere(sites, proxy)
	b.signIn(testkit.Portal, key)
	seen := map[string]int{}
	for _, one := range b.portal().Sessions {
		seen[one.Device.One]++
	}
	most := 0
	for _, count := range seen {
		most = max(most, count)
	}
	if most != 2 || len(seen) != 9 {
		t.Errorf("devices, by how often: %v", seen)
	}
}

// A link that someone was sent, another browser, another person or a missing passkey joins nothing.
func TestJoinTakesBothEnds(t *testing.T) {
	sites, talk := linked(t, 3, nil)
	first := sites[0]
	_, key := first.member(t, "ada@example.com")
	_, benKey := first.member(t, "ben@example.com")
	talk()
	browse := func(key *testkit.Passkey, at ...string) *browser {
		t.Helper()
		b := newBrowser(t, first.Server)
		b.client.Transport = everywhere(sites, "192.0.2.1:1")
		for _, origin := range at {
			if status, _ := b.signIn(origin, key); status != http.StatusOK {
				t.Fatalf("signing in at %s: %d", origin, status)
			}
		}
		return b
	}
	if err := sites[1].peers.Talk(t.Context(), auth3); err != nil { // or its portal wouldn't offer that
		t.Fatal(err)
	}
	ada := browse(key, testkit.Portal, testkit.Issuer, testkit.Other, testkit.Third, testkit.Portal2)
	phone := browse(key, testkit.Other, testkit.Third) // also hers, and not signed in to a portal
	mallory := browse(benKey, testkit.Portal, testkit.Other)
	apart := func(what string) {
		t.Helper()
		talk()
		for person, b := range map[string]*browser{"Ada": ada, "Ben": mallory} {
			for _, places := range browsers(b.portal().Sessions) {
				if strings.Contains(places, " ") {
					t.Errorf("%s: %s has one browser at %s", what, person, places)
				}
			}
		}
	}
	ok := func(status int, address string) string {
		t.Helper()
		if status != http.StatusOK {
			t.Fatalf("got %d", status)
		}
		return address
	}

	// It takes a passkey at the portal: one's own, and for this server.
	for what, in := range map[string]fields{
		"nothing":              {"id": "", "answer": fields{}},
		"another's passkey":    ada.prove(testkit.Portal, "join-device", auth2, benKey),
		"proof for another":    ada.prove(testkit.Portal, "join-device", auth3, key),
		"proof for a new name": ada.prove(testkit.Portal, "rename-device", auth2, key),
	} {
		in["server"] = auth2
		if status := ada.post(testkit.Portal+"/api/devices/join", in, nil); status != http.StatusForbidden {
			t.Errorf("%s starts a join: %d", what, status)
		}
	}
	if status, _ := ada.leaves(testkit.Portal, "auth4.example.com", key); status != http.StatusNotFound {
		t.Errorf("a server that isn't one: %d", status)
	}

	// And one at the page, for exactly what the portal asked.
	there := ok(ada.leaves(testkit.Portal, auth2, key))
	origin, asked := question(t, there)
	if origin != testkit.Other {
		t.Errorf("sent to %s", origin)
	}
	answer := func(b *browser, change fields, key *testkit.Passkey, page string) int {
		t.Helper()
		var p prompt
		if status := b.post(origin+"/api/device/ask", asked, &p); status != http.StatusOK {
			t.Fatalf("asking: %d", status)
		}
		in := fields{"from": asked["from"], "person": asked["person"], "value": asked["value"], "id": p.ID, "answer": json.RawMessage(key.Answer(t, page, p.Options))}
		for name, value := range change {
			in[name] = value
		}
		return b.post(origin+"/api/device", in, nil)
	}
	for what, status := range map[string]int{
		"no passkey":                           answer(ada, fields{"answer": fields{}}, key, origin),
		"an answer for another portal":         answer(ada, fields{"from": auth3}, key, origin),
		"an answer for another start":          answer(ada, fields{"value": "x"}, key, origin),
		"an answer from a hostile server page": answer(ada, nil, key, testkit.Third),
		"another's passkey":                    answer(ada, nil, benKey, origin),
	} {
		if status != http.StatusForbidden {
			t.Errorf("%s: %d", what, status)
		}
	}
	if status, _ := mallory.says(there, benKey); status != http.StatusConflict {
		t.Errorf("a browser with someone else's sign-in: %d", status)
	}
	if status, _ := browse(key).says(there, key); status != http.StatusConflict {
		t.Errorf("a browser without a sign-in: %d", status)
	}
	if status, _ := ada.says(testkit.Other+"/device#from=evil.example.com&person=1&value=x", key); status != http.StatusNotFound {
		t.Errorf("a portal that isn't one: %d", status)
	}
	apart("nobody came back")

	// Mallory begins, and sends Ada the link. It's for his account, so he writes hers into it. She even says yes, though the page tells her not to.
	sent := ok(mallory.leaves(testkit.Portal, auth2, benKey))
	if status, _ := ada.says(sent, key); status != http.StatusConflict {
		t.Errorf("a link for another account: %d", status)
	}
	sent = strings.Replace(sent, "person=2", "person=1", 1)
	back := ok(ada.says(sent, key))
	if !strings.HasPrefix(back, testkit.Portal+"/#") {
		t.Errorf("she's sent to %s", back)
	}
	if status := ada.returns(back); status != http.StatusConflict {
		t.Errorf("a start that isn't hers: %d", status)
	}
	apart("a link that Ada was sent")
	if status := mallory.returns(back); status != http.StatusOK { // Mallory got hold of her answer
		t.Errorf("got %d", status)
	}
	apart("Ada's answer with Mallory's start")

	// The other way round: Mallory's answer, while Ada has begun.
	mine := ok(ada.leaves(testkit.Portal, auth2, key))
	if status := ada.returns(ok(mallory.says(strings.Replace(mine, "person=1", "person=2", 1), benKey))); status != http.StatusOK {
		t.Errorf("got %d", status)
	}
	apart("Mallory's answer with Ada's start")

	// Ada herself, with two devices. The answer counts only where she began.
	mine = ok(ada.leaves(testkit.Portal, auth2, key))
	back = ok(phone.says(mine, key))
	if status, _ := phone.signIn(testkit.Portal, key); status != http.StatusOK || phone.returns(back) != http.StatusConflict {
		t.Errorf("another browser of hers ends it: %d", status)
	}

	// A hostile server's portal gets an answer from the phone, and brings it to the desk while that has begun with the same page.
	status, hostiles := phone.signIn(testkit.Portal2, key)
	if status != http.StatusOK || hostiles == "" {
		t.Fatal(status)
	}
	hers := ok(ada.leaves(testkit.Portal, auth3, key))
	theirs := ok(phone.says(ok(phone.leaves(testkit.Portal2, auth3, key)), key))
	_, stolen, _ := strings.Cut(theirs, "#")
	if status := ada.returns(testkit.Portal + "/#" + stolen); status != http.StatusConflict {
		t.Errorf("got %d", status)
	}
	stolen = strings.Split(stolen, "&")[0] + "&" + strings.Split(hers, "&")[2] // which only her browser and that page have seen
	if status := ada.returns(testkit.Portal + "/#" + stolen); status != http.StatusOK {
		t.Errorf("got %d", status)
	}
	apart("an answer that was for a hostile portal")

	// Once, and then no more.
	back = ok(ada.says(ok(ada.leaves(testkit.Portal, auth3, key)), key))
	if one, two := ada.returns(back), ada.returns(back); one != http.StatusOK || two != http.StatusConflict {
		t.Errorf("twice: %d and %d", one, two)
	}
	talk()
	if got := browsers(ada.portal().Sessions); !slices.Contains(got, "account.example.com auth3.example.com?") {
		t.Errorf("the one that's right: %q", got)
	}
}

// A session that an older version made has no device to join. The portal says so, and so does the sign-in page, before the passkey and after it.
// What they say to do helps.
func TestJoinNeedsADevice(t *testing.T) {
	sites, talk := linked(t, 2, nil)
	first, second := sites[0], sites[1]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada := newBrowser(t, first.Server)
	ada.client.Transport = everywhere(sites, "192.0.2.1:1")
	_, portal := ada.signIn(testkit.Portal, key)
	_, page := ada.signIn(testkit.Other, key)
	left, there := ada.leaves(testkit.Portal, auth2, key)
	if left != http.StatusOK {
		t.Fatalf("starting: %d", left)
	}
	origin, asked := question(t, there)
	var p prompt
	if status := ada.post(origin+"/api/device/ask", asked, &p); status != http.StatusOK {
		t.Fatalf("asking with a device: %d", status)
	}
	yes := fields{"from": asked["from"], "person": asked["person"], "value": asked["value"], "id": p.ID, "answer": json.RawMessage(key.Answer(t, origin, p.Options))}
	proof := ada.prove(testkit.Portal, "join-device", auth2, key)
	proof["server"] = auth2

	first.write(t, "UPDATE sessions SET device = ''")
	second.write(t, "UPDATE sessions SET device = ''")
	for path, in := range map[string]fields{testkit.Portal + "/api/devices/join": proof, origin + "/api/device/ask": asked, origin + "/api/device": yes} {
		var refused struct{ Detail string }
		if status := ada.post(path, in, &refused); status != http.StatusConflict || refused.Detail != "This sign-in began at an older version. Sign out and in again first." {
			t.Errorf("%s: %d, %q", path, status, refused.Detail)
		}
	}
	if all, err := second.store.Joins(t.Context(), true, false); err != nil || len(all) != 0 {
		t.Errorf("joined %+v, %v", all, err)
	}

	for at, session := range map[string]string{testkit.Portal: portal, origin: page} {
		if status := ada.post(at+"/api/sign-out", fields{"session": session}, nil); status != http.StatusOK {
			t.Fatalf("signing out: %d", status)
		}
		ada.signIn(at, key)
	}
	ada.joins(auth2, key)
}

// A hostile server says that its sign-ins are on devices that others saw, by everything it can have heard or made up. What the others recorded
// stays as it is, and what it says is shown as its word.
func TestHostileServerJoinsNothing(t *testing.T) {
	sites, talk := linked(t, 3, nil)
	first, hostile := sites[0], sites[1]
	_, key := first.member(t, "ada@example.com")
	talk()
	certificate := strings.Repeat("11", 32)
	ada, other := newBrowser(t, first.Server), newBrowser(t, first.Server)
	ada.client.Transport, other.client.Transport = everywhere(sites, proxy, certificate), everywhere(sites, proxy, strings.Repeat("22", 32))
	for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Third} {
		ada.signIn(origin, key)
	}
	other.signIn(testkit.Third, key)
	other.signIn(testkit.Other, key)
	ada.signIn(testkit.Other, key)
	ada.joins(auth2, key)
	ada.joins(auth3, key)
	talk()
	honest := func() (all []web.Session) {
		for _, one := range ada.portal().Sessions {
			if one.Where != auth2 {
				one.Used = 0
				all = append(all, one)
			}
		}
		return all
	}
	before, _ := json.Marshal(honest())
	if got := browsers(honest()); !slices.Equal(got, []string{"account.example.com auth.example.com auth3.example.com?", "auth3.example.com?"}) {
		t.Fatalf("at first: %q", got)
	}

	// The mark of a join with another server is worth nothing to it, even if it had that.
	hostile.write(t, "DELETE FROM joins WHERE server = ''; ATTACH '"+sites[2].config.Database+"' AS third; UPDATE joins SET mark = (SELECT mark FROM third.joins WHERE server = '"+auth+"')")
	talk()
	for _, one := range ada.portal().Sessions {
		if one.Where == auth2 && one.Device.One != "" {
			t.Errorf("joined by another server's mark: %+v", one.Device)
		}
	}
	// Its peers do tell it of certificates. It says that all of its own sign-ins are with Ada's.
	hostile.write(t, "ATTACH '"+first.config.Database+"' AS first; REPLACE INTO joins SELECT id, '', 0, expires - 400 * 86400000, (SELECT mark FROM first.joins WHERE server = '') FROM devices")
	talk()
	if after, _ := json.Marshal(honest()); string(after) != string(before) {
		t.Errorf("what others recorded was\n%s\nand is\n%s", before, after)
	}
	claimed := 0
	for _, one := range ada.portal().Sessions {
		if one.Where == auth2 {
			if claimed++; !one.Device.Said || one.Device.Here || one.Device.Name != "" {
				t.Errorf("not shown as its word: %+v", one.Device)
			}
		}
	}
	if claimed != 2 {
		t.Errorf("%d sessions of its own", claimed)
	}
	for _, place := range browsers(honest()) {
		if strings.Contains(place, "auth.example.com") && strings.Contains(place, "auth3.example.com?") != (place == "account.example.com auth.example.com auth3.example.com?") {
			t.Errorf("got %q", place)
		}
	}
}

// A server that's joined with one device claims the certificate of another, which a third server saw. That joins neither with the other.
func TestClaimOfBothLinksJoinsNoOthers(t *testing.T) {
	sites, talk := linked(t, 3, nil)
	first, hostile := sites[0], sites[1]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada, other := newBrowser(t, first.Server), newBrowser(t, first.Server)
	ada.client.Transport, other.client.Transport = everywhere(sites, proxy), everywhere(sites, proxy, strings.Repeat("22", 32))
	ada.signIn(testkit.Portal, key)
	ada.signIn(testkit.Other, key)
	other.signIn(testkit.Third, key)
	ada.joins(auth2, key)
	hostile.write(t, "ATTACH '"+sites[2].config.Database+"' AS third; REPLACE INTO joins SELECT id, '', 0, expires - 400 * 86400000, (SELECT mark FROM third.joins WHERE mark <> '') FROM devices")
	talk()
	if got := browsers(ada.portal().Sessions); !slices.Equal(got, []string{"account.example.com auth2.example.com?", "auth3.example.com?"}) {
		t.Errorf("the portal shows %q", got)
	}
}

// A server without a portal hears nothing of who is signed in at the others, or on what. One with a portal hears of a join only if it's the
// one that asked.
func TestJoinIsToldToItsPortalOnly(t *testing.T) {
	sites, talk := linked(t, 3, func(i int, c *config.Config) {
		if i == 1 {
			c.Portal = nil
		}
		for _, p := range c.Peers {
			if p.Name() == auth2 {
				p.Portal = ""
			}
		}
	})
	first, blind, third := sites[0], sites[1], sites[2]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada := newBrowser(t, first.Server)
	ada.client.Transport = everywhere(sites, proxy, strings.Repeat("11", 32))
	for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Other, testkit.Third} {
		ada.signIn(origin, key)
	}
	ada.joins(auth2, key) // its page takes part even so
	ada.joins(auth, key)
	if got := browsers(ada.portal().Sessions); !slices.Contains(got, "account.example.com auth.example.com auth2.example.com?") {
		talk()
		if got = browsers(ada.portal().Sessions); !slices.Contains(got, "account.example.com auth.example.com auth2.example.com? auth3.example.com?") {
			t.Errorf("the portal shows %q", got)
		}
	}
	for _, from := range []*site{blind, third} {
		if err := from.peers.Talk(t.Context(), auth); err != nil {
			t.Fatal(err)
		}
		said, err := from.store.Peer(t.Context(), auth)
		if err != nil {
			t.Fatal(err)
		}
		if from == blind && len(said.Sessions) != 0 {
			t.Errorf("a server without a portal hears of %+v", said.Sessions)
		}
		if from == third && len(said.Sessions) != 2 {
			t.Errorf("one with a portal hears of %+v", said.Sessions)
		}
		for _, one := range said.Sessions {
			if one.Joined != "" {
				t.Errorf("%s hears of a join that isn't its own", from.config.Name())
			}
		}
	}
	joins, err := blind.store.Joins(t.Context(), true, false)
	if err != nil || len(joins) != 1 || joins[0].Portal || joins[0].Server != auth {
		t.Errorf("it knows of %+v, %v", joins, err)
	}
}

// It's off unless it's configured, also for what's left from when it was on.
func TestJoinsAreOffByDefault(t *testing.T) {
	sites, talk := linked(t, 2, nil)
	first, second := sites[0], sites[1]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada := newBrowser(t, first.Server)
	ada.client.Transport = everywhere(sites, proxy, strings.Repeat("11", 32))
	for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Other} {
		ada.signIn(origin, key)
	}
	ada.joins(auth2, key)
	there, back := "", ""
	if _, there = ada.leaves(testkit.Portal, auth2, key); there == "" {
		t.Fatal("it isn't on")
	}
	_, back = ada.says(there, key)

	second.config.Beta = config.Beta{}
	talk()
	if said, err := first.store.Peer(t.Context(), auth2); err != nil || len(said.Sessions) != 1 || said.Sessions[0].Joined != "" || said.Sessions[0].Certificate != "" {
		t.Errorf("a server where it's off says %+v, %v", said.Sessions, err)
	}
	if status, _ := ada.says(there, key); status != http.StatusNotFound {
		t.Errorf("its page answers: %d", status)
	}
	if got := ada.portal().Joinable; !slices.Equal(got, []string{auth}) {
		t.Errorf("offered: %q", got)
	}
	second.config.Beta = config.Beta{DeviceHeader: shown, DeviceJoin: true}
	talk()
	first.config.Beta = config.Beta{}
	portal := ada.portal()
	for _, one := range portal.Sessions {
		if one.Device.One != "" || one.Device.Said {
			t.Errorf("shown: %+v", one.Device)
		}
	}
	if len(portal.Joinable) != 0 {
		t.Errorf("offered: %q", portal.Joinable)
	}
	if status, _ := ada.leaves(testkit.Portal, auth2, key); status != http.StatusNotFound {
		t.Errorf("a join starts: %d", status)
	}
	if status := ada.returns(back); status != http.StatusNotFound {
		t.Errorf("a join ends: %d", status)
	}
	talk()
	if said, err := first.store.Peer(t.Context(), auth2); err != nil || len(said.Sessions) != 1 || said.Sessions[0].Joined != "" || said.Sessions[0].Certificate != "" {
		t.Errorf("a server where it's off keeps %+v, %v", said.Sessions, err)
	}

	// A server that never had it on takes no notice of the header.
	s := start(t)
	b, passkey := s.member(t, "ada@example.com")
	b.client.Transport = everywhere([]*site{s}, proxy, strings.Repeat("11", 32))
	b.signIn(testkit.Portal, passkey)
	if all, err := s.store.Joins(t.Context(), true, true); err != nil || len(all) != 0 {
		t.Errorf("kept %+v, %v", all, err)
	}
}

// A server that starts with a part off forgets what it and others recorded for that, and nothing else. If its database refuses or never
// finishes that, people are kept out all the same.
func TestPartThatIsOffLeavesNothing(t *testing.T) {
	const refuse = "CREATE TRIGGER a BEFORE DELETE ON joins BEGIN SELECT RAISE(ABORT, 'no'); END"
	const forever = " BEGIN INSERT INTO more SELECT count(*) FROM (" + endless + "i FROM n); END; "
	header, join := config.Beta{DeviceHeader: shown}, config.Beta{DeviceJoin: true}
	for name, tt := range map[string]struct {
		change            string
		beta              config.Beta
		own               int // of a certificate at the portal and at the sign-in page, and of a join
		certificate, join bool
	}{
		"both on":       {"", config.Beta{DeviceHeader: shown, DeviceJoin: true}, 3, true, true},
		"no join":       {"", header, 2, true, false},
		"no header":     {"", join, 1, false, true},
		"both off":      {"", config.Beta{}, 0, false, false},
		"it's refused":  {refuse, config.Beta{}, 3, false, false},
		"it never ends": {"CREATE TABLE more (i); CREATE TRIGGER a BEFORE DELETE ON joins" + forever + "CREATE TRIGGER b BEFORE UPDATE ON peers" + forever, config.Beta{}, 3, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			sites, talk := linked(t, 2, nil)
			first := sites[0]
			_, adaKey := first.admin(t)
			_, key := first.member(t, "ben@example.com")
			talk()
			ben := newBrowser(t, first.Server)
			ben.client.Transport = everywhere(sites, proxy, strings.Repeat("11", 32))
			for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Other} {
				ben.signIn(origin, key)
			}
			ben.joins(auth2, key)
			talk()
			kept := func() (own int, told store.Session) {
				t.Helper()
				all, err := first.store.Joins(t.Context(), true, true)
				said, failed := first.store.Peer(t.Context(), auth2)
				if err != nil || failed != nil || len(said.Sessions) != 1 {
					t.Fatalf("got %+v, %v, %v", said.Sessions, err, failed)
				}
				return len(all), said.Sessions[0]
			}
			own, before := kept()
			if own != 3 || before.Certificate == "" || before.Joined == "" {
				t.Fatalf("at first: %d, %+v", own, before)
			}
			if tt.change != "" {
				first.write(t, tt.change)
			}

			first.config.Beta = tt.beta
			again := &site{run(t, first.config), first.config} // on the same database
			// The limit ends what the server itself doesn't.
			running, stop := context.WithTimeout(t.Context(), 20*time.Second)
			done := make(chan struct{})
			go func() {
				defer close(done)
				again.purge(running)
			}()
			wait(t, func() bool {
				own, told := kept()
				return own == tt.own && (told.Certificate != "") == tt.certificate && (told.Joined != "") == tt.join
			})
			_, after := kept()
			after.Certificate, after.Joined = before.Certificate, before.Joined
			if was, is := fmt.Sprintf("%+v", before), fmt.Sprintf("%+v", after); was != is {
				t.Errorf("what the other server told was\n%s\nand is\n%s", was, is)
			}

			ada := newBrowser(t, again.Server)
			ada.signIn(testkit.Portal, adaKey)
			in := ada.prove(testkit.Portal, "block", "2", adaKey)
			in["person"] = "2"
			if status := ada.post(testkit.Portal+"/api/people/block", in, nil); status != http.StatusOK {
				t.Errorf("blocking: %d", status)
			}
			if status, _ := ben.signIn(testkit.Issuer, key); status != http.StatusForbidden {
				t.Errorf("signing in: %d", status)
			}
			if running.Err() != nil {
				t.Error("all that waited for the purge")
			}
			stop()
			<-done
		})
	}
}

// During an upgrade that turns the beta off, the server that has it on goes on recording. The one with it off forgets that too, within a minute.
func TestPartThatIsOffIsForgottenAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // where a minute takes no time
		c := testkit.Servers(t, 1)[0]
		c.TrustedProxies, c.Beta = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, config.Beta{DeviceHeader: shown}
		on := &site{run(t, c), c}
		on.seed(t)
		ada, key := on.member(t, "ada@example.com")
		ada.client.Transport = everywhere([]*site{on}, proxy, strings.Repeat("11", 32))
		without := *c
		without.Beta = config.Beta{}
		go run(t, &without).purge(t.Context())
		synctest.Wait() // for the first time

		ada.signIn(testkit.Portal, key)
		for _, want := range []int{1, 0} {
			if all, err := on.store.Joins(t.Context(), true, true); err != nil || len(all) != want {
				t.Errorf("%d are left, not %d: %v", len(all), want, err)
			}
			time.Sleep(time.Minute)
			synctest.Wait()
		}
	})
}

// Someone signs in with another certificate, which the database refuses. They're in, and no longer shown on the device of the one before.
func TestUnsavedCertificateEndsTheLast(t *testing.T) {
	sites, talk := linked(t, 2, nil)
	first := sites[0]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada := newBrowser(t, first.Server)
	ada.client.Transport = everywhere(sites, proxy, strings.Repeat("11", 32))
	for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Other} {
		ada.signIn(origin, key)
	}
	talk()
	if got := browsers(ada.portal().Sessions); !slices.Equal(got, []string{"account.example.com auth.example.com auth2.example.com?"}) {
		t.Fatalf("at first: %q", got)
	}
	for _, s := range sites {
		s.write(t, "CREATE TRIGGER a BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'no'); END; CREATE TRIGGER b BEFORE DELETE ON joins BEGIN SELECT RAISE(ABORT, 'no'); END")
	}
	ada.client.Transport = everywhere(sites, proxy, strings.Repeat("22", 32))
	for _, origin := range []string{testkit.Issuer, testkit.Other} {
		if status, _ := ada.signIn(origin, key); status != http.StatusOK {
			t.Errorf("signing in at %s: %d", origin, status)
		}
	}
	talk()
	for _, places := range browsers(ada.portal().Sessions) {
		if strings.Contains(places, " auth") {
			t.Errorf("one browser at %s", places)
		}
	}
}

// Whatever is wrong with the beta, on whichever side, people sign in, the portal opens, and a block there ends everything at both servers.
func TestBrokenJoinsStopNoBlock(t *testing.T) {
	on := config.Beta{DeviceHeader: shown, DeviceJoin: true}
	for name, tt := range map[string]struct {
		change string
		betas  [2]config.Beta
	}{
		"no table":            {"DROP TABLE joins", [2]config.Beta{on, on}},
		"another table":       {"ALTER TABLE joins RENAME COLUMN mark TO other", [2]config.Beta{on, on}},
		"one without an end":  {"DROP TABLE joins; CREATE VIEW joins AS " + endless + "CAST(i AS TEXT) AS device, '' AS server, 0 AS portal, 0 AS signed_in, 'x' AS mark FROM n", [2]config.Beta{on, on}},
		"no change is taken":  {"CREATE TRIGGER a BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'no'); END; CREATE TRIGGER b BEFORE DELETE ON joins BEGIN SELECT RAISE(ABORT, 'no'); END", [2]config.Beta{on, on}},
		"a change never ends": {"CREATE TABLE more (i); CREATE TRIGGER a BEFORE INSERT ON joins BEGIN INSERT INTO more SELECT count(*) FROM (" + endless + "i FROM n); END", [2]config.Beta{on, on}},
		"too much to say":     {"UPDATE joins SET mark = hex(zeroblob(2000000))", [2]config.Beta{on, on}},
		"on at the portal":    {"", [2]config.Beta{on, {}}},
		"on at the other":     {"", [2]config.Beta{{}, on}},
		"a header with more":  {"", [2]config.Beta{{DeviceHeader: "Cookie"}, {DeviceHeader: "Origin"}}},
	} {
		t.Run(name, func(t *testing.T) {
			sites, talk := linked(t, 2, func(i int, c *config.Config) { c.Beta = tt.betas[i] })
			t.Parallel() // some wait for what never ends. Servers must start one after another
			_, adaKey := sites[0].admin(t)
			_, benKey := sites[0].member(t, "ben@example.com")
			talk()
			browse := func() *browser {
				b := newBrowser(t, sites[0].Server)
				b.client.Transport = everywhere(sites, proxy, strings.Repeat("11", 32))
				return b
			}
			enter := func(b *browser, key *testkit.Passkey, want int, origins ...string) {
				t.Helper()
				for _, origin := range origins {
					if status, _ := b.signIn(origin, key); status != want {
						t.Errorf("signing in at %s: %d", origin, status)
					}
				}
			}
			ada, ben := browse(), browse()
			enter(ada, adaKey, http.StatusOK, testkit.Portal, testkit.Issuer, testkit.Other)
			enter(ben, benKey, http.StatusOK, testkit.Portal, testkit.Issuer, testkit.Other)
			if tt.betas == [2]config.Beta{on, on} {
				ben.joins(auth, benKey)
				ben.joins(auth2, benKey)
			}
			for _, s := range sites {
				if tt.change != "" {
					s.write(t, tt.change)
				}
			}

			enter(ben, benKey, http.StatusOK, testkit.Portal, testkit.Issuer, testkit.Other)
			enter(ada, adaKey, http.StatusOK, testkit.Portal, testkit.Portal2)
			talk()
			if got := len(ben.portal().Sessions); got != 5 { // two at each sign-in page, and the portal's last
				t.Errorf("the portal shows %d sessions", got)
			}
			for _, s := range sites {
				_ = s.store.Purge(t.Context()) // it says what's wrong, and does the rest
			}
			block := func(portal string) {
				t.Helper()
				in := ada.prove(portal, "block", "2", adaKey)
				in["person"] = "2"
				if status := ada.post(portal+"/api/people/block", in, nil); status != http.StatusOK {
					t.Fatalf("blocking at %s: %d", portal, status)
				}
			}
			out := func() {
				t.Helper()
				talk()
				for _, s := range sites {
					all, err := s.store.Sessions(t.Context())
					if err != nil || slices.ContainsFunc(all, func(one store.Session) bool { return one.Person == "2" }) {
						t.Errorf("%s goes on with %+v, %v", s.config.Name(), all, err)
					}
				}
				enter(browse(), benKey, http.StatusForbidden, testkit.Issuer, testkit.Other)
			}
			block(testkit.Portal)
			out()

			// The other way round too.
			if status := ada.post(testkit.Portal+"/api/changes/suggest", fields{"unblock": "2"}, nil); status != http.StatusOK || sites[0].approve(t) != 1 {
				t.Fatalf("letting them in again: %d", status)
			}
			talk()
			enter(browse(), benKey, http.StatusOK, testkit.Issuer, testkit.Other)
			block(testkit.Portal2)
			out()
		})
	}
}

// A join ends at once while the other server is gone, and is shown once that's back.
func TestJoinWhileTheOtherIsAway(t *testing.T) {
	sites, talk := linked(t, 2, nil)
	first, second := sites[0], sites[1]
	_, key := first.member(t, "ada@example.com")
	talk()
	ada := newBrowser(t, first.Server)
	ada.client.Transport = everywhere(sites, proxy)
	ada.signIn(testkit.Portal, key)
	ada.signIn(testkit.Other, key)
	talk()
	peer := first.config.Peers[0]
	address, silent := peer.Address, httptest.NewUnstartedServer(nil) // it listens, and never answers
	t.Cleanup(silent.Close)
	peer.Address = silent.Listener.Addr().String()
	running, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		first.peers.Run(running)
	}()
	began := time.Now()
	ada.joins(auth2, key)
	if got := browsers(ada.portal().Sessions); time.Since(began) > 5*time.Second || len(got) != 2 {
		t.Errorf("after %v: %q", time.Since(began), got)
	}
	stop()
	<-done
	peer.Address = address
	talk()
	if got := browsers(ada.portal().Sessions); !slices.Equal(got, []string{"account.example.com auth2.example.com?"}) {
		t.Errorf("once %s is back: %q", second.config.Name(), got)
	}
}

// TestJoinsBesideTheRealThing joins devices while the last release shares both databases. One that knows no joins goes on as if there were none. The
// join is there once this version runs alone again.
func TestJoinsBesideTheRealThing(t *testing.T) {
	released, this := versions(t)
	t.Parallel()
	a, b := testkit.Configs(t)
	on := config.Beta{DeviceJoin: true}
	a.Beta, b.Beta = on, on
	now := launch(t, [2]string{this, this}, a, b)
	key := join(t, this, now, "1", "ada")
	if !alike() {
		a.Beta, b.Beta = config.Beta{}, config.Beta{} // which the last release would refuse
	}
	old := launch(t, [2]string{released, released}, a, b)
	at := func(servers [2]*process) trip {
		return func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == auth2 {
				return servers[1].RoundTrip(r)
			}
			return servers[0].RoundTrip(r)
		}
	}
	ada := now[0].browse()
	ada.client.Transport = at(now)
	enter := func() {
		t.Helper()
		for _, origin := range []string{testkit.Portal, testkit.Issuer, testkit.Other} {
			if status, _ := ada.signIn(origin, key); status != http.StatusOK {
				t.Fatalf("signing in at %s: %d", origin, status)
			}
		}
	}
	enter()
	ada.joins(auth, key)
	left, there := 0, ""
	wait(t, func() bool { // the last release's servers may have talked last, or do so before the join: then the portal knows none that joins
		ada.get(testkit.Portal + "/api/status")
		if slices.Contains(ada.portal().Joinable, auth2) {
			left, there = ada.leaves(testkit.Portal, auth2, key)
		}
		return left == http.StatusOK
	})
	said, back := ada.says(there, key)
	if came := ada.returns(back); said != http.StatusOK || came != http.StatusOK {
		t.Fatalf("joining %s: %d, %d", auth2, said, came)
	}
	const one = "account.example.com auth.example.com auth2.example.com?"
	wait(t, func() bool {
		ada.get(testkit.Portal + "/api/status") // asks the other server again
		return slices.Contains(browsers(ada.portal().Sessions), one)
	})

	ada.client.Transport = at(old)
	if got := len(ada.portal().Sessions); got != 3 {
		t.Errorf("the last release shows %d sessions", got)
	}
	enter()
	for _, p := range now {
		p.stop()
	}
	enter()
	for _, p := range old {
		p.stop()
	}

	a.Beta, b.Beta = on, on
	ada.client.Transport = at(launch(t, [2]string{this, this}, a, b))
	wait(t, func() bool {
		ada.get(testkit.Portal + "/api/status")
		want := one
		if !alike() { // it signed in to the portal without a device
			want = "auth.example.com auth2.example.com?"
		}
		return slices.Contains(browsers(ada.portal().Sessions), want)
	})
}
