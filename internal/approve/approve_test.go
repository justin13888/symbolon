package approve

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// held returns what an honest server with testkit's accounts says.
func held(t *testing.T, name string, lines []facts.Line, pending ...facts.Line) *Held {
	t.Helper()
	h := &Held{Portal: "https://" + name + ".example.com", Name: name, RPID: testkit.RPID, Now: time.Now().UnixMilli(), Accounts: testkit.Accounts()}
	for _, l := range lines {
		h.Lines = append(h.Lines, l.Text)
	}
	for _, l := range pending {
		h.Pending = append(h.Pending, Pending{Line: l, By: "1"})
	}
	return h
}

func merge(t *testing.T, all ...*Held) *World {
	t.Helper()
	w, err := Merge(testkit.LineKey().Public(), all, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// one returns the only change there is.
func one(t *testing.T, w *World) Change {
	t.Helper()
	changes, problems := w.Changes()
	if len(changes) != 1 || len(problems) != 0 {
		t.Fatalf("%d changes, %q", len(changes), problems)
	}
	return changes[0]
}

// refuses fails unless nothing can be signed, by the one or the other way, and the only reason says this.
func refuses(t *testing.T, when, want string, all ...*Held) {
	t.Helper()
	w := merge(t, all...)
	if changes, problems := w.Changes(); len(changes) != 0 || len(problems) != 1 || !strings.Contains(problems[0], want) {
		t.Errorf("%s: %+v, %q", when, changes, problems)
	}
}

// A server may hold what only a newer command can read. That's no forgery, but whoever can't read it could undo it.
func TestLaterLinesAskForAnUpdate(t *testing.T) {
	ben := testkit.Accounts()[1]
	for name, text := range map[string]string{
		"a later version":  testkit.Later(t, testkit.LineKey(), "x"),
		"an unknown field": testkit.Newer(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}, `"account":{`),
	} {
		a, b := held(t, "a", testkit.Seed(t), promoted()), held(t, "b", testkit.Seed(t))
		b.Lines = append(b.Lines, text)
		refuses(t, name, `update this command: https://b.example.com holds 1 signed line`, a, b)
		if _, err := merge(t, a, b).Baseline(a.Portal, nil); err == nil || !strings.Contains(err.Error(), "update this command") {
			t.Errorf("%s, and a baseline: %v", name, err)
		}
	}

	// What the line key didn't sign can't keep anyone from approving.
	stranger, _ := hybrid.GenerateKey()
	h := held(t, "a", testkit.Seed(t), promoted())
	h.Lines = append(h.Lines, testkit.Later(t, stranger, "x"), testkit.Later(t, stranger, "y"))
	w := merge(t, h)
	if len(w.Problems) != 1 || !strings.Contains(w.Problems[0], "2 lines of a later version") {
		t.Errorf("got %q", w.Problems)
	}
	one(t, w)
}

// carried returns what a server says as it arrives, with this added after the first place where the text is.
func carried(t *testing.T, h *Held, after, added string) *Held {
	t.Helper()
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), after, after+added, 1)
	if added != "" && changed == string(raw) {
		t.Fatalf("no %q in %s", after, raw)
	}
	out := Held{Portal: h.Portal}
	if err := json.Unmarshal([]byte(changed), &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// Whether the server says so or not, a change isn't signed without what this command can't read.
func TestRefusesWhatItWouldDrop(t *testing.T) {
	const new = `"colour":"red",`
	fresh := func() *Held { return held(t, "a", testkit.Seed(t), promoted()) }
	one(t, merge(t, carried(t, fresh(), "", "")))
	refuses(t, "the account", `account "2" takes a newer symbolon approve`, carried(t, fresh(), `"account":{`, new))
	refuses(t, "the line", `account "2" takes a newer symbolon approve`, carried(t, fresh(), `"line":{`, new))
	key := testkit.FakePasskey("2", "key")
	refuses(t, "the passkey", `account "2" takes a newer symbolon approve`,
		carried(t, held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key}), `"passkey":{`, new))
	for want, takes := range map[string]Takes{
		`account "2" takes a newer symbolon approve`:        {Needs: []string{"colour"}},
		`account "2" takes an upgrade of that server first`: {Needs: []string{"colour"}, Unread: true},
	} {
		h := fresh()
		h.Pending[0].Takes = takes
		refuses(t, "a server that says so", want, h)
		h.Pending[0] = h.Pending[0].Withheld()
		refuses(t, "a server that withholds it", want, h)
		h.Pending[0].Takes = Takes{} // as 0.6 reads it
		if _, problems := merge(t, h).Changes(); len(problems) != 1 || !strings.Contains(problems[0], "which takes "+takes.Refused()) {
			t.Errorf("0.6 says %q", problems)
		}
	}

	passkeys := fresh()
	passkeys.Passkeys = []facts.Passkey{key}
	stub := fresh()
	stub.Takes = Takes{Needs: []string{"colour"}}
	stub.Accounts = stub.Unsignable()
	for name, h := range map[string]*Held{
		"an account": carried(t, fresh(), `"accounts":[{`, new), "a passkey": carried(t, passkeys, `"passkeys":[{`, new), "a server that says so": stub,
	} {
		for _, all := range [][]*Held{{h}, {held(t, "b", testkit.Seed(t)), h}} { // the chosen one, or another
			if _, err := merge(t, all...).Baseline(all[0].Portal, nil); err == nil || !strings.Contains(err.Error(), "a newer symbolon approve") {
				t.Errorf("%s in a baseline: %v", name, err)
			}
		}
	}

	// 0.6 can't sign it, whatever someone answers, and is told why.
	stub.Takes = Takes{}
	list, err := merge(t, stub).Baseline(stub.Portal, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Change(); err == nil || !strings.Contains(err.Error(), "a newer symbolon approve") {
		t.Errorf("0.6 says %v", err)
	}
	for _, d := range list.Differences {
		if !list.Leave(d) {
			return
		}
	}
	if _, err := list.Change(); err == nil {
		t.Error("0.6 can leave out what stops it")
	}
}

// A change goes to every server, so each must be able to read it. One that lies only holds back that change.
func TestEveryServerMustReadAChange(t *testing.T) {
	name := testkit.AsFeature(t)
	ben := testkit.Accounts()[1]
	ben.Attributes = map[string]string{"team": "engines"}
	a, b := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.SetAccount, Account: &ben}), held(t, "b", testkit.Seed(t))
	a.Reads = []string{name}
	refuses(t, "a silent server", `takes an upgrade of https://b.example.com first, which runs 0.6 or before`, a, b)
	b.Version = "v0.7.0"
	refuses(t, "an older server", `https://b.example.com first, which runs v0.7.0`, a, b)
	b.Pending = []Pending{{Line: facts.Line{Purpose: facts.RemoveAccount, Who: "1"}}}
	if changes, problems := merge(t, a, b).Changes(); len(changes) != 1 || len(problems) != 1 {
		t.Errorf("another change: %+v, %q", changes, problems)
	}
	b.Pending, b.Reads = nil, []string{name}
	one(t, merge(t, a, b))
}

// promoted is Ben as an admin.
func promoted() facts.Line {
	ben := testkit.Accounts()[1]
	ben.Admin = true
	return facts.Line{Purpose: facts.SetAccount, Account: &ben}
}

func TestShowsBothSides(t *testing.T) {
	c := one(t, merge(t, held(t, "a", testkit.Seed(t), promoted())))
	if c.Title != `Change "Ben", account "2"` {
		t.Errorf("got %s", c.Title)
	}
	all := strings.Split(c.Text, "\n")
	for _, want := range []string{`    name: "Ben"`, `    email: "ben@example.com"`, "  * admin, now: no", "  * admin, after: yes"} {
		if !slices.Contains(all, want) {
			t.Errorf("no line %q in %s", want, c.Text)
		}
	}
	if strings.Count(c.Text, "  * ") != 2 {
		t.Errorf("more is marked than what changes: %s", c.Text)
	}
	if !strings.Contains(c.Text, `Asked by "Ada", account "1"`) {
		t.Errorf("got %s", c.Text)
	}
}

// Where a machine calls from and where its secrets work are shown, and so is that it's everywhere, however that came about.
func TestShowsWhereAMachineMayBe(t *testing.T) {
	machine := testkit.Accounts()[2]
	secret := machine.Secrets[0]
	machine.From = []string{"192.0.2.0/24", "2001:db8::1"}
	secret.Servers = []string{"auth.example.com"}
	machine.Secrets, machine.LegacyWithoutDPoP = []accounts.Secret{secret}, true
	h := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.SetAccount, Account: &machine})
	h.Says = facts.Say("v0.7.0")
	until := "until " + secret.Expires.UTC().Format(time.RFC3339)
	name := `secret "` + secret.Hash + `"`
	shows := func(want ...string) {
		t.Helper()
		text := one(t, merge(t, h)).Text
		for _, line := range want {
			if !slices.Contains(strings.Split(text, "\n"), line) {
				t.Errorf("no line %q in %s", line, text)
			}
		}
	}
	shows("  * calls from, now: ANYWHERE, since it doesn't say", `  * calls from, after: "192.0.2.0/24", "2001:db8::1"`,
		"  * "+name+", now: "+until+", at EVERY SERVER, since it doesn't say", "  * "+name+", after: "+until+`, at "auth.example.com"`)
	machine.From = []string{accounts.Anywhere}
	shows("  * calls from, after: ANYWHERE", "  * tokens, now: WORK FOR WHOEVER HOLDS THEM, since it doesn't say", "  * tokens, after: WORK FOR WHOEVER HOLDS THEM")
	key := accounts.NewKey(testkit.AppKey.Public().(ed25519.PublicKey))
	machine.Secrets, machine.LegacyWithoutDPoP, machine.Keys = nil, false, []accounts.Key{key}
	shows("  * tokens, after: work only with a key that it proves", `  * key "`+key.Text()+`", now: -`, `  * key "`+key.Text()+`", after: Ed25519`, "  * "+name+", after: -")
}

// The approver holds a machine to the same rules as the portal, which may have been taken over. A server that lies about what others can read
// gets no more than what's shown.
func TestMachineMustSayWhereItMayBe(t *testing.T) {
	machine := testkit.Accounts()[2]
	h, other := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.SetAccount, Account: &machine}), held(t, "b", testkit.Seed(t))
	machine.Name = "Changed"
	h.Says = facts.Say("v0.7.0")
	refuses(t, "says nothing", "must name the servers it works at", h)
	tells := func(name string, all ...*Held) {
		t.Helper()
		if c := one(t, merge(t, all...)); !strings.Contains(c.Text, "before an upgrade of "+name+".") || !strings.Contains(c.Text, "calls from: ANYWHERE, since it doesn't say") {
			t.Errorf("got %s", c.Text)
		}
	}
	tells("https://b.example.com", h, other)
	h.Lacking = []string{"b\n"}
	tells(`"b\n"`, h)
	h.Lacking = nil
	machine.From = []string{accounts.Anywhere}
	machine.Secrets = []accounts.Secret{{Hash: strings.Repeat("a1", 32), Expires: time.Now().AddDate(2, 0, 0), Servers: []string{"auth.example.com"}}}
	refuses(t, "a secret for too long", "must end within 400 days", h)
	machine.Secrets[0].Expires = time.Now().Add(time.Hour)
	refuses(t, "a secret that nobody chose", "must say legacy_without_dpop", h)
	h.LackingKeys = []string{"c\n"}
	if c := one(t, merge(t, h)); !strings.Contains(c.Text, `It can't have keys in place of secrets before an upgrade of "c\n".`) {
		t.Errorf("got %s", c.Text)
	}
	h.LackingKeys, machine.LegacyWithoutDPoP = nil, true
	if c := one(t, merge(t, h)); strings.Contains(c.Text, "upgrade") {
		t.Errorf("got %s", c.Text)
	}
}

// A list can't bring in a machine that couldn't be saved by itself. One that's as it was, or that nothing signed tells of, can stay.
func TestListHoldsMachinesToTheSame(t *testing.T) {
	weak := testkit.Accounts()
	weak[2].Secrets = []accounts.Secret{{Hash: strings.Repeat("a1", 32), Expires: time.Now().AddDate(50, 0, 0)}}
	quiet, unsaid := testkit.Accounts(), testkit.Accounts()
	quiet[2].Name = "Changed"
	unsaid[2].From = []string{accounts.Anywhere}
	unsaid[2].Secrets = []accounts.Secret{{Hash: strings.Repeat("a1", 32), Expires: time.Now().Add(time.Hour), Servers: []string{"auth.example.com"}}}
	more := unsaid[2]
	more.ID, more.Username = "4", "other"
	for name, tt := range map[string]struct {
		lines  []facts.Line
		people []accounts.Account
		want   string
	}{
		"as it was signed":      {testkit.Seed(t), testkit.Accounts(), ""},
		"with a new line key":   {nil, testkit.Accounts(), ""},
		"for 50 years":          {testkit.Seed(t), weak, "must end within 400 days"},
		"changed, by no choice": {testkit.Seed(t), unsaid, "must say legacy_without_dpop"},
		"new, by no choice":     {[]facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts()}})}, append(testkit.Accounts(), more), "must say legacy_without_dpop"},
		"changed, says little":  {testkit.Seed(t), quiet, "must name the servers it works at"},
		"never signed":          {[]facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{}})}, testkit.Accounts(), "must name the servers it works at"},
	} {
		h := held(t, "a", tt.lines)
		h.Says, h.Accounts = facts.Say("v0.7.0"), tt.people
		list, err := merge(t, h).Baseline(h.Portal, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := list.Change(); tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v", name, err)
		}
		h.LackingKeys = []string{"auth2.example.com"} // where such a machine can't say more
		if _, err := list.Change(); strings.HasSuffix(tt.want, "legacy_without_dpop") && err != nil {
			t.Errorf("%s, before the upgrade of another server: %v", name, err)
		}
		for _, d := range list.Differences { // the way out that it names
			list.Leave(d)
		}
		if _, err := list.Change(); err != nil {
			t.Errorf("%s, without it: %v", name, err)
		}
	}
}

// Whatever a server that was taken over says, the old side comes from signed lines.
func TestServerCantHideAChange(t *testing.T) {
	h := held(t, "a", testkit.Seed(t), promoted())
	h.Accounts[1].Admin = true // "Ben has always been an admin"
	other, _ := hybrid.GenerateKey()
	forged := promoted()
	h.Lines = append(h.Lines, testkit.SignWith(t, other, forged).Text)
	w := merge(t, h)
	if len(w.Problems) != 1 {
		t.Errorf("the forged line: %q", w.Problems)
	}
	if c := one(t, w); !strings.Contains(c.Text, "* admin") {
		t.Errorf("got %s", c.Text)
	}

	// Another server that knows better is enough.
	seed := testkit.Seed(t)
	ben := testkit.Accounts()[1]
	ben.Email = "new@example.com"
	newer := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	behind, ahead := held(t, "a", seed, promoted()), held(t, "b", append(slices.Clone(seed), newer))
	if c := one(t, merge(t, behind, ahead)); !strings.Contains(c.Text, `"new@example.com"`) {
		t.Errorf("a newer line at another server isn't shown: %s", c.Text)
	}
}

// What a server says is printed on a terminal and in a dialog.
func TestNothingEscapesItsQuotes(t *testing.T) {
	l := promoted()
	l.Account.Attributes = map[string]string{"x": "\x1b[2J\n\u202eadmin  no\u200b"}
	h := held(t, "a\x1b]0;\n", testkit.Seed(t), l)
	h.Portal = "" // which would come from the command line
	c := one(t, merge(t, h))
	for _, r := range c.Title + c.Text {
		if r != '\n' && (r < ' ' || r == 0x7f || r == '\u202e' || r == '\u200b') {
			t.Errorf("%q gets through", r)
		}
	}
	if strings.Contains(c.Text, "\nadmin") {
		t.Error("a line break gets through")
	}
}

// A hostile portal picks text that runs from right to left, or that looks like something else. The old side and the new one keep their
// own lines, and all but people's own words is spelled out.
func TestOtherScriptsCantMislead(t *testing.T) {
	const hebrew, cyrillic = "\u05d0\u05d1", "\u0430"
	l := promoted()
	l.Account.Name, l.Account.Email = hebrew, "ben@ex"+cyrillic+"mple.com"
	l.Account.Apps = map[string][]string{"not" + cyrillic: {cyrillic + "dmin"}}
	l.Account.Attributes = map[string]string{"te" + cyrillic + "m": hebrew}
	c := one(t, merge(t, held(t, "a", testkit.Seed(t), l)))
	all := strings.Split(c.Text, "\n")
	for _, want := range []string{
		`  * name, now: "Ben"`, `  * name, after: "` + hebrew + `"`, `  * email, now: "ben@example.com"`, `  * email, after: "ben@ex\u0430mple.com"`,
		`  * app "not\u0430", now: -`, `  * app "not\u0430", after: "\u0430dmin"`, `  * attribute "te\u0430m", after: "` + hebrew + `"`,
	} {
		if !slices.Contains(all, want) {
			t.Errorf("no line %q in %s", want, c.Text)
		}
	}

	key := testkit.FakePasskey(cyrillic, "key")
	for name, pending := range map[string]Pending{
		"who asks": {Line: promoted(), By: cyrillic}, "whom it's about": {Line: facts.Line{Purpose: facts.RemoveAccount, Who: cyrillic}},
		"whose passkey it is": {Line: facts.Line{Purpose: facts.AddPasskey, Who: cyrillic, Passkey: &key}},
	} {
		h := held(t, "a", testkit.Seed(t))
		h.Pending = []Pending{pending}
		changes, problems := merge(t, h).Changes()
		if shown := fmt.Sprint(changes, problems); strings.Contains(shown, cyrillic) || !strings.Contains(shown, `\u0430`) {
			t.Errorf("%s: %s", name, shown)
		}
	}

	// The same in the questions about a baseline, and in the list.
	a, b := held(t, "a", nil), held(t, "b", nil)
	a.Accounts[1], b.Accounts[0].Email = *l.Account, cyrillic
	list, err := merge(t, a, b).Baseline(a.Portal, nil)
	if err != nil || len(list.Differences) != 2 {
		t.Fatalf("%+v, %v", list, err)
	}
	whole, err := list.Change()
	if err != nil {
		t.Fatal(err)
	}
	if shown := list.Differences[0].Text + list.Differences[1].Text + whole.Text; strings.Contains(shown, cyrillic) ||
		!strings.Contains(shown, `  * email, there: "\u0430"`+"\n"+`  * email, in the list: "ada@example.com"`) || !strings.Contains(shown, hebrew) {
		t.Errorf("got %s", shown)
	}
}

// The hash names all that's shown, so that nothing can be swapped between showing and signing.
func TestHashCoversWhatIsShown(t *testing.T) {
	seed := testkit.Seed(t)
	before := one(t, merge(t, held(t, "a", seed, promoted()))).Hash
	if again := one(t, merge(t, held(t, "a", seed, promoted()))).Hash; again != before {
		t.Error("the same change has another hash")
	}
	swapped := promoted()
	swapped.Account.Apps = map[string][]string{"notes": {}}
	if one(t, merge(t, held(t, "a", seed, swapped))).Hash == before {
		t.Error("another change has the same hash")
	}
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	newer := append(slices.Clone(seed), testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &ben}))
	if one(t, merge(t, held(t, "a", newer, promoted()))).Hash == before {
		t.Error("the same change of something else has the same hash")
	}
}

func TestSignedChangeCounts(t *testing.T) {
	seed := testkit.Seed(t)
	w := merge(t, held(t, "a", seed, promoted()))
	text, err := w.Sign(testkit.LineKey(), one(t, w))
	if err != nil {
		t.Fatal(err)
	}
	l, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, text)
	if err != nil || l.Usable(time.Now()) != nil || l.Time <= seed[len(seed)-1].Time || !l.Account.Admin {
		t.Errorf("got %+v, %v", l, err)
	}
	if left, _ := w.Changes(); len(left) != 0 {
		t.Errorf("it's asked again: %+v", left)
	}
}

// A hostile server may call itself what another one is called.
func TestBaselineComesFromTheChosenAddress(t *testing.T) {
	a, b := held(t, "a", nil), held(t, "b", nil)
	b.Name, b.Accounts[1].Admin = "a", true
	list, err := merge(t, a, b).Baseline("https://a.example.com", nil)
	if err != nil || list.list.Accounts[1].Admin {
		t.Errorf("got %+v, %v", list, err)
	}
}

// What was signed about someone while a server waited is asked about, and what never was isn't.
func TestBaselineShowsWhatItUndoes(t *testing.T) {
	a := held(t, "a", nil)
	a.Passkeys = []facts.Passkey{testkit.FakePasskey("1", "x"), testkit.FakePasskey("2", "y")}
	a.Lines = []string{testkit.Sign(t, facts.Line{Purpose: facts.RemoveAccount, Who: "2"}).Text}
	list, err := merge(t, a).Baseline("https://a.example.com", nil)
	if err != nil || len(list.Differences) != 2 {
		t.Fatalf("%+v, %v", list, err)
	}
	for _, d := range list.Differences {
		if !strings.Contains(d.Text, `account "2"`) {
			t.Errorf("got %s", d.Text)
		}
	}
}

// credential returns testkit's passkey "key" of Ada's, with this in its credential.
func credential(more string) facts.Passkey {
	p := testkit.FakePasskey("1", "key")
	p.Credential = strings.TrimSuffix(p.Credential, "}") + more + "}"
	return p
}

// A hostile portal that's chosen for a baseline may change anything about a passkey that was signed, or that another server has.
func TestBaselineShowsAnotherFormOfAPasskey(t *testing.T) {
	const flags, transport, kind = `,"flags":{"backupEligible":false}`, `,"transport":["usb"]`, `,"authenticator":{"AAGUID":"AAAA"}`
	good := credential(flags + transport + kind)
	seed := append(testkit.Seed(t), testkit.Sign(t, facts.Line{Purpose: facts.AddPasskey, Who: "1", Passkey: &good}))
	renamed, older := good, good
	renamed.Name, older.Created = "Spare", 2
	for want, changed := range map[string]facts.Passkey{
		`  * "flags", in the list: "{\"backupEligible\":true}"`: credential(strings.Replace(flags, "false", "true", 1) + transport + kind),
		`  * "transport", in the list: "[\"\\u0430\"]"`:         credential(flags + `,"transport":["\u0430"]` + kind),
		`  * "authenticator", in the list: -`:                   credential(flags + transport),
		`  * "Flags", in the list: "{\"backupEligible\":true}"`: credential(flags + transport + kind + `,"Flags":{"backupEligible":true}`),
		`  * hash, in the list: `:                               credential(`,"flags":{"backupEligible":true}` + flags + transport + kind), // of two, one is read
		`  * name, in the list: "Spare"`:                        renamed,
		`  * made, in the list: 1970-01-01T00:00:00.002Z`:       older,
	} {
		signed, unsigned, other := held(t, "a", seed), held(t, "a", nil), held(t, "b", nil)
		signed.Passkeys, unsigned.Passkeys, other.Passkeys = []facts.Passkey{changed}, []facts.Passkey{changed}, []facts.Passkey{good}
		for name, all := range map[string][]*Held{"what was signed": {signed}, "another server": {unsigned, other}} {
			list, err := merge(t, all...).Baseline(all[0].Portal, nil)
			if err != nil || len(list.Differences) != 1 || !strings.Contains(list.Differences[0].Text, want) || !strings.Contains(list.Differences[0].Text, " of account \"1\" in another form") {
				t.Errorf("%s, no %s: %+v, %v", name, want, list, err)
				continue
			}
			if d := list.Differences[0]; !list.Leave(d) || !list.Gone(d) || len(list.list.Passkeys) != 0 {
				t.Errorf("%s: it can't be left out: %s", name, d.Text)
			}
		}
	}
	same := held(t, "a", seed)
	same.Passkeys = []facts.Passkey{good}
	if list, err := merge(t, same).Baseline(same.Portal, nil); err != nil || len(list.Differences) != 0 {
		t.Errorf("the same passkey: %+v, %v", list, err)
	}
}

// Who leaves out an account isn't asked about its passkeys, and is still asked about others'.
func TestLeavingOutAnAccountTakesItsPasskeys(t *testing.T) {
	a, b := held(t, "a", nil), held(t, "b", nil)
	a.Passkeys = []facts.Passkey{testkit.FakePasskey("1", "x"), testkit.FakePasskey("2", "y")}
	b.Accounts = slices.Delete(b.Accounts, 1, 2)
	list, err := merge(t, a, b).Baseline(a.Portal, nil)
	if err != nil || len(list.Differences) != 3 || !list.Leave(list.Differences[0]) {
		t.Fatalf("%+v, %v", list, err)
	}
	for _, d := range list.Differences {
		if list.Gone(d) == strings.Contains(d.Text, `account "1"`) {
			t.Errorf("gone %v: %s", list.Gone(d), d.Text)
		}
	}
}

// quick fails if something takes far longer than it does when its time grows with what a portal sent, and not with the square of that.
// The race detector slows everything down, by how much depends on the machine, so there's no limit with it.
func quick(t *testing.T, do func()) {
	t.Helper()
	built, _ := debug.ReadBuildInfo()
	slowed := slices.Contains(built.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
	began := time.Now()
	if do(); time.Since(began) > 20*time.Second && !slowed {
		t.Errorf("it took %v", time.Since(began))
	}
}

// Whoever is asked a hundred times stops reading, and a portal says how much there is to ask and to print.
func TestBoundsWhatAPortalSends(t *testing.T) {
	answer := []byte{}
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(answer) }))
	t.Cleanup(portal.Close)
	fetch := func(h *Held) error {
		t.Helper()
		var err error
		if answer, err = json.Marshal(h); err != nil {
			t.Fatal(err)
		}
		_, err = Server{Portal: portal.URL}.Fetch(t.Context(), testkit.LineKey())
		return err
	}
	h := held(t, "a", testkit.Seed(t))
	for range store.MaxSuggested {
		h.Pending = append(h.Pending, Pending{Line: promoted(), By: "1"})
	}
	if err := fetch(h); err != nil {
		t.Errorf("as many as a server may have: %v", err)
	}
	h.Pending = append(h.Pending, h.Pending[0])
	if err := fetch(h); err == nil || !strings.Contains(err.Error(), "101 pending changes") {
		t.Errorf("one more: %v", err)
	}
	answer = []byte(`{"passkeys":[` + strings.TrimSuffix(strings.Repeat("{},", maxCommas+2), ",") + `]}`)
	if _, err := (Server{Portal: portal.URL}).Fetch(t.Context(), testkit.LineKey()); err == nil || !strings.Contains(err.Error(), "sent too much") {
		t.Errorf("many empty things: %v", err)
	}

	h = held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.Unblock, Who: "2"})
	h.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("b")}}
	for range 1000 {
		h.Lines = append(h.Lines, "nonsense")
		h.Blocks = append(h.Blocks, store.Learned{Refusal: h.Refusals[0], At: 1})
	}
	w := merge(t, h)
	if len(w.Problems) != 1 || !strings.Contains(w.Problems[0], "1000 lines that this key didn't sign") {
		t.Errorf("%d problems, the first %.200s", len(w.Problems), w.Problems)
	}
	if c := one(t, w); strings.Count(c.Text, " since ") != 1 {
		t.Errorf("one block, said a thousand times: %.500s", c.Text)
	}

	long := strings.Repeat("x", 1<<20)
	for name, pending := range map[string]Pending{
		"who asks": {Line: promoted(), By: long}, "whom it's about": {Line: facts.Line{Purpose: facts.RemoveAccount, Who: long}}, "what it does": {Line: facts.Line{Purpose: facts.Purpose(long), Who: "2"}},
	} {
		h := held(t, "a", testkit.Seed(t))
		h.Pending = []Pending{pending}
		if changes, problems := merge(t, h).Changes(); len(changes) != 0 || len(problems) != 1 || len(problems[0]) > 1000 {
			t.Errorf("%s, a megabyte long: %d changes, %.200q", name, len(changes), problems)
		}
	}
}

func TestManyRefusalsOfAPortalAreQuick(t *testing.T) {
	h := held(t, "a", testkit.Seed(t))
	for i := range MaxSize / 80 {
		h.Refusals = append(h.Refusals, facts.Refusal{Kind: facts.Block, Account: fmt.Sprint("a", i), ID: testkit.BlockID("b")})
	}
	for i := range store.MaxSuggested {
		name := fmt.Sprint("n", i)
		h.Pending = append(h.Pending, Pending{Line: facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{ID: name, Username: name, Name: name, Email: name + "@example.com"}}})
	}
	quick(t, func() {
		if changes, problems := merge(t, h).Changes(); len(changes) != store.MaxSuggested || len(problems) != 0 {
			t.Errorf("%d changes, %q", len(changes), problems)
		}
	})
}

func TestBaselineOfManyIsQuick(t *testing.T) {
	const many = 10_000
	a, b := held(t, "a", testkit.Seed(t)), held(t, "b", nil)
	for i := range many {
		id := fmt.Sprint("a", i)
		a.Accounts = append(a.Accounts, accounts.Account{ID: id, Username: id, Name: id, Email: id + "@example.com"})
		a.Passkeys = append(a.Passkeys, testkit.FakePasskey(id, id))
	}
	b.Accounts, b.Passkeys = a.Accounts, a.Passkeys[:many/2]
	w := merge(t, a, b)
	quick(t, func() {
		list, err := w.Baseline(a.Portal, nil)
		if err != nil || len(list.Differences) != many/2 {
			t.Fatalf("%+v, %v", list, err)
		}
		for _, d := range list.Differences {
			if list.Gone(d) {
				t.Fatalf("gone: %s", d.Text)
			}
		}
		if _, err := list.Change(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSameChangeAtTwoServersIsAskedOnce(t *testing.T) {
	seed := testkit.Seed(t)
	one(t, merge(t, held(t, "a", seed, promoted()), held(t, "b", seed, promoted())))
}

func TestUnblockLiftsWhatEveryServerKnows(t *testing.T) {
	seed := testkit.Seed(t)
	unblock := facts.Line{Purpose: facts.Unblock, Who: "2", Lifts: []string{"made up"}}
	a, b := held(t, "a", seed, unblock), held(t, "b", seed)
	a.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("first")}}
	b.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("other")}, {Kind: facts.Block, Account: "1", ID: testkit.BlockID("ada's")}}
	c := one(t, merge(t, a, b))
	slices.Sort(c.line.Lifts)
	if !slices.Equal(c.line.Lifts, slices.Sorted(slices.Values([]string{testkit.BlockID("first"), testkit.BlockID("other")}))) {
		t.Errorf("it lifts %q", c.line.Lifts)
	}
}

func TestWhatCantBeApproved(t *testing.T) {
	taken := accounts.Account{ID: "9", Username: "ben", Name: "Eve", Email: "eve@example.com"}
	machine := testkit.Accounts()[1]
	machine.Email, machine.Machine = "", true
	key, nobody := testkit.FakePasskey("2", "key"), testkit.FakePasskey("9", "key")
	for name, l := range map[string]facts.Line{
		"a name someone has":         {Purpose: facts.SetAccount, Account: &taken},
		"a person as a machine":      {Purpose: facts.SetAccount, Account: &machine},
		"removing nobody":            {Purpose: facts.RemoveAccount, Who: "9"},
		"unblocking who isn't":       {Purpose: facts.Unblock, Who: "2"},
		"a passkey for nobody":       {Purpose: facts.AddPasskey, Who: "9", Passkey: &nobody},
		"a passkey for someone else": {Purpose: facts.AddPasskey, Who: "1", Passkey: &key},
		"a baseline":                 {Purpose: facts.Baseline, Baseline: &facts.List{}},
		"an invite":                  {Purpose: facts.Invite, Who: "2"},
		"nothing":                    {},
	} {
		if changes, problems := merge(t, held(t, "a", testkit.Seed(t), l)).Changes(); len(changes) != 0 || len(problems) != 1 {
			t.Errorf("%s: %+v, %q", name, changes, problems)
		}
	}
	h := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key})
	h.Refusals = []facts.Refusal{{Kind: facts.RemovedPasskey, Account: "2", ID: key.Key()}}
	if changes, _ := merge(t, h).Changes(); len(changes) != 0 {
		t.Error("a passkey that was removed")
	}
}

func TestNewPasskeySaysWhatItMeans(t *testing.T) {
	key := testkit.FakePasskey("2", "key")
	c := one(t, merge(t, held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key})))
	if !strings.Contains(c.Text, "Approve only while this person is asking you now") {
		t.Errorf("got %s", c.Text)
	}
}

// A hostile server can't get something into a line that every server would then keep for ever.
func TestUnblockNamesOnlyRealBlocks(t *testing.T) {
	h := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.Unblock, Who: "2"})
	h.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: strings.Repeat("x", 1<<20)}, {Kind: facts.Block, Account: "2", ID: ""}}
	for i := range 100 {
		h.Refusals = append(h.Refusals, facts.Refusal{Kind: facts.Block, Account: "2", ID: testkit.BlockID(fmt.Sprint("b", i))})
	}
	if c := one(t, merge(t, h)); len(c.line.Lifts) != maxRefusals || !slices.Contains(c.line.Lifts, testkit.BlockID("b0")) {
		t.Errorf("lifts %d", len(c.line.Lifts))
	}
}

func TestBlockedPersonGetsNoPasskey(t *testing.T) {
	key := testkit.FakePasskey("2", "key")
	h := held(t, "a", testkit.Seed(t), facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key})
	h.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("b")}}
	if changes, problems := merge(t, h).Changes(); len(changes) != 0 || len(problems) != 1 {
		t.Errorf("%+v, %q", changes, problems)
	}
}

func TestSaysWhatItCantCount(t *testing.T) {
	ben := testkit.Accounts()[1]
	twin := accounts.Account{ID: "9", Username: ben.Username, Name: "Twin", Email: "twin@example.com"}
	key := testkit.FakePasskey("2", "key")
	lines := append(testkit.Seed(t), testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &twin}))
	w := merge(t, held(t, "a", lines, facts.Line{Purpose: facts.StartOver, Who: "2", Passkey: &key}))
	if c := one(t, w); !strings.Contains(c.Text, "aren't counted here") || strings.Contains(c.Text, "What was signed since") {
		t.Errorf("a clash: %s", c.Text)
	}
	w.Alone = true
	if c := one(t, w); !strings.Contains(c.Text, "What was signed since isn't shown here") {
		t.Errorf("a request: %s", c.Text)
	}
}

// A request says only what one server put into it. What it leaves out may be anything, and mustn't look like nothing.
func TestRequestSaysWhatsUnknown(t *testing.T) {
	ask := func(l facts.Line, lines ...facts.Line) *World {
		h := held(t, "a", lines, l)
		h.Portal, h.Accounts = "", testkit.Accounts() // which nobody signed
		w := merge(t, h)
		w.Alone = true
		return w
	}
	key := testkit.FakePasskey("2", "key")
	remove, add, over := facts.Line{Purpose: facts.RemoveAccount, Who: "2"}, facts.Line{Purpose: facts.AddPasskey, Who: "2", Passkey: &key}, facts.Line{Purpose: facts.StartOver, Who: "2", Passkey: &key}
	list := testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts()}})
	without := testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts()[:1]}})
	const silent = `account "2", which the request has nothing signed about`
	for name, tt := range map[string]struct {
		w           *World
		title, text string
	}{
		"a hostile portal leaves out Ben": {ask(promoted()), "Save " + silent, "  now: unknown\n  * name, after: \"Ben\""},
		"and about removing him":          {ask(remove), "Remove " + silent, "  now: unknown"},
		"or sends what's about others":    {ask(promoted(), testkit.Seed(t)[0]), "Save " + silent, "  now: unknown"},
		"or an old passkey of his":        {ask(promoted(), testkit.Sign(t, add)), "Save " + silent, "  now: unknown"},
		"a passkey for whoever that is":   {ask(add), "New passkey for " + silent, "How many passkeys they have now is unknown."},
		"starting over":                   {ask(over, testkit.Seed(t)...), `Start over with a new passkey for "Ben", account "2"`, "It ends their other passkeys, an unknown number, and every session."},
		"a line of his own":               {ask(promoted(), testkit.Seed(t)...), `Change "Ben", account "2"`, "  * admin, now: no\n  * admin, after: yes"},
		"a baseline with him":             {ask(promoted(), list), `Change "Ben", account "2"`, "  * admin, now: no\n  * admin, after: yes"},
		"a baseline without him":          {ask(promoted(), without), `New account "2"`, "  now: no such account\n  * name, after: \"Ben\""},
		"he was removed":                  {ask(promoted(), append(testkit.Seed(t), testkit.Sign(t, remove))...), `New account "2"`, "  now: no such account"},
	} {
		if c := one(t, tt.w); c.Title != tt.title || !strings.Contains(c.Text, tt.text) {
			t.Errorf("%s: %s\n%s", name, c.Title, c.Text)
		}
	}
	for name, w := range map[string]*World{"removing nobody": ask(remove, without), "a passkey for nobody": ask(add, without)} {
		if changes, problems := w.Changes(); len(changes) != 0 || len(problems) != 1 {
			t.Errorf("%s: %+v, %q", name, changes, problems)
		}
	}
}

func TestSaysForWhichDeployment(t *testing.T) {
	a := held(t, "a", testkit.Seed(t), promoted())
	if c := one(t, merge(t, a)); !strings.Contains(c.Text, `For the deployment "`+testkit.RPID+`"`) {
		t.Errorf("got %s", c.Text)
	}
	list, err := merge(t, a).Baseline(a.Portal, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := list.Change(); err != nil || !strings.Contains(c.Text, `For the deployment "`+testkit.RPID+`"`) {
		t.Errorf("got %+v, %v", c, err)
	}
}

func TestRequestWaitsAsLongAsItsChange(t *testing.T) {
	for age, ok := range map[time.Duration]bool{0: true, 29 * time.Minute: true, 31 * time.Minute: false, -2 * time.Minute: false} {
		h := held(t, "a", testkit.Seed(t))
		h.Portal, h.Now = "", time.Now().Add(-age).UnixMilli()
		if _, err := Merge(testkit.LineKey().Public(), []*Held{h}, time.Now()); (err == nil) != ok {
			t.Errorf("%s: %v", age, err)
		}
	}
}

func TestShowHidesNothing(t *testing.T) {
	for text, want := range map[string]string{
		"Zoë Ünal": `"Zoë Ünal"`, "a\u3164": `"a\U00003164"`, "a\u2800": `"a\U00002800"`, "a\ufe0f": `"a\U0000fe0f"`, "a   b": `"a \U00000020\U00000020b"`,
	} {
		if got := show(text); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// A renamed account mustn't lock out someone who had nothing to do with an earlier clash.
func TestClashDoesntMove(t *testing.T) {
	lines := testkit.Seed(t)
	ben := testkit.Accounts()[1]
	twin := accounts.Account{ID: "9", Username: ben.Username, Name: "Twin", Email: "twin@example.com"}
	lines = append(lines, testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &twin}))
	ben.Username = testkit.Accounts()[0].Username
	if changes, problems := merge(t, held(t, "a", lines, facts.Line{Purpose: facts.SetAccount, Account: &ben})).Changes(); len(changes) != 0 || len(problems) != 1 {
		t.Errorf("%+v, %q", changes, problems)
	}
	ben.Username = "benjamin"
	one(t, merge(t, held(t, "a", lines, facts.Line{Purpose: facts.SetAccount, Account: &ben})))
}

// A server without a portal isn't asked. All that's taken from it is the ID of its wait, as the chosen one heard it.
func TestBaselineWithoutAServer(t *testing.T) {
	a := held(t, "a", nil)
	a.Peers, a.Wait, a.PeerWaits = []string{"b", "c", "d"}, "wait-a", map[string]string{"b": "wait-b", "c": ""}
	sign := func() (*Baseline, *Change) {
		list, err := merge(t, a).Baseline(a.Portal, []string{"b", "c", "d"})
		if err != nil {
			t.Fatal(err)
		}
		c, err := list.Change()
		if err != nil {
			t.Fatal(err)
		}
		return list, c
	}
	list, c := sign()
	if got := c.line.Baseline; !slices.Equal(got.Waits, []string{"wait-a", "wait-b"}) || len(got.Accounts) != 3 || len(list.Differences) != 0 || !slices.Equal(list.Unheard, []string{"d"}) {
		t.Errorf("got %+v, %+v", got, list)
	}
	if !strings.Contains(c.Text, `"b" wasn't asked`) || !strings.Contains(c.Text, `"c" wasn't asked`) || !strings.Contains(c.Text, `"d" was never heard`) || strings.Contains(c.Text, "wait-b") {
		t.Errorf("got %s", c.Text)
	}
	a.PeerWaits["b"] = ""
	if _, again := sign(); again.Hash != c.Hash {
		t.Error("that server can stop the list for ever by ending its wait")
	}
	a.PeerWaits["b"] = "another"
	if _, again := sign(); again.Hash != c.Hash || again.line.Baseline.Waits[1] != "another" {
		t.Error("that server can stop the list for ever by changing its wait")
	}
}

// An earlier list was signed too, also if no server waited for it.
func TestBaselineAfterAnother(t *testing.T) {
	a := held(t, "a", []facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: testkit.Accounts()}})})
	a.Passkeys = []facts.Passkey{testkit.FakePasskey("1", "x")}
	list, err := merge(t, a).Baseline(a.Portal, nil)
	if err != nil || len(list.Differences) != 1 {
		t.Errorf("%+v, %v", list, err)
	}
}

func TestMergeRefuses(t *testing.T) {
	seed := testkit.Seed(t)
	other := held(t, "b", nil)
	other.RPID = "example.org"
	late := held(t, "a", seed)
	late.Now -= (2 * time.Minute).Milliseconds()
	for name, all := range map[string][]*Held{"nobody": nil, "two deployments": {held(t, "a", seed), other}, "a clock that differs from all": {late}} {
		if _, err := Merge(testkit.LineKey().Public(), all, time.Now()); err == nil {
			t.Error(name)
		}
	}
	// One server that lies about the time mustn't stop anyone.
	if _, err := Merge(testkit.LineKey().Public(), []*Held{late, held(t, "b", seed)}, time.Now()); err != nil {
		t.Error(err)
	}
	w := merge(t, held(t, "a", seed))
	for portal, ok := range map[string]bool{testkit.Portal: true, "https://example.com": true, "https://example.org": false, "https://notexample.com": false} {
		if err := w.InDomain(portal); (err == nil) != ok {
			t.Errorf("%s: %v", portal, err)
		}
	}
}

func TestBaseline(t *testing.T) {
	a, b := held(t, "a", nil), held(t, "b", nil)
	a.Peers, b.Peers, a.Wait, b.Wait = []string{"b"}, []string{"a", "c"}, "wait-a", "wait-b"
	a.Passkeys = []facts.Passkey{testkit.FakePasskey("1", "x"), testkit.FakePasskey("2", "y")}
	b.Passkeys = a.Passkeys[:1]
	eve := accounts.Account{ID: "4", Username: "eve", Name: "Eve", Email: "eve@example.com"}
	a.Accounts = append(a.Accounts, eve)
	if _, err := merge(t, a, b).Baseline("https://a.example.com", nil); err == nil || !strings.Contains(err.Error(), `--without "c"`) {
		t.Errorf("a server that didn't answer: %v", err)
	}
	if _, err := merge(t, a, b).Baseline("https://c.example.com", []string{"c"}); err == nil {
		t.Error("the list of a server that didn't answer")
	}
	w := merge(t, a, b)
	list, err := w.Baseline("https://a.example.com", []string{"c"})
	if err != nil || len(list.Differences) != 2 {
		t.Fatalf("%+v, %v", list, err)
	}
	all, err := list.Change()
	if err != nil || all.line.Baseline.Waits[0] != "wait-a" || all.line.Baseline.Waits[1] != "wait-b" || len(all.line.Baseline.Accounts) != 4 {
		t.Fatalf("%+v, %v", all, err)
	}
	for _, d := range list.Differences {
		if !list.Leave(d) || !list.Gone(d) {
			t.Errorf("can't leave out: %s", d.Text)
		}
	}
	less, err := list.Change()
	if err != nil || less.Hash == all.Hash || len(less.line.Baseline.Accounts) != 3 || len(less.line.Baseline.Passkeys) != 1 {
		t.Errorf("%+v, %v", less, err)
	}

	// What only the other one has can't be left out, since nothing of it goes in.
	list, err = w.Baseline("https://b.example.com", []string{"c"})
	if err != nil || len(list.Differences) != 2 || list.Leave(list.Differences[0]) {
		t.Errorf("%+v, %v", list, err)
	}
	if !w.Same(merge(t, a, b)) {
		t.Error("another look finds something else")
	}
	changed := held(t, "b", nil)
	changed.Peers, changed.Wait, changed.Passkeys = b.Peers, b.Wait, a.Passkeys
	quiet := held(t, "b", testkit.Seed(t))
	noisy := new(*quiet)
	noisy.Refusals = []facts.Refusal{{Kind: facts.Block, Account: "2", ID: testkit.BlockID("more")}}
	if !merge(t, quiet).Same(merge(t, noisy)) {
		t.Error("a server can stop a baseline by blocking someone each time")
	}
	if merge(t, a, changed).Same(w) {
		t.Error("a change between looking and signing goes unnoticed")
	}
}

func TestParseServer(t *testing.T) {
	for text, ok := range map[string]bool{
		"https://account.example.com": true, "https://account.example.com/": true, "https://account.example.com=http://localhost:8080": true,
		"https://account.example.com=http://127.0.0.1:8080": true, "http://account.localhost:8080": true, "https://account.example.com=https://other.example.net": true,
		"https://account.example.com=http://host.containers.internal:8080": true, "https://account.example.com=http://evil.internal:8080": false,
		"http://account.example.com": false, "https://account.example.com=http://example.net": false, "https://account.example.com/path": false,
		"account.example.com": false, "": false, "https://u:p@account.example.com": false, "ftp://localhost": false,
	} {
		if s, err := ParseServer(text); (err == nil) != ok {
			t.Errorf("%q: %+v, %v", text, s, err)
		}
	}
}

func TestRequest(t *testing.T) {
	text, err := WriteRequest(*held(t, "a", testkit.Seed(t), promoted()))
	if err != nil {
		t.Fatal(err)
	}
	read, err := ReadRequest(text[:50] + "\n  " + text[50:] + "\n")
	if err != nil {
		t.Fatal(err)
	}
	one(t, merge(t, read))
	// One that 0.6 would drop something from isn't a request to it.
	more := held(t, "a", testkit.Seed(t), promoted())
	more.Pending[0].Needs = []string{"colour"}
	if newer, err := WriteRequest(*more); err != nil || strings.HasPrefix(newer, requestPrefix) {
		t.Errorf("got %.30q, %v", newer, err)
	} else if read, err := ReadRequest(newer); err != nil {
		t.Error(err)
	} else {
		refuses(t, "a request", "a newer symbolon approve", read)
	}
	if _, err := ReadRequest("symbolon-request-v3.e30"); err == nil || !strings.Contains(err.Error(), "update this command") {
		t.Errorf("a later one: %v", err)
	}
	for _, bad := range []string{"", "nonsense", text[1:], text[:len(text)-10], requestPrefix} {
		if _, err := ReadRequest(bad); err == nil {
			t.Errorf("%.30q", bad)
		}
	}
}
