package facts_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// fields adds the path of every field that a type has in JSON.
func fields(t reflect.Type, path string, all map[string]bool) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		fields(t.Elem(), path, all)
	case reflect.Struct:
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				all[path+name] = true
				fields(t.Field(i).Type, path+name+".", all)
			}
		}
	}
}

// A field that 0.6 drops must be a feature, or some server or approver would drop it without a word.
func TestEveryFieldSince06IsAFeature(t *testing.T) {
	account := []string{"id", "username", "name", "email", "admin", "machine", "secrets", "secrets.hash", "secrets.expires", "apps", "attributes"}
	passkey := []string{"id", "person", "name", "credential", "created"}
	// What came later, with the feature's name.
	want := map[string]string{}
	for _, name := range []string{"audience", "purpose", "who", "account", "passkey", "lifts", "baseline", "baseline.accounts", "baseline.passkeys", "baseline.waits", "replace", "id", "time", "expires"} {
		want[name] = ""
	}
	for _, name := range account {
		want["account."+name], want["baseline.accounts."+name] = "", ""
	}
	for _, name := range passkey {
		want["passkey."+name], want["baseline.passkeys."+name] = "", ""
	}
	for _, name := range []string{"from", "secrets.servers"} {
		want["account."+name], want["baseline.accounts."+name] = facts.Restricted, facts.Restricted
	}
	for _, name := range []string{"keys", "legacy_without_dpop"} {
		want["account."+name], want["baseline.accounts."+name] = facts.Keys, facts.Keys
	}
	have := map[string]bool{}
	fields(reflect.TypeFor[facts.Line](), "", have)
	for name := range have {
		feature, listed := want[name]
		if !listed || feature != "" && !slices.ContainsFunc(facts.Features, func(f facts.Feature) bool { return f.Name == feature }) {
			t.Errorf("0.6 can't read %s: add it to Features, then here with that name", name)
		}
	}
	for name := range want {
		if !have[name] {
			t.Errorf("%s is gone, which 0.6 needs", name)
		}
	}
}

// Whatever is unknown, and wherever it is, is noticed. The rest counts as before.
func TestPartial(t *testing.T) {
	people, passkey := testkit.Accounts(), testkit.FakePasskey("1", "x")
	list := facts.Line{Purpose: facts.Baseline, Baseline: &facts.List{Accounts: people, Passkeys: []facts.Passkey{passkey}}}
	for name, tt := range map[string]struct {
		line    facts.Line
		after   string
		partial int // accounts that would lose something
	}{
		"a line":                  {facts.Line{Purpose: facts.SetAccount, Account: &people[0]}, "{", 1},
		"its account":             {facts.Line{Purpose: facts.SetAccount, Account: &people[0]}, `"account":{`, 1},
		"its secret":              {facts.Line{Purpose: facts.SetAccount, Account: &people[2]}, `"secrets":[{`, 1},
		"a line with a passkey":   {facts.Line{Purpose: facts.AddPasskey, Who: "1", Passkey: &passkey}, "{", 0},
		"its passkey":             {facts.Line{Purpose: facts.AddPasskey, Who: "1", Passkey: &passkey}, `"passkey":{`, 0},
		"a removal":               {facts.Line{Purpose: facts.RemoveAccount, Who: "1"}, "{", 0},
		"a baseline":              {list, `"baseline":{`, 3},
		"an account in a list":    {list, `"accounts":[{`, 1},
		"a passkey in a baseline": {list, `"passkeys":[{`, 0},
	} {
		whole := testkit.Sign(t, tt.line)
		if again, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, whole.Text); err != nil || again.Partial || again.Unread() {
			t.Errorf("%s without anything new: %+v, %v", name, again, err)
		}
		l, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, testkit.Newer(t, tt.line, tt.after))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		set := facts.Set{Lines: []facts.Line{*l}}
		partial := 0
		for _, a := range set.State().Accounts {
			if a.Partial {
				partial++
			}
		}
		if !l.Partial || !set.Partial() || partial != tt.partial || l.Content() != whole.Content() {
			t.Errorf("%s: partial %v, and %d accounts, in %+v", name, l.Partial, partial, l)
		}
	}
}

// Another one's words are never kept, and neither are more names than there are.
func TestKeptOfWhatOthersSay(t *testing.T) {
	name := testkit.AsFeature(t)
	many := slices.Repeat([]string{name, "Call this number"}, 1000)
	for said, want := range map[string]string{
		"v0.7.0": "v0.7.0", "v12.0.3-rc.1": "v12.0.3-rc.1", "dev": "dev", "": "",
		"v0.7": "", "0.7.0": "", "v0.7.0 call this number": "", "v0.7.0\n": "", "v" + strings.Repeat("9", 100) + ".0.0": "",
	} {
		if got := (facts.Says{Version: said, Reads: many}).Kept(); got.Version != want || !slices.Equal(got.Reads, []string{name}) {
			t.Errorf("%q: got %+v", said, got)
		}
	}
	if raw, err := json.Marshal(facts.Say("v0.7.0")); err != nil || string(raw) != `{"version":"v0.7.0","reads":["symbolon-line-v2","symbolon-line-v3","machine-keys","attributes"]}` {
		t.Errorf("it says %s, %v", raw, err)
	}
}

func TestOneMinorVersionApart(t *testing.T) {
	for pair, want := range map[[2]string]bool{
		{"", "v0.6.1"}: false, {"", "v0.7.0-rc.2"}: false, {"", "v0.8.0"}: true, {"v0.7.3", "v0.7.0"}: false, {"v0.7.0", "v0.8.0"}: false,
		{"v0.7.0", "v0.9.0"}: true, {"v0.9.0", "v0.7.0"}: false, {"v0.12.0", "v1.0.0"}: false, {"v0.12.0", "v1.1.0"}: true, {"v1.0.0", "v0.12.0"}: false,
		{"dev", "v0.9.0"}: false, {"v0.7.0", "dev"}: false, {"nonsense", "v0.9.0"}: false,
	} {
		if got := (facts.Says{Version: pair[0]}).Behind(pair[1]); got != want {
			t.Errorf("%q beside %q: %v", pair[0], pair[1], got)
		}
	}
}

func TestNeeds(t *testing.T) {
	name := testkit.AsFeature(t)
	people := testkit.Accounts()
	with, without := facts.Line{Account: &people[0]}, facts.Line{Account: &people[1]}
	list := facts.Line{Baseline: &facts.List{Accounts: people}}
	if got := facts.Needs(without); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	for _, l := range []facts.Line{with, list} {
		needs := facts.Needs(without, l)
		if !slices.Equal(needs, []string{name}) || !(facts.Says{}).Lacks(needs) || facts.Say("").Lacks(needs) {
			t.Errorf("got %q", needs)
		}
	}
}
