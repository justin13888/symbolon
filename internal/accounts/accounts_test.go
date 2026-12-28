package accounts

import (
	"crypto/ed25519"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

// at returns the secret alone, for these servers.
func at(s Secret, servers ...string) []Secret {
	s.Servers = servers
	return []Secret{s}
}

// newKey returns the public half of a new key.
func newKey() Key {
	public, _, _ := ed25519.GenerateKey(nil)
	return NewKey(public)
}

// privateKey is one from RFC 8037, appendix A.1, which must never get into an account.
const privateKey Key = `{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`

// An error goes to logs and pages, so it can't have what was pasted by mistake.
func TestPrivateKeyIsNotRepeated(t *testing.T) {
	a := Account{ID: "2", Username: "backup", Name: "Backup", Machine: true, Keys: []Key{privateKey}}
	if err := a.Check(); err == nil || strings.Contains(err.Error(), "nWGxne") {
		t.Errorf("got %v", err)
	}
	if a.Keys[0].Name() != "" || Key("x").Name() != "" {
		t.Error("what's no key has a name")
	}
	if key := newKey(); len(key.Text()) != 43 || len(key.Name()) != 12 || !strings.Contains(string(key), `"x":"`+key.Name()) {
		t.Errorf("%s is called %s", key, key.Name())
	}
}

func TestCheckAccount(t *testing.T) {
	_, kept := NewSecret(time.Now().Add(time.Hour))
	person := Account{ID: "1", Username: "ada", Name: "Ada", Email: "ada@example.com"}
	machine := Account{ID: "2", Username: "backup", Name: "Backup", Machine: true, Secrets: []Secret{kept}}
	signs, key := machine, newKey()
	signs.Secrets, signs.Keys = nil, []Key{key}
	for name, tt := range map[string]struct {
		account Account
		change  func(*Account)
		ok      bool
	}{
		"a person":                     {person, func(*Account) {}, true},
		"a machine":                    {machine, func(*Account) {}, true},
		"no ID":                        {person, func(a *Account) { a.ID = "" }, false},
		"an ID with a separator":       {person, func(a *Account) { a.ID = "1:2" }, false},
		"the longest ID":               {person, func(a *Account) { a.ID = strings.Repeat("x", 64) }, true},
		"a longer one":                 {person, func(a *Account) { a.ID = strings.Repeat("x", 65) }, false},
		"an ID that isn't ASCII":       {person, func(a *Account) { a.ID = "\u0430" }, false},
		"a username like an email":     {person, func(a *Account) { a.Username = "ada@example.com" }, false},
		"a username in capitals":       {person, func(a *Account) { a.Username = "Ada" }, false},
		"no name":                      {person, func(a *Account) { a.Name = "" }, false},
		"a person without an email":    {person, func(a *Account) { a.Email = "" }, false},
		"a person with a secret":       {person, func(a *Account) { a.Secrets = []Secret{kept} }, false},
		"a machine that is an admin":   {machine, func(a *Account) { a.Admin = true }, false},
		"a machine with an email":      {machine, func(a *Account) { a.Email = "ada@example.com" }, false},
		"a secret instead of its hash": {machine, func(a *Account) { a.Secrets = []Secret{{Hash: "hunter2", Expires: kept.Expires}} }, false},
		"a secret that never ends":     {machine, func(a *Account) { a.Secrets = []Secret{{Hash: kept.Hash}} }, false},
		"a person who calls from":      {person, func(a *Account) { a.From = []string{Anywhere} }, false},
		"a machine from anywhere":      {machine, func(a *Account) { a.From = []string{Anywhere} }, true},
		"from addresses and networks":  {machine, func(a *Account) { a.From = []string{"192.0.2.1", "10.0.0.0/8", "2001:db8::/32"} }, true},
		"from anywhere and an address": {machine, func(a *Account) { a.From = []string{Anywhere, "192.0.2.1"} }, false},
		"from every address there is":  {machine, func(a *Account) { a.From = []string{"0.0.0.0/0"} }, false},
		"from every newer address":     {machine, func(a *Account) { a.From = []string{"::/0"} }, false},
		"an address that's a network":  {machine, func(a *Account) { a.From = []string{"10.0.0.5/8"} }, false},
		"from a mapped address":        {machine, func(a *Account) { a.From = []string{"::ffff:192.0.2.1"} }, false},
		"from an address with a zone":  {machine, func(a *Account) { a.From = []string{"fe80::1%eth0"} }, false},
		"from a name":                  {machine, func(a *Account) { a.From = []string{"backup.example.com"} }, false},
		"from nothing":                 {machine, func(a *Account) { a.From = []string{""} }, false},
		"a secret for two servers":     {machine, func(a *Account) { a.Secrets = at(kept, "auth.example.com", "auth2.example.com:9444") }, true},
		"a secret for an odd host":     {machine, func(a *Account) { a.Secrets = at(kept, "my_auth.example.com") }, true},
		"a secret for a path":          {machine, func(a *Account) { a.Secrets = at(kept, "auth.example.com/x") }, false},
		"a secret for someone at one":  {machine, func(a *Account) { a.Secrets = at(kept, "ada@auth.example.com") }, false},
		"a secret for a URL":           {machine, func(a *Account) { a.Secrets = at(kept, "https://auth.example.com") }, false},
		"a secret for no name":         {machine, func(a *Account) { a.Secrets = at(kept, "") }, false},
		"a machine with a key":         {signs, func(*Account) {}, true},
		"with two keys":                {signs, func(a *Account) { a.Keys = []Key{key, newKey()} }, true},
		"with one key twice":           {signs, func(a *Account) { a.Keys = []Key{key, key} }, false},
		"a secret beside the key":      {signs, func(a *Account) { a.Secrets = []Secret{kept} }, false},
		"a key that needs no proof":    {signs, func(a *Account) { a.LegacyWithoutDPoP = true }, false},
		"secrets by choice":            {machine, func(a *Account) { a.LegacyWithoutDPoP = true }, true},
		"a person with a key":          {person, func(a *Account) { a.Keys = []Key{key} }, false},
		"a person without DPoP":        {person, func(a *Account) { a.LegacyWithoutDPoP = true }, false},
		"no key":                       {signs, func(a *Account) { a.Keys = []Key{""} }, false},
		"a key that says more":         {signs, func(a *Account) { a.Keys = []Key{key[:len(key)-1] + `,"kid":"x"}`} }, false},
		"a key in another form":        {signs, func(a *Account) { a.Keys = []Key{" " + key} }, false},
		"a private key":                {signs, func(a *Account) { a.Keys = []Key{privateKey} }, false},
		"a key of another kind":        {signs, func(a *Account) { a.Keys = []Key{`{"kty":"oct","k":"AAAA"}`} }, false},
		"too much":                     {person, func(a *Account) { a.Attributes = map[string]string{"x": strings.Repeat("x", maxSize)} }, false},
	} {
		tt.change(&tt.account)
		if err := tt.account.Check(); (err == nil) != tt.ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestSecret(t *testing.T) {
	const here = "auth.example.com"
	old, ended := NewSecret(time.Now().Add(-time.Second))
	text, kept := NewSecret(time.Now().Add(time.Hour))
	named, there := NewSecret(time.Now().Add(time.Hour))
	there.Servers = []string{"auth2.example.com"}
	a := Account{Secrets: []Secret{ended, kept, there}}
	for name, tt := range map[string]struct {
		text  string
		found *Secret
		works bool
	}{
		"right": {text, &a.Secrets[1], true}, "ended": {old, &a.Secrets[0], false}, "another server's": {named, &a.Secrets[2], false},
		"its own hash": {kept.Hash, nil, false}, "empty": {"", nil, false},
	} {
		if got := a.Secret(tt.text); got != tt.found || a.HasSecret(hash(tt.text), here) != tt.works {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	if !a.HasSecret(there.Hash, "auth2.example.com") {
		t.Error("a secret doesn't work where it's for")
	}
	if (&Account{}).Secret("") != nil {
		t.Error("an account without secrets accepts an empty one")
	}
}

// What was signed before goes on, but nothing new may be as weak.
func TestCheckNew(t *testing.T) {
	_, soon := NewSecret(time.Now().Add(MaxSecret))
	_, late := NewSecret(time.Now().Add(MaxSecret + time.Hour))
	machine := func(from []string, secrets ...Secret) *Account {
		return &Account{Machine: true, From: from, Secrets: secrets}
	}
	named := func(s Secret) Secret { return at(s, "auth.example.com")[0] }
	anywhere, later := []string{Anywhere}, late
	later.Expires = late.Expires.Add(time.Second)
	for name, tt := range map[string]struct {
		a, old         *Account
		before, onward bool
	}{
		"a person":                       {&Account{}, nil, true, true},
		"all of it":                      {machine(anywhere, named(soon)), nil, true, true},
		"no secret":                      {machine(anywhere), nil, true, true},
		"says nothing":                   {machine(nil, soon), nil, true, false},
		"says nothing, as before":        {machine(nil, soon), machine(nil, soon), true, false},
		"not where it calls from":        {machine(nil, named(soon)), nil, true, false},
		"not where one works":            {machine(anywhere, named(soon), soon), nil, true, false},
		"too long":                       {machine(anywhere, named(late)), nil, false, false},
		"too long, beside another":       {machine(anywhere, named(late)), machine(nil, soon), false, false},
		"too long, as before":            {machine(anywhere, named(late)), machine(nil, late), true, true},
		"too long, and longer":           {machine(anywhere, named(later)), machine(nil, late), false, false},
		"too long, but less than before": {machine(anywhere, named(late)), machine(nil, later), true, true},
	} {
		for readable, want := range map[bool]bool{false: tt.before, true: tt.onward} {
			if err := tt.a.CheckNew(tt.old, readable, false); (err == nil) != want {
				t.Errorf("%s, readable %v: %v", name, readable, err)
			}
		}
	}
	// Once there can be keys, secrets are someone's choice.
	plain, chosen, signs := machine(anywhere, named(soon)), machine(anywhere, named(soon)), machine(anywhere)
	chosen.LegacyWithoutDPoP, signs.Keys = true, []Key{newKey()}
	if plain.CheckNew(plain, true, true) == nil || chosen.CheckNew(nil, true, true) != nil || signs.CheckNew(nil, true, true) != nil {
		t.Error("only secrets need the word for them")
	}
	if signs.From = nil; signs.CheckNew(nil, true, true) == nil {
		t.Error("a machine with a key doesn't say where it calls from")
	}
}

// What scanners look for must stay as docs/deployment.md has it.
func TestNewSecretsHaveAPrefix(t *testing.T) {
	text, kept := NewSecret(time.Now().Add(time.Hour))
	if !regexp.MustCompile(`^symbolon_secret_[A-Z2-7]{52}$`).MatchString(text) || !strings.HasPrefix(kept.Hash, kept.Name()) || len(kept.Name()) != 12 {
		t.Errorf("got %d letters, called %s", len(text), kept.Name())
	}
	old := strings.TrimPrefix(text, secretPrefix)
	if (&Account{Secrets: []Secret{{Hash: hash(old), Expires: kept.Expires}}}).Secret(old) == nil {
		t.Error("one from before the prefix doesn't work")
	}
}

func TestMachineWarnings(t *testing.T) {
	_, soon := NewSecret(time.Now().Add(time.Hour))
	_, late := NewSecret(time.Now().AddDate(3, 0, 0))
	_, ended := NewSecret(time.Now().Add(-time.Hour))
	named := func(s Secret) Secret { return at(s, "auth.example.com")[0] }
	for name, tt := range map[string]struct {
		account Account
		want    []string
	}{
		"a person":        {Account{}, nil},
		"the best":        {Account{Machine: true, From: []string{"192.0.2.1"}, Keys: []Key{newKey()}}, nil},
		"a stolen key":    {Account{Machine: true, From: []string{Anywhere}, Keys: []Key{newKey()}}, []string{"lets a stolen key work from anywhere"}},
		"only ended ones": {Account{Machine: true, From: []string{"192.0.2.1"}, Secrets: []Secret{ended}}, nil},
		"by choice":       {Account{Machine: true, From: []string{"192.0.2.1"}, Secrets: []Secret{named(soon), ended}, LegacyWithoutDPoP: true}, []string{"secrets in place of keys"}},
		"one from before": {Account{Machine: true, Secrets: []Secret{late}}, []string{"doesn't say where", "secrets in place of keys", late.Name() + " names no servers", late.Name() + " works until"}},
		"anywhere":        {Account{Machine: true, From: []string{Anywhere}, Secrets: []Secret{named(soon)}}, []string{`from = ["anywhere"]`, "secrets in place of keys"}},
	} {
		got := tt.account.Warnings()
		if len(got) != len(tt.want) {
			t.Fatalf("%s: %q", name, got)
		}
		for i, want := range tt.want {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: %q", name, got[i])
			}
		}
	}
}

func TestCallsFrom(t *testing.T) {
	listed := Account{From: []string{"192.0.2.1", "10.0.0.0/8", "2001:db8::/32"}}
	for client, want := range map[string]bool{
		"192.0.2.1": true, "10.255.0.1": true, "2001:db8::1": true, "192.0.2.2": false, "11.0.0.1": false, "2001:db9::1": false, "": false,
	} {
		from, _ := netip.ParseAddr(client)
		if got := listed.CallsFrom(from); got != want {
			t.Errorf("%q: %v", client, got)
		}
		if !(&Account{}).CallsFrom(from) || !(&Account{From: []string{Anywhere}}).CallsFrom(from) {
			t.Errorf("%q is somewhere", client)
		}
	}
}

// Either end would count, and whoever approves the account would be shown only one.
func TestSecretIsThereOnce(t *testing.T) {
	_, s := NewSecret(time.Now().Add(time.Hour))
	longer := Secret{Hash: s.Hash, Expires: s.Expires.AddDate(50, 0, 0)}
	robot := Account{ID: "3", Username: "robot", Name: "Robot", Machine: true, Secrets: []Secret{s}}
	if err := robot.Check(); err != nil {
		t.Fatal(err)
	}
	robot.Secrets = []Secret{longer, s}
	if robot.Check() == nil {
		t.Error("one secret has two ends")
	}
}
