package accounts

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

func TestCheckAccount(t *testing.T) {
	_, kept := NewSecret(time.Now().Add(time.Hour))
	person := Account{ID: "1", Username: "ada", Name: "Ada", Email: "ada@example.com"}
	machine := Account{ID: "2", Username: "backup", Name: "Backup", Machine: true, Secrets: []Secret{kept}}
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
		"a secret instead of its hash": {machine, func(a *Account) { a.Secrets = []Secret{{"hunter2", kept.Expires}} }, false},
		"a secret that never ends":     {machine, func(a *Account) { a.Secrets = []Secret{{Hash: kept.Hash}} }, false},
		"too much":                     {person, func(a *Account) { a.Attributes = map[string]string{"x": strings.Repeat("x", maxSize)} }, false},
	} {
		tt.change(&tt.account)
		if err := tt.account.Check(); (err == nil) != tt.ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestTOML(t *testing.T) {
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for want, a := range map[string]Account{
		`id = "1"
username = "ada"
name = "Ada \"Countess\" Lovelace"
email = "ada@example.com"
admin = true

[apps]
mail = []
notes = ["editor", "owner"]

[attributes]
matrix_id = "@ada:example.com"
"odd key" = "=[x]"
`: {
			ID: "1", Username: "ada", Name: `Ada "Countess" Lovelace`, Email: "ada@example.com", Admin: true,
			Apps:       map[string][]string{"notes": {"editor", "owner"}, "mail": {}},
			Attributes: map[string]string{"matrix_id": "@ada:example.com", "odd key": "=[x]"},
		},
		`id = "2"
username = "backup"
name = "Backup"
machine = true

[[secrets]]
hash = "aa"
expires = 2027-01-01T00:00:00Z

[[secrets]]
hash = "bb"
expires = 2027-01-01T00:00:00Z

[apps]
notes = ["reader"]
`: {
			ID: "2", Username: "backup", Name: "Backup", Machine: true, Secrets: []Secret{{"aa", expires}, {"bb", expires}},
			Apps: map[string][]string{"notes": {"reader"}},
		},
	} {
		got, err := a.TOML()
		if err != nil || got != want {
			t.Errorf("%v, got:\n%s\nwant:\n%s", err, got, want)
		}
		var back Account
		if _, err := toml.Decode(got, &back); err != nil || !reflect.DeepEqual(back, a) {
			t.Errorf("%v, read back as %+v, want %+v", err, back, a)
		}
	}
}

func TestSecret(t *testing.T) {
	old, ended := NewSecret(time.Now().Add(-time.Second))
	text, kept := NewSecret(time.Now().Add(time.Hour))
	a := Account{Secrets: []Secret{ended, kept}}
	for name, tt := range map[string]struct {
		text string
		ok   bool
	}{"right": {text, true}, "ended": {old, false}, "its own hash": {kept.Hash, false}, "empty": {"", false}} {
		if got, ok := a.Secret(tt.text); ok != tt.ok || ok != (got == kept.Hash) {
			t.Errorf("%s: got %q, %v", name, got, ok)
		}
	}
	if _, ok := (&Account{}).Secret(""); ok {
		t.Error("an account without secrets accepts an empty one")
	}
}
