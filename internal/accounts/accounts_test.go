package accounts

import (
	"strings"
	"testing"
	"time"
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

// Either end would count, and whoever approves the account would be shown only one.
func TestSecretIsThereOnce(t *testing.T) {
	_, s := NewSecret(time.Now().Add(time.Hour))
	longer := Secret{s.Hash, s.Expires.AddDate(50, 0, 0)}
	robot := Account{ID: "3", Username: "robot", Name: "Robot", Machine: true, Secrets: []Secret{s}}
	if err := robot.Check(); err != nil {
		t.Fatal(err)
	}
	robot.Secrets = []Secret{longer, s}
	if robot.Check() == nil {
		t.Error("one secret has two ends")
	}
}
