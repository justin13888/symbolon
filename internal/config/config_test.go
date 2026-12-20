package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
)

const people = `
[[person]]
id = "1"
username = "ada"
name = "Ada"
email = "ada@example.com"
apps = { notes = ["editor"] }
`

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 3072)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	signing := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	recovery, _ := hybrid.GenerateKey()
	sync, _ := hybrid.GenerateKey()

	valid := `
issuer = "https://auth.example.com"
rp_id = "example.com"
session = "12h"
database = "symbolon.db"
people = "DIR/people.toml"
signing_keys = ["DIR/signing.pem"]
[brand]
name = "Example"
[portal]
url = "https://account.example.com"
recovery_key = "` + recovery.Public().String() + `"
[portal.replica]
issuer = "https://auth2.example.com"
url = "http://10.0.0.2:9090/snapshot"
key = "DIR/sync.key"
[[app]]
id = "notes"
name = "Notes"
secret = "DIR/secret"
redirect_uris = ["https://notes.example.com/callback"]
`
	tests := []struct {
		name, old, new, people, want string
	}{
		{"valid", "", "", people, ""},
		{"unknown setting", `rp_id`, "typo = 1\nrp_id", people, "unknown setting typo"},
		{"no session length", `session = "12h"`, "", people, "session is required"},
		{"plain http", "https://auth", "http://auth", people, "must use https"},
		{"issuer with a path", "auth.example.com", "auth.example.com/x", people, "scheme and host only"},
		{"outside rp_id", "auth.example.com", "auth.badexample.com", people, "isn't under rp_id"},
		{"portal is the issuer", "https://account.", "https://auth.", people, "must differ"},
		{"portal and replica", "[[app]]", "[replica]\nkey = \"\"\n[[app]]", people, "exactly one"},
		{"bad accent", `name = "Example"`, "name = \"Example\"\naccent = \"red;\"", people, "brand.accent"},
		{"http redirect", "https://notes", "http://notes", people, "must be an https URL"},
		{"missing secret", "DIR/secret", "DIR/none", people, "secret:"},
		{"replica without a scheme", "http://10.0.0.2", "10.0.0.2", people, "portal.replica.url"},
		{"replica's issuer with a slash", "auth2.example.com", "auth2.example.com/", people, "portal.replica.issuer"},
		{"replica is itself", "auth2.example.com", "auth.example.com", people, "must be the other server's"},
		{"one key for both uses", "DIR/sync.key", "DIR/recovery.key", people, "must not be the recovery key"},
		{"nobody", "", "", "", "nobody is listed"},
		{"same email", "", "", people + strings.NewReplacer(`"1"`, `"2"`, `"ada"`, `"eve"`, "ada@", "ADA@").Replace(people), "must be unique"},
		{"access to no app", "", "", strings.Replace(people, "notes", "nope", 1), `no app "nope"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "signing.pem", signing)
			write(t, dir, "secret", strings.Repeat("s", 32)+"\n")
			write(t, dir, "people.toml", tt.people)
			write(t, dir, "sync.key", sync.Encode())
			write(t, dir, "recovery.key", recovery.Encode())
			write(t, dir, "config.toml", strings.ReplaceAll(strings.Replace(valid, tt.old, tt.new, 1), "DIR", dir))
			c, err := Load(filepath.Join(dir, "config.toml"))
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("got %v, want an error with %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := time.Duration(c.App("notes").Session); got != 12*time.Hour {
				t.Errorf("app session is %v, want the default", got)
			}
			if ada := c.People.ByEmail("ada@example.com"); ada == nil || !ada.CanUse("notes") || ada.CanUse("other") {
				t.Errorf("wrong access: %+v", ada)
			}
			if c.People.ByEmail("ADA@example.com") != nil {
				t.Error("email matched with another case")
			}
		})
	}
}

func TestExamplesNameEverySetting(t *testing.T) {
	if err := decode("../../config.example.toml", &Config{}); err != nil {
		t.Error(err)
	}
	if _, err := loadPeople("../../people.example.toml"); err != nil {
		t.Error(err)
	}
}
