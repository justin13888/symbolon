package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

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
signing_keys = ["DIR/signing.pem"]
[brand]
name = "Example"
[portal]
url = "https://account.example.com"
line_key = "` + recovery.Public().String() + `"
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
		name, old, new, want string
	}{
		{"valid", "", "", ""},
		{"unknown setting", `rp_id`, "typo = 1\nrp_id", "unknown setting typo"},
		{"no session length", `session = "12h"`, "", "session is required"},
		{"plain http", "https://auth", "http://auth", "must use https"},
		{"issuer with a path", "auth.example.com", "auth.example.com/x", "scheme and host only"},
		{"outside rp_id", "auth.example.com", "auth.badexample.com", "isn't under rp_id"},
		{"portal is the issuer", "https://account.", "https://auth.", "must differ"},
		{"portal and replica", "[[app]]", "[replica]\nkey = \"\"\n[[app]]", "exactly one"},
		{"bad accent", `name = "Example"`, "name = \"Example\"\naccent = \"red;\"", "brand.accent"},
		{"http redirect", "https://notes", "http://notes", "must be an https URL"},
		{"missing secret", "DIR/secret", "DIR/none", "secret:"},
		{"replica without a scheme", "http://10.0.0.2", "10.0.0.2", "portal.replica.url"},
		{"replica's issuer with a slash", "auth2.example.com", "auth2.example.com/", "portal.replica.issuer"},
		{"replica is itself", "auth2.example.com", "auth.example.com", "must be the other server's"},
		{"one key for both uses", "DIR/sync.key", "DIR/line.key", "must not be the line key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "signing.pem", signing)
			write(t, dir, "secret", strings.Repeat("s", 32)+"\n")
			write(t, dir, "sync.key", sync.Encode())
			write(t, dir, "line.key", recovery.Encode())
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
		})
	}
}

func TestExamplesNameEverySetting(t *testing.T) {
	if err := Decode("../../config.example.toml", &Config{}); err != nil {
		t.Error(err)
	}
	var example accounts.Account
	if err := errors.Join(Decode("../../account.example.toml", &example), example.Check()); err != nil {
		t.Error(err)
	}
}
