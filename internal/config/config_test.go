package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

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
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(edKey)
	ed := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	weakKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ = x509.MarshalPKCS8PrivateKey(weakKey)
	weak := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	recovery, _ := hybrid.GenerateKey()
	sync, _ := hybrid.GenerateKey()
	other, _ := hybrid.GenerateKey()

	const undecided = "legacy_without_par = true\nlegacy_without_dpop = true\nid_token_algorithm = \"RS256\"\n"
	const public = "public = true\nlegacy_without_dpop = false\nid_token_algorithm = \"RS256\"\n"
	app, appKey, _ := ed25519.GenerateKey(rand.Reader)
	jwk := func(key any) string {
		text, _ := jose.JSONWebKey{Key: key}.MarshalJSON()
		return "keys = ['" + string(text) + "']\n"
	}
	valid := `
issuer = "https://auth.example.com"
rp_id = "example.com"
session = "12h"
database = "symbolon.db"
signing_keys = ["{dir}/signing.pem"]
line_key = "` + recovery.Public().String() + `"
[brand]
name = "Example"
[portal]
url = "https://account.example.com"
[link]
key = "{dir}/sync.key"
[[peer]]
issuer = "https://auth2.example.com"
address = "10.0.0.2:9443"
key = "` + other.Public().String() + `"
portal = "https://account2.example.com"
[[app]]
id = "notes"
name = "Notes"
` + undecided + `secret_sha256 = "` + strings.Repeat("a1", 32) + `"
redirect_uris = ["https://notes.example.com/callback"]
`
	links := valid[strings.Index(valid, "[link]"):strings.Index(valid, "[[app]]")]
	peer := valid[strings.Index(valid, "[[peer]]"):strings.Index(valid, "[[app]]")]
	proof := valid[strings.Index(valid, "legacy_without_par"):]
	tests := []struct {
		name, old, new, want string
	}{
		{"valid", "", "", ""},
		{"unknown setting", `rp_id`, "typo = 1\nrp_id", "unknown setting typo"},
		{"no session length", `session = "12h"`, "", "session is required"},
		{"a long session", `session = "12h"`, `session = "25h"`, "allow_long_session"},
		{"an app's long session", `name = "Notes"`, "name = \"Notes\"\nsession = \"25h\"", "allow_long_session"},
		{"a long session allowed elsewhere", `name = "Notes"`, "name = \"Notes\"\nallow_long_session = true\n[[app]]\nid = \"b\"\nsession = \"25h\"", "allow_long_session"},
		{"no tokens", `rp_id`, "machine_tokens = 0\nrp_id", "machine_tokens must be at least 1"},
		{"a day of the trail", `rp_id`, "trail.keep = \"23h\"\nrp_id", "trail.keep must be at least 24h"},
		{"no trail", `rp_id`, "trail.entries = 0\nrp_id", "trail.entries must be at least 1000"},
		{"a copy for a stranger", `rp_id`, "trail.send_to = [\"auth9.example.com\"]\nrp_id", "trail.send_to: \"auth9.example.com\" must be the issuer of a [[peer]]"},
		{"a proxy without a range", `rp_id`, "trusted_proxies = [\"10.0.0.1\"]\nrp_id", "no '/'"},
		{"everyone is a proxy", `rp_id`, "trusted_proxies = [\"10.0.0.1/32\", \"::/0\"]\nrp_id", "is everyone"},
		{"a device header", `rp_id`, "trusted_proxies = [\"10.0.0.1/32\"]\nbeta = { device_header = \"X-Client-Cert-SHA256\", device_join = true }\nrp_id", ""},
		{"a device header from nobody", `rp_id`, "beta = { device_header = \"X-Client-Cert-SHA256\" }\nrp_id", "needs trusted_proxies"},
		{"a device header that's none", `rp_id`, "trusted_proxies = [\"10.0.0.1/32\"]\nbeta = { device_header = \"X-Device: 1\" }\nrp_id", "must be the name of a header"},
		{"plain http", "https://auth", "http://auth", "must use https"},
		{"issuer with a path", "auth.example.com", "auth.example.com/x", "scheme and host only"},
		{"issuer with a query", "auth.example.com", "auth.example.com?x=1", "scheme and host only"},
		{"issuer with a fragment", "auth.example.com", "auth.example.com#x", "scheme and host only"},
		{"outside rp_id", "auth.example.com", "auth.badexample.com", "isn't under rp_id"},
		{"portal is the issuer", "https://account.", "https://auth.", "must differ"},
		{"no portal", "[portal]\nurl = \"https://account.example.com\"\n", "", ""},
		{"no peers", links, "", ""},
		{"a link to nobody", peer, "", "belong together"},
		{"a peer without a link", "[link]\nkey = \"{dir}/sync.key\"\n", "", "belong together"},
		{"no line key", "line_key", "# line_key", "line_key: public key"},
		{"bad accent", `name = "Example"`, "name = \"Example\"\naccent = \"red;\"", "brand.accent"},
		{"http redirect", "https://notes", "http://notes", "must be an https URL"},
		{"a redirect to an app on this server's own device", "https://notes.example.com/callback", "http://localhost/callback", "must be an https URL"},
		{"a redirect without a host", "https://notes.example.com/callback", "/callback", "must be an https URL"},
		{"no redirect", "[\"https://notes.example.com/callback\"]", "[]", "redirect_uris"},
		{"an empty fragment", "https://notes.example.com/callback", "https://notes.example.com/callback#", "without a fragment"},
		{"an address for logouts", "secret_sha256", "backchannel_logout_uri = \"https://notes.example.com/logout?x=1\"\nsecret_sha256", ""},
		{"logouts over http", "secret_sha256", "backchannel_logout_uri = \"http://notes.example.com/logout\"\nsecret_sha256", "backchannel_logout_uri must be"},
		{"logouts to this machine", "secret_sha256", "backchannel_logout_uri = \"http://localhost/logout\"\nsecret_sha256", "backchannel_logout_uri must be"},
		{"logouts with a fragment", "secret_sha256", "backchannel_logout_uri = \"https://notes.example.com/logout#\"\nsecret_sha256", "backchannel_logout_uri must be"},
		{"logouts with a password", "secret_sha256", "backchannel_logout_uri = \"https://a:b@notes.example.com/logout\"\nsecret_sha256", "backchannel_logout_uri must be"},
		{"logouts to nowhere", "secret_sha256", "backchannel_logout_uri = \"/logout\"\nsecret_sha256", "backchannel_logout_uri must be"},
		{"a setting in two spellings", "legacy_without_dpop = true", "legacy_without_dpop = false\nLegacy_Without_Dpop = true", "legacy_without_dpop is there twice"},
		{"a setting with an old letter", "secret_sha256", "\"ſecret_sha256\" = \"x\"\nsecret_sha256", "secret_sha256 is there twice"},
		{"a public app", proof, public + "redirect_uris = [\"http://[::1]/\", \"http://localhost/x\", \"com.example.notes:/x\"]", ""},
		{"a public app over FTP", proof, public + "redirect_uris = [\"ftp://localhost/x\"]", "must be an https URL"},
		{"a public app with a secret", undecided + "secret_sha256", public + "secret_sha256", "has no keys, secret_sha256"},
		{"an app from before", undecided, "", "it can do none of it, add:\n" + strings.TrimSpace(undecided)},
		{"an app that says half", "legacy_without_par = true\n", "", "add:\nlegacy_without_par = true"},
		{"a public app from before", proof, "public = true\nredirect_uris = [\"http://[::1]/\"]", "add:\nlegacy_without_dpop = true\nid_token_algorithm = \"RS256\""},
		{"a public app that would push", proof, public + "legacy_without_par = false\nredirect_uris = [\"http://[::1]/\"]", "has no keys, secret_sha256 or legacy_without_par"},
		{"a strict app", proof, jwk(app) + "redirect_uris = [\"https://notes.example.com/callback\"]", "signing_keys has no Ed25519 key, which app \"notes\" needs"},
		{"a strict app with RSA", proof, jwk(app) + "id_token_algorithm = \"RS256\"\nredirect_uris = [\"https://notes.example.com/callback\"]", ""},
		{"a signing key twice", "signing.pem\"]", "signing.pem\", \"{dir}/signing.pem\"]", "is there twice"},
		{"a weak signing key", "signing.pem\"]", "weak.pem\"]", "at least 3072 bits"},
		{"a strict app and a signing key", "signing.pem\"]", "signing.pem\", \"{dir}/new.pem\"]\n#", ""},
		{"an app's private key", proof, jwk(appKey) + "id_token_algorithm = \"RS256\"\n", "keys: must be the public half"},
		{"an app's RSA key", proof, jwk(&key.PublicKey) + "id_token_algorithm = \"RS256\"\n", "keys: must be the public half of an Ed25519 key"},
		{"an app with a key and a secret", undecided, jwk(app) + undecided, "not both"},
		{"an app with nothing", proof, "redirect_uris = [\"https://notes.example.com/callback\"]", "keys is required"},
		{"a public app without PKCE", undecided + "secret_sha256", public + "legacy_without_pkce = true\n#", "always needs PKCE"},
		{"a public app elsewhere over http", proof, public + "redirect_uris = [\"http://192.0.2.1/\"]", "must be an https URL"},
		{"a scheme anyone could pick", proof, public + "redirect_uris = [\"notes:/x\"]", "must be an https URL"},
		{"a device's address with a secret", "https://notes.example.com/callback", "http://127.0.0.1/", "must be an https URL"},
		{"an unknown audience", "secret_sha256", "audience = [\"mail\"]\nsecret_sha256", "must be another app"},
		{"no secret", "secret_sha256", "# secret_sha256", "keys is required"},
		{"a secret instead of its hash", strings.Repeat("a1", 32), "a secret of at least 32 characters", "secret_sha256 must be"},
		{"a short hash", strings.Repeat("a1", 32), strings.Repeat("a1", 31), "secret_sha256 must be"},
		{"a secret's file", "secret_sha256", "secret", "unknown setting app.secret"},
		{"two apps with one ID", "[[app]]", "[[app]]\nid = \"notes\"\n[[app]]", "id must be unique"},
		{"a peer without a port", "10.0.0.2:9443", "10.0.0.2", "address must be"},
		{"a peer's issuer with a slash", "auth2.example.com", "auth2.example.com/", "issuer: "},
		{"a peer's portal elsewhere", "account2.example.com", "account.example.org", "portal: "},
		{"a peer that is this server", "auth2.example.com", "auth.example.com", "also that of this server"},
		{"a peer twice", peer, peer + peer, "also that of peer"},
		{"the line key for the link", "{dir}/sync.key", "{dir}/line.key", "is the line key"},
		{"the line key as a peer's", other.Public().String(), recovery.Public().String(), "also that of the line key"},
		{"a peer without a key", "key = \"" + other.Public().String(), "# \"", "public key: doesn't start"},
		{"a private key for a peer", other.Public().String(), other.Encode(), "public key: doesn't start"},
		{"its own key for a peer", other.Public().String(), sync.Public().String(), "this server's own"},
		{"a key instead of its file", "{dir}/sync.key", sync.Encode(), "must be a file"},
		{"a link without its key", "key = \"{dir}/sync.key\"\n", "", "link.key: is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "signing.pem", signing)
			write(t, dir, "new.pem", ed)
			write(t, dir, "weak.pem", weak)
			write(t, dir, "sync.key", sync.Encode())
			write(t, dir, "line.key", recovery.Encode())
			write(t, dir, "config.toml", strings.ReplaceAll(strings.Replace(valid, tt.old, tt.new, 1), "{dir}", dir))
			c, err := Load(filepath.Join(dir, "config.toml"))
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("got %v, want an error with %q", err, tt.want)
				}
				if strings.Contains(err.Error(), sync.Encode()) || strings.Contains(err.Error(), "a secret of") || strings.Contains(err.Error(), `"d":`) {
					t.Error("the error holds a secret")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			text, _ := os.ReadFile(filepath.Join(dir, "config.toml"))
			if c.Hash != fmt.Sprintf("%x", sha256.Sum256(text)) {
				t.Errorf("the file's hash is %s", c.Hash)
			}
			if got := time.Duration(c.App("notes").Session); got != 12*time.Hour {
				t.Errorf("app session is %v, want the default", got)
			}
		})
	}
}

// Whatever name a server may have, a machine's secret must be able to say, or no machine could be saved for it.
func TestSecretCanNameEveryServer(t *testing.T) {
	c := Config{RPID: "example.com"}
	for _, host := range []string{"example.com", "auth.example.com:9444", "my_auth.example.com", "Auth.example.com", "-a!.example.com", "\u00e9.example.com", strings.Repeat("a.", 200) + "example.com"} {
		c.Issuer = "https://" + host
		if err := c.checkOrigin(c.Issuer); err != nil {
			t.Fatal(err)
		}
		_, secret := accounts.NewSecret(time.Now().Add(time.Hour))
		secret.Servers = []string{c.Name()}
		a := accounts.Account{ID: "3", Username: "backup", Name: "Backup", Machine: true, Secrets: []accounts.Secret{secret}}
		if err := a.Check(); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
}

// A deploy's own tests have the file, but not the keys.
func TestLoadWithoutKeys(t *testing.T) {
	own, _ := hybrid.GenerateKey()
	other, _ := hybrid.GenerateKey()
	line, _ := hybrid.GenerateKey()
	text := `
issuer = "https://auth.example.com"
rp_id = "example.com"
session = "12h"
database = "symbolon.db"
signing_keys = ["/nowhere/signing.pem"]
line_key = "` + line.Public().String() + `"
[brand]
name = "Example"
[link]
key = "/nowhere/link.key"
[[peer]]
issuer = "https://auth2.example.com"
address = "10.0.0.2:9443"
key = "` + other.Public().String() + `"
[[app]]
id = "notes"
name = "Notes"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "RS256"
secret_sha256 = "` + strings.Repeat("a1", 32) + `"
redirect_uris = ["https://notes.example.com/callback"]
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	write(t, dir, "config.toml", text)
	c, err := LoadWithoutKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if needed := c.NeedsKeys(); len(needed) != 1 || needed[jose.RS256] != (NeededKey{"RSA", "notes"}) {
		t.Errorf("needs %v", needed)
	}
	if _, err := Load(path); err == nil {
		t.Error("a server could start without its keys")
	}
	for name, broken := range map[string]string{
		"a missing line": strings.Replace(text, "id_token_algorithm = \"RS256\"\n", "", 1),
		"a private key":  strings.Replace(text, other.Public().String(), own.Encode(), 1),
	} {
		write(t, dir, "config.toml", broken)
		if _, err := LoadWithoutKeys(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWarnings(t *testing.T) {
	long := Duration(25 * time.Hour)
	c := Config{Portal: &Portal{}, Session: Duration(24 * time.Hour), Apps: []*App{{ID: "a", Session: Duration(24 * time.Hour)}}}
	if got := c.Warnings(); len(got) != 0 {
		t.Errorf("warned about nothing weak: %q", got)
	}
	c.Apps = append(c.Apps, &App{ID: "b", Session: long}, &App{ID: "c", Session: 1, LegacyWithoutPKCE: true}, &App{ID: "d", Session: 1, Public: true})
	if got := strings.Join(c.Warnings(), "\n"); strings.Count(got, "\n") != 2 || !strings.Contains(got, `"d": public`) || !strings.Contains(got, `"b": session`) || !strings.Contains(got, `"c": legacy_without_pkce`) {
		t.Errorf("got %q", got)
	}
	yes := true
	weak := Config{Portal: &Portal{}, Apps: []*App{{ID: "e", SecretText: "x", LegacyWithoutPAR: &yes, LegacyWithoutDPoP: &yes, IDTokenAlgorithm: jose.RS256}}}
	if got := strings.Join(weak.Warnings(), "\n"); strings.Count(got, `app "e": `) != 4 || !strings.Contains(got, "secret_sha256") || !strings.Contains(got, "without_par") || !strings.Contains(got, "without_dpop") || !strings.Contains(got, "RS256") {
		t.Errorf("got %q", got)
	}
	weak.Beta = Beta{DeviceHeader: "X-Device", DeviceJoin: true} // each start says which header is believed
	if got := weak.Warnings(); len(got) != 6 || !strings.Contains(got[0], "is beta: X-Device") || !strings.Contains(got[1], "device_join is beta") {
		t.Errorf("got %q", got)
	}
	c.Session = long
	if got := c.Warnings(); len(got) != 3 || !strings.HasPrefix(got[0], "session") { // b now has the server's own
		t.Errorf("got %q", got)
	}
}

// One portal is enough, on whichever server. None is a warning.
func TestPortalWarnings(t *testing.T) {
	for _, tt := range []struct {
		own, peer string
		want      int
	}{{"x", "x", 0}, {"x", "", 0}, {"", "x", 0}, {"", "", 1}} {
		c := Config{Peers: []*Peer{{Portal: tt.peer}}}
		if tt.own != "" {
			c.Portal = &Portal{}
		}
		if got := c.Warnings(); len(got) != tt.want {
			t.Errorf("%+v: %q", tt, got)
		}
	}
	if got := (&Config{Portal: &Portal{}}).Warnings(); len(got) != 0 {
		t.Errorf("a server by itself: %q", got)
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
