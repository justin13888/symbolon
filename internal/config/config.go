// Package config loads and checks the deploy's settings: the server, its apps and its people. Nothing in it
// changes while the server runs.
package config

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/justin13888/symbolon/internal/hybrid"
)

// Config is the whole configuration, with every file it names loaded.
type Config struct {
	Issuer         string   `toml:"issuer"`
	RPID           string   `toml:"rp_id"`
	Session        Duration `toml:"session"`
	Listen         string   `toml:"listen"`
	InternalListen string   `toml:"internal_listen"`
	Database       string   `toml:"database"`
	PeopleFile     string   `toml:"people"`
	SigningFiles   []string `toml:"signing_keys"`
	Brand          Brand    `toml:"brand"`
	Portal         *Portal  `toml:"portal"`
	Replica        *Replica `toml:"replica"`
	Apps           []*App   `toml:"app"`

	People *People `toml:"-"`
	// SigningKeys sign ID tokens: the first signs, all are published.
	SigningKeys []*rsa.PrivateKey `toml:"-"`
}

// Brand is how the pages look.
type Brand struct {
	Name   string `toml:"name"`
	Accent string `toml:"accent"`
}

// Portal is set on the one server where people manage their passkeys.
type Portal struct {
	URL             string  `toml:"url"`
	RecoveryKeyText string  `toml:"recovery_key"`
	Target          *Target `toml:"replica"`

	RecoveryKey *hybrid.PublicKey `toml:"-"`
}

// Target is the replica a portal sends its passkeys and blocks to.
type Target struct {
	Issuer  string `toml:"issuer"`
	URL     string `toml:"url"`
	KeyFile string `toml:"key"`

	Key *hybrid.PrivateKey `toml:"-"`
}

// Replica is set on a server that receives its passkeys and blocks from a portal.
type Replica struct {
	KeyText string `toml:"key"`

	Key *hybrid.PublicKey `toml:"-"`
}

// App is one application that signs people in here.
type App struct {
	ID                     string   `toml:"id"`
	Name                   string   `toml:"name"`
	SecretFile             string   `toml:"secret"`
	RedirectURIs           []string `toml:"redirect_uris"`
	PostLogoutRedirectURIs []string `toml:"post_logout_redirect_uris"`
	// Session overrides the server's default.
	Session Duration `toml:"session"`
	// WithoutPKCE accepts an app that can't send a code challenge.
	WithoutPKCE bool `toml:"without_pkce"`

	SecretHash [sha256.Size]byte `toml:"-"`
}

// SessionLength is how long after a passkey was used the app may stay signed in.
func (a *App) SessionLength() time.Duration { return time.Duration(a.Session) }

// Duration is a time.Duration written as "12h".
type Duration time.Duration

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err == nil && parsed <= 0 {
		err = errors.New("a duration must be positive")
	}
	*d = Duration(parsed)
	return err
}

// Load reads the file at path and everything it names, and reports every problem at once.
func Load(path string) (*Config, error) {
	c := &Config{Listen: ":8080", InternalListen: ":9090"}
	if err := decode(path, c); err != nil {
		return nil, err
	}
	var err error
	if c.People, err = loadPeople(c.PeopleFile); err != nil {
		return nil, err
	}
	if err := errors.Join(c.checkServer(), c.checkKeys(), c.checkApps()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// decode reads a TOML file, and refuses settings it doesn't know.
func decode(path string, into any) error {
	meta, err := toml.DecodeFile(path, into)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return fmt.Errorf("%s: unknown setting %s", path, unknown[0])
	}
	return nil
}

// accent is how brand.accent must look.
var accent = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// checkServer checks everything but keys and apps, and fills in defaults.
func (c *Config) checkServer() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if err := c.checkOrigin(c.Issuer); err != nil {
		fail("issuer: %w", err)
	}
	if c.Session == 0 {
		fail("session is required: how long a sign-in lasts, for example \"12h\"")
	}
	if c.Database == "" {
		fail("database is required")
	}
	if c.Brand.Name == "" {
		fail("brand.name is required")
	}
	if c.Brand.Accent == "" {
		c.Brand.Accent = "#4f86c6"
	} else if !accent.MatchString(c.Brand.Accent) {
		fail("brand.accent must look like #6fa3df")
	}
	if (c.Portal == nil) == (c.Replica == nil) {
		fail("set exactly one of [portal] and [replica]")
	}
	if c.Portal != nil {
		if err := c.checkOrigin(c.Portal.URL); err != nil {
			fail("portal.url: %w", err)
		}
		if c.Portal.URL == c.Issuer {
			fail("portal.url must differ from issuer")
		}
	}
	return errors.Join(errs...)
}

// checkOrigin accepts an origin that can use passkeys under RPID.
func (c *Config) checkOrigin(text string) error {
	u, err := url.Parse(text)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if text != u.Scheme+"://"+u.Host || host == "" {
		return fmt.Errorf("%q must be a scheme and host only", text)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLocalhost(host)) {
		return fmt.Errorf("%q must use https", text)
	}
	if c.RPID == "" || (host != c.RPID && !strings.HasSuffix(host, "."+c.RPID)) {
		return fmt.Errorf("%q isn't under rp_id %q", text, c.RPID)
	}
	return nil
}

// isLocalhost reports whether a host is this machine, where http is safe.
func isLocalhost(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// Insecure reports whether the server runs without TLS, which only localhost may.
func (c *Config) Insecure() bool { return strings.HasPrefix(c.Issuer, "http://") }

// checkKeys loads every key file the configuration names.
func (c *Config) checkKeys() error {
	var errs []error
	if len(c.SigningFiles) == 0 {
		errs = append(errs, errors.New("signing_keys is required"))
	}
	for _, path := range c.SigningFiles {
		key, err := loadRSA(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("signing key %s: %w", path, err))
		}
		c.SigningKeys = append(c.SigningKeys, key)
	}
	var err error
	if c.Replica != nil {
		if c.Replica.Key, err = hybrid.ParsePublicKey(c.Replica.KeyText); err != nil {
			errs = append(errs, fmt.Errorf("replica.key: %w", err))
		}
	}
	if c.Portal != nil {
		if c.Portal.RecoveryKey, err = hybrid.ParsePublicKey(c.Portal.RecoveryKeyText); err != nil {
			errs = append(errs, fmt.Errorf("portal.recovery_key: %w", err))
		}
		if t := c.Portal.Target; t != nil {
			if err := c.checkOrigin(t.Issuer); err != nil {
				errs = append(errs, fmt.Errorf("portal.replica.issuer: %w", err))
			} else if t.Issuer == c.Issuer {
				errs = append(errs, errors.New("portal.replica.issuer must be the other server's"))
			}
			if u, err := url.Parse(t.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				errs = append(errs, errors.New("portal.replica.url must be an http or https URL"))
			}
			text, err := os.ReadFile(t.KeyFile)
			if err == nil {
				t.Key, err = hybrid.ParsePrivateKey(string(text))
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("portal.replica.key: %w", err))
			} else if t.Key.Public().String() == strings.TrimSpace(c.Portal.RecoveryKeyText) {
				errs = append(errs, errors.New("portal.replica.key must not be the recovery key"))
			}
		}
	}
	return errors.Join(errs...)
}

// loadRSA reads a signing key, and refuses a weak one.
func loadRSA(path string) (*rsa.PrivateKey, error) {
	text, err := os.ReadFile(path) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PKCS #8 PEM file")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 3072 {
		return nil, errors.New("must be RSA with at least 3072 bits")
	}
	return key, nil
}

// KeyID names a signing key by its public half.
func KeyID(key *rsa.PrivateKey) string {
	sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	return hex.EncodeToString(sum[:8])
}

// identifier is how an app's ID must look, so that it needs no escaping anywhere.
var identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// checkApps loads each app's secret, and refuses settings that would weaken its sign-in.
func (c *Config) checkApps() error {
	var errs []error
	seen := map[string]bool{}
	for _, app := range c.Apps {
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("app %q: %w", app.ID, fmt.Errorf(format, args...)))
		}
		if !identifier.MatchString(app.ID) || seen[app.ID] {
			fail("id must be unique, and lowercase letters, digits, '-', '_' or '.'")
		}
		seen[app.ID] = true
		if app.Name == "" {
			fail("name is required")
		}
		if app.Session == 0 {
			app.Session = c.Session
		}
		secret, err := os.ReadFile(app.SecretFile)
		if err != nil {
			fail("secret: %w", err)
		} else if len(strings.TrimSpace(string(secret))) < 32 {
			fail("secret must be at least 32 characters")
		}
		app.SecretHash = sha256.Sum256([]byte(strings.TrimSpace(string(secret))))
		if len(app.RedirectURIs) == 0 {
			fail("redirect_uris is required")
		}
		for _, uri := range append(app.RedirectURIs, app.PostLogoutRedirectURIs...) {
			u, err := url.Parse(uri)
			if err != nil || u.Host == "" || u.Fragment != "" || (u.Scheme != "https" && !isLocalhost(u.Hostname())) {
				fail("%q must be an https URL without a fragment", uri)
			}
		}
	}
	for _, person := range c.People.list {
		for id := range person.Apps {
			if !seen[id] {
				errs = append(errs, fmt.Errorf("person %s: no app %q", person.ID, id))
			}
		}
	}
	return errors.Join(errs...)
}

// App returns the app with this ID, or nil.
func (c *Config) App(id string) *App {
	for _, app := range c.Apps {
		if app.ID == id {
			return app
		}
	}
	return nil
}
