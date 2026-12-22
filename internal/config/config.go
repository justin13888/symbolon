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
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

// Config is the whole configuration, with every file it names loaded.
type Config struct {
	Issuer  string   `toml:"issuer"`
	RPID    string   `toml:"rp_id"`
	Session Duration `toml:"session"`
	// AllowLongSession accepts a Session over longSession.
	AllowLongSession bool   `toml:"allow_long_session"`
	Listen           string `toml:"listen"`
	InternalListen   string `toml:"internal_listen"`
	// TrustedProxies are the only peers whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix `toml:"trusted_proxies"`
	Database       string         `toml:"database"`
	SigningFiles   []string       `toml:"signing_keys"`
	Brand          Brand          `toml:"brand"`
	Portal         *Portal        `toml:"portal"`
	Replica        *Replica       `toml:"replica"`
	Apps           []*App         `toml:"app"`

	// Hash is the file's SHA-256 in hex, as sha256sum prints it.
	Hash string `toml:"-"`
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
	URL         string  `toml:"url"`
	LineKeyText string  `toml:"line_key"`
	Target      *Target `toml:"replica"`

	LineKey *hybrid.PublicKey `toml:"-"`
}

// Target is the replica a portal sends its passkeys and blocks to.
type Target struct {
	Issuer string `toml:"issuer"`
	// Address is a host and port. Nothing trusts it: the replica proves itself with ReplicaKey.
	Address        string `toml:"address"`
	KeyFile        string `toml:"key"`
	ReplicaKeyText string `toml:"replica_key"`

	Key        *hybrid.PrivateKey `toml:"-"`
	ReplicaKey *hybrid.PublicKey  `toml:"-"`
}

// Replica is set on a server that receives its passkeys and blocks from a portal.
type Replica struct {
	// Listen is for the portal only, and has its own TLS.
	Listen        string `toml:"listen"`
	KeyFile       string `toml:"key"`
	PortalKeyText string `toml:"portal_key"`
	// MaxStaleness is how old the copy may be for anyone to sign in by it. Zero means any age.
	MaxStaleness Duration `toml:"max_staleness"`

	Key       *hybrid.PrivateKey `toml:"-"`
	PortalKey *hybrid.PublicKey  `toml:"-"`
}

// App is one application that signs people in here.
type App struct {
	ID   string `toml:"id"`
	Name string `toml:"name"`
	// SecretText is the SHA-256 of the app's secret in hex. A hash this fast protects only a secret that's random.
	SecretText             string   `toml:"secret_sha256"`
	RedirectURIs           []string `toml:"redirect_uris"`
	PostLogoutRedirectURIs []string `toml:"post_logout_redirect_uris"`
	// Session overrides the server's default.
	Session Duration `toml:"session"`
	// AllowLongSession accepts a Session over longSession.
	AllowLongSession bool `toml:"allow_long_session"`
	// LegacyWithoutPKCE accepts an app that can't send a code challenge.
	LegacyWithoutPKCE bool `toml:"legacy_without_pkce"`
	// Public is for an app on people's own devices, which can't keep a secret. Anything there can claim to be it.
	Public bool `toml:"public"`
	// Audience are the other apps that take this one's access tokens, and may ask about them.
	Audience []string `toml:"audience"`
	// TellApps tells the app every app in the person's account.
	TellApps bool `toml:"tell_apps"`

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

// longSession is the longest session that needs no explicit word.
const longSession = Duration(24 * time.Hour)

// minStaleness leaves room for a few lost copies.
const minStaleness = Duration(5 * time.Minute)

// tooLong refuses a long session nobody allowed.
func tooLong(session Duration, allowed bool) error {
	if session > longSession && !allowed {
		return errors.New("a session over 24h also needs allow_long_session = true")
	}
	return nil
}

// Warnings names every setting that is weaker than the default, each of which someone chose.
func (c *Config) Warnings() []string {
	var all []string
	if c.Session > longSession {
		all = append(all, "session is over 24h for every app without its own")
	}
	for _, app := range c.Apps {
		if app.Session > longSession && app.Session != c.Session {
			all = append(all, fmt.Sprintf("app %q: session is over 24h", app.ID))
		}
		if app.LegacyWithoutPKCE {
			all = append(all, fmt.Sprintf("app %q: legacy_without_pkce accepts sign-ins without a PKCE challenge", app.ID))
		}
		if app.Public {
			all = append(all, fmt.Sprintf("app %q: public has no secret, so any program on a person's device can claim to be it", app.ID))
		}
	}
	return all
}

// Load reads the file at path and everything it names, and reports every problem at once.
func Load(path string) (*Config, error) {
	c := &Config{Listen: ":8080", InternalListen: ":9090"}
	text, err := os.ReadFile(path) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, err
	}
	if err := decode(path, string(text), c); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(text)
	c.Hash = hex.EncodeToString(sum[:])
	if err := errors.Join(c.checkServer(), c.checkKeys(), c.checkApps()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Decode reads a TOML file, and refuses settings it doesn't know.
func Decode(path string, into any) error {
	text, err := os.ReadFile(path) //nolint:gosec // the path is the caller's own
	if err != nil {
		return err
	}
	return decode(path, string(text), into)
}

// decode is Decode for text that came from path.
func decode(path, text string, into any) error {
	meta, err := toml.Decode(text, into)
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
	if err := tooLong(c.Session, c.AllowLongSession); err != nil {
		fail("%w", err)
	}
	for _, proxies := range c.TrustedProxies {
		if proxies.Bits() == 0 {
			fail("trusted_proxies: %s is everyone", proxies)
		}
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
	if c.Replica != nil && c.Replica.MaxStaleness != 0 && c.Replica.MaxStaleness < minStaleness {
		fail("replica.max_staleness must be at least %s: a copy comes once a minute, and the clocks may differ", time.Duration(minStaleness))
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

// isLoopback reports whether a host is an address of this machine.
func isLoopback(host string) bool {
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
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
	if r := c.Replica; r != nil {
		if r.Listen == "" {
			r.Listen = ":9443"
		}
		if r.Key, r.PortalKey, err = loadPair(r.KeyFile, r.PortalKeyText); err != nil {
			errs = append(errs, fmt.Errorf("replica.key and portal_key: %w", err))
		}
	}
	if c.Portal != nil {
		if c.Portal.LineKey, err = hybrid.ParsePublicKey(c.Portal.LineKeyText); err != nil {
			errs = append(errs, fmt.Errorf("portal.line_key: %w", err))
		}
		if t := c.Portal.Target; t != nil {
			if err := c.checkOrigin(t.Issuer); err != nil {
				errs = append(errs, fmt.Errorf("portal.replica.issuer: %w", err))
			} else if t.Issuer == c.Issuer {
				errs = append(errs, errors.New("portal.replica.issuer must be the other server's"))
			}
			if host, port, err := net.SplitHostPort(t.Address); err != nil || host == "" || port == "" {
				errs = append(errs, errors.New("portal.replica.address must be a host and port"))
			}
			if t.Key, t.ReplicaKey, err = loadPair(t.KeyFile, t.ReplicaKeyText); err != nil {
				errs = append(errs, fmt.Errorf("portal.replica.key and replica_key: %w", err))
			} else if lineKey := strings.TrimSpace(c.Portal.LineKeyText); lineKey == t.Key.Public().String() || lineKey == t.ReplicaKey.String() {
				errs = append(errs, errors.New("portal.replica: neither key may be the line key"))
			}
		}
	}
	return errors.Join(errs...)
}

// loadPair loads this server's private key from a file, and the other server's public key.
func loadPair(file, other string) (*hybrid.PrivateKey, *hybrid.PublicKey, error) {
	if strings.HasPrefix(file, "symbolon-") {
		return nil, nil, errors.New("key must be a file, not the key itself") // which an error must not repeat
	}
	text, err := os.ReadFile(file) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, nil, err
	}
	own, err := hybrid.ParsePrivateKey(string(text))
	if err != nil {
		return nil, nil, err
	}
	public, err := hybrid.ParsePublicKey(other)
	if err != nil {
		return nil, nil, err
	}
	if own.Public().String() == public.String() {
		return nil, nil, errors.New("the other server's public key is this server's own")
	}
	return own, public, nil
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

// checkApps reads each app's secret hash, and refuses settings that would weaken its sign-in.
func (c *Config) checkApps() error {
	var errs []error
	seen := map[string]bool{}
	for _, app := range c.Apps {
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("app %q: %w", app.ID, fmt.Errorf(format, args...)))
		}
		if !accounts.Identifier.MatchString(app.ID) || seen[app.ID] {
			fail("id must be unique, and lowercase letters, digits, '-', '_' or '.'")
		}
		seen[app.ID] = true
		if app.Name == "" {
			fail("name is required")
		}
		if app.Session == 0 {
			app.Session = c.Session
		} else if err := tooLong(app.Session, app.AllowLongSession); err != nil {
			fail("%w", err)
		}
		if app.Public {
			if app.SecretText != "" || app.LegacyWithoutPKCE {
				fail("a public app has no secret_sha256, and always needs PKCE")
			}
		} else if sum, err := hex.DecodeString(app.SecretText); err != nil || len(sum) != sha256.Size {
			fail("secret_sha256 must be the hash that `symbolon keygen secret` prints") // not repeated: it may be the secret
		} else {
			app.SecretHash = [sha256.Size]byte(sum)
		}
		for _, id := range app.Audience {
			if other := c.App(id); other == nil || other.Public {
				fail("audience: %q must be another app with a secret, to ask about tokens", id)
			}
		}
		if len(app.RedirectURIs) == 0 {
			fail("redirect_uris is required")
		}
		for _, uri := range append(app.RedirectURIs, app.PostLogoutRedirectURIs...) {
			u, err := url.Parse(uri)
			switch {
			case err != nil || u.Fragment != "":
			case u.Host != "" && (u.Scheme == "https" || isLocalhost(u.Hostname())):
				continue
			case app.Public && (strings.Contains(u.Scheme, ".") || u.Scheme == "http" && isLoopback(u.Hostname())):
				continue // RFC 8252: a scheme named after a domain, or this device
			}
			fail("%q must be an https URL without a fragment, or for a public app, lead to the device", uri)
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
