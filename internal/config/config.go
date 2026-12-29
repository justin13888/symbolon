// Package config loads and checks the deploy's settings: the server, its apps and its people. Nothing in it
// changes while the server runs.
package config

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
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
	// MachineTokens is how many unexpired tokens each machine may have here.
	MachineTokens int      `toml:"machine_tokens"`
	Trail         Trail    `toml:"trail"`
	Beta          Beta     `toml:"beta"`
	Database      string   `toml:"database"`
	SigningFiles  []string `toml:"signing_keys"`
	Brand         Brand    `toml:"brand"`
	// LineKeyText is the public half of the line key, which decides who gets in here.
	LineKeyText string  `toml:"line_key"`
	Portal      *Portal `toml:"portal"`
	// Link is this server's end of the links to its Peers.
	Link  *Link   `toml:"link"`
	Peers []*Peer `toml:"peer"`
	Apps  []*App  `toml:"app"`

	// Hash is the file's SHA-256 in hex, as sha256sum prints it.
	Hash string `toml:"-"`
	// SigningKeys sign ID tokens: the first for each algorithm signs, all are published.
	SigningKeys []*SigningKey `toml:"-"`
	// LineKey verifies signed lines.
	LineKey facts.Key `toml:"-"`

	// withoutKeys leaves the key files alone.
	withoutKeys bool
}

// Brand is how the pages look.
type Brand struct {
	Name   string `toml:"name"`
	Accent string `toml:"accent"`
}

// Trail is how much of the audit trail is kept.
type Trail struct {
	// Keep is how long an entry stays.
	Keep Duration `toml:"keep"`
	// Entries is how many there may be. Beyond it, none is added until enough have expired.
	Entries int64 `toml:"entries"`
	// SendTo names the peers that get a copy of it, with all that it says of people. The others only learn how long it is, and its hashes.
	SendTo []string `toml:"send_to"`
}

// Beta turns on what isn't proven yet. It shows more, and never decides who gets in or stays out.
type Beta struct {
	// DeviceHeader is where the TrustedProxies put the SHA-256 of a browser's client certificate, or empty.
	DeviceHeader string `toml:"device_header"`
	// DeviceJoin lets people join their browser's device at a portal with those at sign-in pages.
	DeviceJoin bool `toml:"device_join"`
}

// Portal is where people manage their passkeys, and admins the accounts. Each server may have one.
type Portal struct {
	URL string `toml:"url"`
}

// Link is this server's end of the links to its peers.
type Link struct {
	// Listen is for peers only, and has its own TLS.
	Listen  string `toml:"listen"`
	KeyFile string `toml:"key"`

	Key *hybrid.PrivateKey `toml:"-"`
}

// Peer is another server for the same people.
type Peer struct {
	Issuer string `toml:"issuer"`
	// Address is a host and port. Nothing trusts it: the peer proves itself with Key.
	Address string `toml:"address"`
	KeyText string `toml:"key"`
	// Portal is the URL of its portal, if it has one.
	Portal string `toml:"portal"`

	Key *hybrid.PublicKey `toml:"-"`
}

// Name is what people know the peer by.
func (p *Peer) Name() string {
	return strings.TrimPrefix(strings.TrimPrefix(p.Issuer, "https://"), "http://")
}

// Name is what people, the other servers and machines' secrets know this one by.
func (c *Config) Name() string { return (&Peer{Issuer: c.Issuer}).Name() }

// App is one application that signs people in here.
type App struct {
	ID   string `toml:"id"`
	Name string `toml:"name"`
	// KeyTexts are the public halves of the keys the app proves itself with, each as a JSON Web Key.
	KeyTexts []string `toml:"keys"`
	// SecretText is the SHA-256 of the app's secret in hex. A hash this fast protects only a secret that's random.
	SecretText             string   `toml:"secret_sha256"`
	RedirectURIs           []string `toml:"redirect_uris"`
	PostLogoutRedirectURIs []string `toml:"post_logout_redirect_uris"`
	// BackchannelLogoutURI is where the app hears that a person's sign-in ended, or empty if it can't. Only the file says where.
	BackchannelLogoutURI string `toml:"backchannel_logout_uri"`
	// Session overrides the server's default.
	Session Duration `toml:"session"`
	// AllowLongSession accepts a Session over longSession.
	AllowLongSession bool `toml:"allow_long_session"`
	// LegacyWithoutPKCE accepts an app that can't send a code challenge.
	LegacyWithoutPKCE bool `toml:"legacy_without_pkce"`
	// LegacyWithoutPAR accepts sign-in requests that the browser brings, which anyone could have written. This and the next
	// are nil if the file doesn't say, which only an app with keys may leave open.
	LegacyWithoutPAR *bool `toml:"legacy_without_par"`
	// LegacyWithoutDPoP gives tokens that work for whoever holds them, unless the app proves a key anyway.
	LegacyWithoutDPoP *bool `toml:"legacy_without_dpop"`
	// IDTokenAlgorithm is what the app's ID tokens are signed with, by its name in JOSE. It's empty for the default. Neither a
	// request nor a token chooses it, so nobody can talk the server into a weaker one.
	IDTokenAlgorithm jose.SignatureAlgorithm `toml:"id_token_algorithm"`
	// Public is for an app on people's own devices, which can't keep a secret. Anything there can claim to be it.
	Public bool `toml:"public"`
	// Audience are the other apps that take this one's access tokens, and may ask about them.
	Audience []string `toml:"audience"`
	// TellApps tells the app every app in the person's account.
	TellApps bool `toml:"tell_apps"`

	Keys       []ed25519.PublicKey `toml:"-"`
	SecretHash [sha256.Size]byte   `toml:"-"`
}

// chosen reports whether a setting is there and true.
func chosen(setting *bool) bool { return setting != nil && *setting }

// MustPush reports whether the app has to send its requests ahead (RFC 9126). A public app can't, since nothing proves they're its own.
func (a *App) MustPush() bool { return !a.Public && !chosen(a.LegacyWithoutPAR) }

// MustProve reports whether the app has to bind its tokens to a key (RFC 9449).
func (a *App) MustProve() bool { return !chosen(a.LegacyWithoutDPoP) }

// Algorithm is what the app's ID tokens are signed with.
func (a *App) Algorithm() jose.SignatureAlgorithm {
	return cmp.Or(a.IDTokenAlgorithm, jose.EdDSA)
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
	if c.Portal == nil && !slices.ContainsFunc(c.Peers, func(p *Peer) bool { return p.Portal != "" }) {
		all = append(all, "no [portal], and no peer has one: nobody can change an account or add a passkey")
	}
	if c.Beta.DeviceHeader != "" {
		all = append(all, fmt.Sprintf("beta.device_header is beta: %s from trusted_proxies says which device someone uses, so the proxy must take it out of what browsers send", c.Beta.DeviceHeader))
	}
	if c.Beta.DeviceJoin {
		all = append(all, "beta.device_join is beta: people can join their devices at several servers")
	}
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
		if app.SecretText != "" {
			all = append(all, fmt.Sprintf("app %q: secret_sha256 is for a secret that's sent each time, so whoever sees it once can be the app", app.ID))
		}
		if chosen(app.LegacyWithoutPAR) {
			all = append(all, fmt.Sprintf("app %q: legacy_without_par accepts sign-in requests that anyone could have written or changed", app.ID))
		}
		if chosen(app.LegacyWithoutDPoP) {
			all = append(all, fmt.Sprintf("app %q: legacy_without_dpop gives tokens that work for whoever steals them", app.ID))
		}
		if app.Algorithm() == jose.RS256 {
			all = append(all, fmt.Sprintf("app %q: id_token_algorithm = \"RS256\" signs ID tokens with an older algorithm", app.ID))
		}
		if app.Public {
			all = append(all, fmt.Sprintf("app %q: public has no secret, so any program on a person's device can claim to be it", app.ID))
		}
	}
	return all
}

// Load reads the file at path and everything it names, and reports every problem at once.
func Load(path string) (*Config, error) { return load(path, false) }

// LoadWithoutKeys is Load for where the key files aren't, such as in a test before a deploy.
func LoadWithoutKeys(path string) (*Config, error) { return load(path, true) }

// load does the work of both.
func load(path string, withoutKeys bool) (*Config, error) {
	c := &Config{Listen: ":8080", InternalListen: ":9090", MachineTokens: 100, withoutKeys: withoutKeys}
	c.Trail = Trail{Keep: Duration(365 * 24 * time.Hour), Entries: 500_000}
	text, err := os.ReadFile(path) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, err
	}
	if err := decode(path, string(text), c); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(text)
	c.Hash = hex.EncodeToString(sum[:])
	if err := errors.Join(c.checkServer(), c.checkKeys(), c.checkPeers(), c.checkApps()); err != nil {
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
	var tables map[string]any
	if _, err := toml.Decode(text, &tables); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if name := twice(tables); name != "" {
		return fmt.Errorf("%s: %s is there twice, in different case", path, name)
	}
	return nil
}

// twice returns a name that a table holds in two spellings, or nothing. The decoder ignores case, so one would silently win.
func twice(value any) string {
	switch value := value.(type) {
	case []map[string]any:
		for _, table := range value {
			if name := twice(table); name != "" {
				return name
			}
		}
	case map[string]any:
		seen := map[string]bool{}
		for name, inside := range value {
			folded := strings.ToLower(strings.ToUpper(name)) // both, since the decoder takes ſ for s
			if seen[folded] {
				return folded
			}
			seen[folded] = true
			if name := twice(inside); name != "" {
				return name
			}
		}
	}
	return ""
}

// header is how beta.device_header must look.
var header = regexp.MustCompile(`^[0-9A-Za-z-]*$`)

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
	if !header.MatchString(c.Beta.DeviceHeader) {
		fail("beta.device_header must be the name of a header")
	}
	if c.Beta.DeviceHeader != "" && len(c.TrustedProxies) == 0 {
		fail("beta.device_header needs trusted_proxies: from anyone else it doesn't count")
	}
	if c.MachineTokens < 1 {
		fail("machine_tokens must be at least 1")
	}
	if c.Trail.Keep < Duration(24*time.Hour) {
		fail("trail.keep must be at least 24h")
	}
	if c.Trail.Entries < 1000 {
		fail("trail.entries must be at least 1000")
	}
	for _, name := range c.Trail.SendTo {
		if !slices.ContainsFunc(c.Peers, func(p *Peer) bool { return p.Name() == name }) {
			fail("trail.send_to: %q must be the issuer of a [[peer]], without https://", name)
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
		if c.withoutKeys {
			break
		}
		key, err := loadSigningKey(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("signing key %s: %w", path, err))
			continue
		}
		if slices.ContainsFunc(c.SigningKeys, func(k *SigningKey) bool { return k.ID == key.ID }) {
			errs = append(errs, fmt.Errorf("signing key %s: is there twice", path))
		}
		c.SigningKeys = append(c.SigningKeys, key)
	}
	loaded := len(errs) == 0 && !c.withoutKeys
	for algorithm, kind := range c.NeedsKeys() {
		if loaded && c.SigningKey(algorithm) == nil {
			errs = append(errs, fmt.Errorf("signing_keys has no %s key, which app %q needs", kind.Type, kind.App))
		}
	}
	var err error
	if c.LineKey, err = hybrid.ParsePublicKey(c.LineKeyText); err != nil {
		errs = append(errs, fmt.Errorf("line_key: %w", err))
	}
	return errors.Join(errs...)
}

// NeededKey is a kind of signing key, and the first app that needs it.
type NeededKey struct{ Type, App string }

// NeedsKeys returns what signing_keys must hold for the apps.
func (c *Config) NeedsKeys() map[jose.SignatureAlgorithm]NeededKey {
	needed := map[jose.SignatureAlgorithm]NeededKey{}
	for _, app := range c.Apps {
		if _, known := needed[app.Algorithm()]; !known && (app.IDTokenAlgorithm != "" || len(app.KeyTexts) > 0) { // checkApps asks the others
			needed[app.Algorithm()] = NeededKey{keyTypes[app.Algorithm()], app.ID}
		}
	}
	return needed
}

// checkPeers checks the link and the peers, and loads their keys. No two keys may be the same: each says who someone is.
func (c *Config) checkPeers() error {
	if c.Link == nil && len(c.Peers) == 0 {
		return nil
	}
	if c.Link == nil || len(c.Peers) == 0 {
		return errors.New("[link] and [[peer]] belong together")
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if c.Link.Listen == "" {
		c.Link.Listen = ":9443"
	}
	used := map[string]string{strings.TrimSpace(c.LineKeyText): "the line key", c.Issuer: "this server"}
	if err := c.Link.load(c.withoutKeys); err != nil {
		fail("link.key: %w", err)
	} else if c.Link.Key != nil {
		if used[c.Link.Key.Public().String()] != "" {
			fail("link.key: is the line key")
		}
		used[c.Link.Key.Public().String()] = "this server's own"
	}
	for _, p := range c.Peers {
		fail := func(format string, args ...any) { fail("peer %q: %w", p.Issuer, fmt.Errorf(format, args...)) }
		if err := c.checkOrigin(p.Issuer); err != nil {
			fail("issuer: %w", err)
		}
		if p.Portal != "" {
			if err := c.checkOrigin(p.Portal); err != nil {
				fail("portal: %w", err)
			}
		}
		if host, port, err := net.SplitHostPort(p.Address); err != nil || host == "" || port == "" {
			fail("address must be a host and port")
		}
		var err error
		if p.Key, err = hybrid.ParsePublicKey(p.KeyText); err != nil {
			fail("key: %w", err)
			continue
		}
		for _, name := range []string{p.Issuer, p.Key.String()} {
			if used[name] != "" {
				fail("its issuer or key is also that of %s", used[name])
			}
			used[name] = "peer " + p.Issuer
		}
	}
	return errors.Join(errs...)
}

// load reads this server's private key.
func (l *Link) load(without bool) error {
	switch {
	case strings.HasPrefix(l.KeyFile, "symbolon-"):
		return errors.New("must be a file, not the key itself") // which an error must not repeat
	case l.KeyFile == "":
		return errors.New("is required")
	case without:
		return nil
	}
	text, err := os.ReadFile(l.KeyFile)
	if err == nil {
		l.Key, err = hybrid.ParsePrivateKey(string(text))
	}
	return err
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
		for _, text := range app.KeyTexts {
			key, err := accounts.Key(text).Public()
			if err != nil {
				fail("keys: %w", err)
			}
			app.Keys = append(app.Keys, key)
		}
		switch {
		case app.Public:
			if app.KeyTexts != nil || app.SecretText != "" || app.LegacyWithoutPKCE || app.LegacyWithoutPAR != nil {
				fail("a public app has no keys, secret_sha256 or legacy_without_par, and always needs PKCE")
			}
		case len(app.KeyTexts) > 0:
			if app.SecretText != "" {
				fail("set keys or secret_sha256, not both: a secret beside the keys would let in whoever sees it")
			}
		case app.SecretText == "":
			fail("keys is required, from `symbolon keygen app`. For an app that can't sign, set secret_sha256 or public")
		default:
			sum, err := hex.DecodeString(app.SecretText)
			if err != nil || len(sum) != sha256.Size {
				fail("secret_sha256 must be the hash that `symbolon keygen secret` prints") // not repeated: it may be the secret
				break
			}
			app.SecretHash = [sha256.Size]byte(sum)
		}
		if missing := app.undecided(); (app.Public || app.SecretText != "") && len(missing) > 0 {
			fail("an app without keys must say what else it can't do. If it can do none of it, add:\n%s", strings.Join(missing, "\n"))
		}
		if keyTypes[app.Algorithm()] == "" {
			fail("id_token_algorithm must be one of %q", slices.Sorted(maps.Keys(keyTypes)))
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
			case err != nil || strings.Contains(uri, "#"):
			case u.Host != "" && u.Scheme == "https":
				continue
			case u.Scheme == "http" && isLocalhost(u.Hostname()) && (app.Public || c.Insecure()):
				continue // the person's own device, or a server that only runs on this one
			case app.Public && (strings.Contains(u.Scheme, ".") || u.Scheme == "http" && isLoopback(u.Hostname())):
				continue // RFC 8252: a scheme named after a domain, or this device
			}
			fail("%q must be an https URL without a fragment, or for a public app, lead to the device", uri)
		}
		if to := app.BackchannelLogoutURI; to != "" {
			u, err := url.Parse(to)
			if err != nil || u.Host == "" || u.User != nil || strings.Contains(to, "#") || u.Scheme != "https" && (u.Scheme != "http" || !c.Insecure() || !isLocalhost(u.Hostname())) {
				fail("backchannel_logout_uri must be an https URL without a user or fragment")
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

// undecided returns a line for each strict default that the file neither accepts nor turns off. An app without keys is seldom
// able to do the rest, and one configured before these settings existed would stop working without a word.
func (a *App) undecided() []string {
	var lines []string
	for _, setting := range []struct {
		name  string
		value *bool
	}{{"legacy_without_par", a.LegacyWithoutPAR}, {"legacy_without_dpop", a.LegacyWithoutDPoP}} {
		if setting.value == nil && (!a.Public || setting.name != "legacy_without_par") {
			lines = append(lines, setting.name+" = true")
		}
	}
	if a.IDTokenAlgorithm == "" {
		lines = append(lines, `id_token_algorithm = "RS256"`)
	}
	return lines
}
