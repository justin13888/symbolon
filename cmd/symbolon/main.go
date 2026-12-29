// Command symbolon is a small OpenID Connect provider that signs people in with passkeys only.
package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/server"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/trail"
)

// cli is every command and its flags.
type cli struct {
	Serve       serve       `cmd:"" help:"Run the server."`
	Check       check       `cmd:"" help:"Check a configuration and every file it names, and whether this version can start on the database. Changes nothing."`
	Keygen      keygen      `cmd:"" help:"Print a new private key."`
	EndSessions endSessions `cmd:"" help:"End every session on this server. Run it on a restored database before serving it."`
	Audit       audit       `cmd:"" help:"Print this server's audit trail, or part of it, and check that nothing in it was changed."`
	Public      publicKey   `cmd:"" help:"Print the public half of a hybrid key."`
	Approve     approval    `cmd:"" help:"Show the changes that wait for approval, and sign those you say yes to."`
	Line        signLine    `cmd:"" help:"Print a signed line, to paste at a portal's /line."`
}

// main runs the command named on the command line.
func main() {
	command := kong.Parse(&cli{}, kong.Description("Passkey-only OpenID Connect provider."), kong.UsageOnError())
	command.FatalIfErrorf(command.Run(command))
}

// serve is the command that runs the server.
type serve struct {
	Config string `required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file."`
}

// Run serves until the process is told to stop.
func (c *serve) Run() error {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	loaded, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	for _, warning := range loaded.Warnings() {
		slog.Warn("weaker than the default", "setting", warning)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	s, err := server.New(ctx, loaded)
	if err != nil {
		return err
	}
	return s.Run(ctx)
}

// check is the command that checks a configuration.
type check struct {
	Config      string `required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file."`
	WithoutKeys bool   `help:"Don't read the key files, for a check where they aren't. Prints which signing keys the apps need."`
}

// Run loads the configuration and reports every problem, then every setting that's weaker than the default. Those are
// someone's choice, so they're no failure. Then it tries the database. Its last line starts with yes, or no if starting would be a mistake.
func (c *check) Run() error {
	load := config.Load
	if c.WithoutKeys {
		load = config.LoadWithoutKeys
	}
	loaded, err := load(c.Config)
	if err != nil {
		return err
	}
	if c.WithoutKeys {
		for _, needed := range loaded.NeedsKeys() {
			fmt.Printf("not checked: signing_keys must hold an %s key, for app %q\n", needed.Type, needed.App)
		}
	}
	for _, warning := range loaded.Warnings() {
		fmt.Println("warning:", warning)
	}
	if _, err := os.Stat(loaded.Database); c.WithoutKeys && errors.Is(err, os.ErrNotExist) {
		fmt.Println("not checked: there's no database at", loaded.Database)
		return nil
	}
	return begin(loaded)
}

// begin prints what starting this version on the database would do, and fails if it's better not to.
func begin(c *config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt) // so that the copy goes
	defer stop()
	var names []string
	for _, p := range c.Peers {
		names = append(names, p.Name())
	}
	trial, err := store.Try(ctx, c.Database, c.LineKey, c.RPID, names)
	if err != nil {
		return err
	}
	for _, warning := range trial.Warnings {
		fmt.Println("warning:", warning)
	}
	var not []string
	switch {
	case trial.From == "":
		fmt.Println("database:", c.Database, "is new")
	case len(trial.Gains) == 0:
		fmt.Printf("database: %s is from %s, and stays as it is\n", c.Database, trial.From)
	default:
		fmt.Printf("database: %s is from %s, and gets %s\n", c.Database, trial.From, strings.Join(trial.Gains, ", "))
		fmt.Println("snapshot:", store.Snapshot(c.Database), "is made first")
	}
	switch {
	case trial.From == "":
	case trial.Lost == "":
		fmt.Printf("going back: %s can use the database afterwards\n", trial.Back)
	case trial.Back != "":
		fmt.Printf("going back: NOT POSSIBLE to %s. %s can use what's in it\n", trial.Lost, trial.Back)
	default:
		fmt.Println("going back: NOT POSSIBLE. No older version can use what's in it")
	}
	if trial.Back != "" {
		fmt.Println("before going back: take [trail] out of the configuration, and for 0.7.0-rc.1 or 0.6 also [beta] and every backchannel_logout_uri, which those don't know")
	}
	if trial.Waits {
		not = append(not, "this server would wait for symbolon approve --baseline")
	}
	for _, p := range trial.Peers {
		said := cmp.Or(p.Version, "a version that doesn't say, such as 0.6")
		if p.Holds == "" {
			said = "not heard from yet"
		} else if p.Behind(server.Version) {
			not = append(not, "upgrade "+p.Name+" first, one minor version at a time")
		}
		fmt.Printf("server %s: %s\n", p.Name, said)
	}
	if len(not) > 0 {
		return errors.New("no: " + strings.Join(not, ", and "))
	}
	fmt.Println("yes: this version can start here")
	return nil
}

// endSessions is the command that ends what a restored database brings back.
type endSessions struct {
	Config string `required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file."`
}

// Run ends every session in the configured database. It makes no new one, which would mean a wrong path, and upgrades none.
func (c *endSessions) Run() error {
	loaded, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := store.OpenAsIs(ctx, loaded.Database)
	if err != nil {
		return err
	}
	count, err := db.EndEverything(ctx)
	if err == nil {
		said := trail.Entry{ID: rand.Text(), Time: time.Now().UTC().Truncate(time.Millisecond), Server: loaded.Name(), Event: "everything_ended"}
		if _, err = db.Record(ctx, []trail.Entry{said}, loaded.Trail.Entries); errors.Is(err, store.ErrTrailFull) {
			err = nil
		}
	}
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}
	fmt.Printf("ended %d sessions\n", count)
	return nil
}

// keygen groups the commands that make keys.
type keygen struct {
	Signing signingKey `cmd:"" help:"A key for signing_keys."`
	Hybrid  hybridKey  `cmd:"" help:"The line key, or a key for the link to other servers."`
	App     appKey     `cmd:"" help:"A key for an app or a machine to prove itself with, and the public half to configure."`
	Secret  newSecret  `cmd:"" help:"A secret for a machine or an app that can't use a key, and the hash of it to configure."`
}

// signingKey is the command that makes a key for signing ID tokens.
type signingKey struct {
	Algorithm string `enum:"EdDSA,RS256" default:"EdDSA" help:"What it signs with: EdDSA, or RS256 for apps that need it."`
}

// Run prints a key as PEM.
func (c *signingKey) Run() error {
	if c.Algorithm == "RS256" {
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return err
		}
		return printKey(key)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	return printKey(key)
}

// printKey prints a private key as PKCS #8 in PEM.
func printKey(key any) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return pem.Encode(os.Stdout, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// appKey is the command that makes a key for an app or a machine.
type appKey struct{}

// Run prints the private key alone on standard output, and what this server keeps of it on standard error.
func (appKey) Run() error {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "# For an app, in the configuration. For a machine, in its account:\nkeys = ['%s']\n", accounts.NewKey(public))
	return printKey(key)
}

// hybridKey is the command that makes a line key, or a key for the link to other servers.
type hybridKey struct{}

// Run prints an Ed25519 and ML-DSA-65 key pair as one line.
func (hybridKey) Run() error {
	key, err := hybrid.GenerateKey()
	if err != nil {
		return err
	}
	fmt.Println(key.Encode())
	return nil
}

// newSecret is the command that makes an app's or a machine's secret.
type newSecret struct {
	Days int `default:"365" help:"How many days a machine's works, up to 400. An app's works until it's replaced."`
}

// Run prints the secret alone on standard output, and what this server keeps of it on standard error.
func (c *newSecret) Run() error {
	if most := int(accounts.MaxSecret / (24 * time.Hour)); c.Days < 1 || c.Days > most {
		return fmt.Errorf("a secret must work for 1 to %d days", most)
	}
	text, kept := accounts.NewSecret(time.Now().Add(time.Duration(c.Days) * 24 * time.Hour))
	fmt.Fprintf(os.Stderr, `# For an app, in the configuration:
secret_sha256 = %q

# For a machine that can't use a key, in its account, which also needs legacy_without_dpop = true at the top. servers names those it works at, as their issuers do without https://.
[[secrets]]
hash = %q
expires = %s
servers = []
`, kept.Hash, kept.Hash, kept.Expires.Format(time.RFC3339))
	fmt.Println(text)
	return nil
}

// publicKey is the command that prints what a server may know of a key.
type publicKey struct {
	Key []byte `required:"" type:"filecontent" placeholder:"FILE" help:"Private key file, or - for standard input."`
}

// Run prints the half of the key that goes in a configuration.
func (c *publicKey) Run() error {
	key, err := hybrid.ParsePrivateKey(string(c.Key))
	if err != nil {
		return err
	}
	fmt.Println(key.Public())
	return nil
}

// signLine groups the commands that sign a line. They need no server, so they can't know what's there: a portal refuses a line
// that isn't newer.
type signLine struct {
	Key  []byte `required:"" type:"filecontent" placeholder:"FILE" help:"Line key file, or - for standard input."`
	RPID string `required:"" name:"rp-id" placeholder:"DOMAIN" help:"The servers' rp_id."`
	// Valid is the only setting of how long a line works. The server bounds it.
	Valid time.Duration `default:"30m" placeholder:"DURATION" help:"How long it can be pasted, up to 30m."`

	Invite        invite        `cmd:"" help:"Let someone make a passkey, which then waits for approval, when nobody can sign in to make a link."`
	SetAccount    setAccount    `cmd:"" help:"Save an account, new or changed."`
	RemoveAccount removeAccount `cmd:"" help:"Remove an account with everything it has."`
}

// invite is the command that signs what allows making a passkey.
type invite struct {
	Who       string `arg:"" help:"The account's email or username."`
	StartOver bool   `help:"The passkey replaces all others, and lifts a block."`
}

// Run signs the line.
func (a *invite) Run(c *signLine) error {
	return c.sign(facts.Line{Purpose: facts.Invite, Who: a.Who, Replace: a.StartOver}, a.Who)
}

// removeAccount is the command that signs that an account is gone.
type removeAccount struct {
	ID string `arg:"" help:"The account's ID, which never changes."`
}

// Run signs the line.
func (a *removeAccount) Run(c *signLine) error {
	return c.sign(facts.Line{Purpose: facts.RemoveAccount, Who: a.ID}, "account "+a.ID)
}

// setAccount is the command that signs a whole account.
type setAccount struct {
	File string `arg:"" type:"existingfile" help:"The account, as in account.example.toml."`
}

// Run signs the account in the file.
func (a *setAccount) Run(c *signLine) error {
	var saved accounts.Account
	if err := config.Decode(a.File, &saved); err != nil {
		return err
	}
	return c.sign(facts.Line{Purpose: facts.SetAccount, Account: &saved}, "account "+saved.ID+" ("+saved.Username+")")
}

// sign prints the line alone on standard output, and what it does on standard error.
func (c *signLine) sign(l facts.Line, who string) error {
	key, err := hybrid.ParsePrivateKey(string(c.Key))
	if err != nil {
		return err
	}
	now := time.Now()
	l.Audience = c.RPID
	signed, err := facts.Sign(key, l, now, 0, c.Valid)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s for %s under %s, until %s\n", l.Purpose, who, c.RPID, now.Add(c.Valid).Format(time.TimeOnly))
	fmt.Println(signed.Text)
	return nil
}
