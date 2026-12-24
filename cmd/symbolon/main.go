// Command symbolon is a small OpenID Connect provider that signs people in with passkeys only.
package main

import (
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
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/line"
	"github.com/justin13888/symbolon/internal/server"
	"github.com/justin13888/symbolon/internal/store"
)

// cli is every command and its flags.
type cli struct {
	Serve       serve       `cmd:"" help:"Run the server."`
	Check       check       `cmd:"" help:"Check a configuration and every file it names."`
	Keygen      keygen      `cmd:"" help:"Print a new private key."`
	EndSessions endSessions `cmd:"" help:"End every session on this server. Run it on a restored database before serving it."`
	Public      publicKey   `cmd:"" help:"Print the public half of a hybrid key."`
	Line        signLine    `cmd:"" help:"Print a signed line, which makes one change in the portal, once."`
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
// someone's choice, so they're no failure.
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
	return nil
}

// endSessions is the command that ends what a restored database brings back.
type endSessions struct {
	Config string `required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file."`
}

// Run ends every session in the configured database. It refuses to make a new one, which would mean a wrong path.
func (c *endSessions) Run() error {
	loaded, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	if _, err := os.Stat(loaded.Database); err != nil {
		return err
	}
	ctx := context.Background()
	db, err := store.Open(ctx, loaded.Database)
	if err != nil {
		return err
	}
	count, err := db.EndEverything(ctx)
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}
	fmt.Printf("ended %d sessions\n", count)
	return nil
}

// keygen groups the commands that make keys.
type keygen struct {
	Signing signingKey `cmd:"" help:"A key for signing_keys."`
	Hybrid  hybridKey  `cmd:"" help:"A key for signed lines, or for a replica."`
	App     appKey     `cmd:"" help:"A key for an app to prove itself with, and the public half to configure."`
	Secret  newSecret  `cmd:"" help:"A secret for a machine, or for an app that can't use a key, and the hash of it to configure."`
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

// appKey is the command that makes a key for an app.
type appKey struct{}

// Run prints the private key alone on standard output, and what this server keeps of it on standard error.
func (appKey) Run() error {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	jwk, err := jose.JSONWebKey{Key: public}.MarshalJSON()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "# In the configuration:\nkeys = ['%s']\n", jwk)
	return printKey(key)
}

// hybridKey is the command that makes a key for signed lines or replicas.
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
	Days int `default:"365" help:"How many days a machine's works. An app's works until it's replaced."`
}

// Run prints the secret alone on standard output, and what this server keeps of it on standard error.
func (c *newSecret) Run() error {
	if c.Days < 1 {
		return errors.New("a secret must work for at least a day")
	}
	text, kept := accounts.NewSecret(time.Now().AddDate(0, 0, c.Days))
	fmt.Fprintf(os.Stderr, "# For an app, in the configuration:\nsecret_sha256 = %q\n\n# For a machine, in its account:\n[[secrets]]\nhash = %q\nexpires = %s\n", kept.Hash, kept.Hash, kept.Expires.Format(time.RFC3339))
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

// signLine groups the commands that sign a line. They need no server.
type signLine struct {
	Key    []byte `required:"" type:"filecontent" placeholder:"FILE" help:"Line key file, or - for standard input."`
	Portal string `required:"" placeholder:"URL" help:"The portal's URL."`
	// Valid is the only setting of how long a line works. The server bounds it.
	Valid time.Duration `placeholder:"DURATION" help:"How long it works, up to 30m. By default 5m for add-passkey and start-over, and 30m for the others."`

	AddPasskey    about      `cmd:"" help:"Let a person add a passkey: their first, or after losing one."`
	StartOver     about      `cmd:"" help:"Let a person replace all their passkeys with a new one, and lift a block."`
	Unblock       about      `cmd:"" help:"Lift a block."`
	SetAccount    setAccount `cmd:"" help:"Save an account, new or changed."`
	RemoveAccount about      `cmd:"" help:"Remove an account with everything it has."`
}

// about names the account a line is for.
type about struct {
	Who string `arg:"" help:"The account's email or username."`
}

// Run signs the line that has the command's own name.
func (a *about) Run(c *signLine, command *kong.Context) error {
	return c.sign(line.Line{Purpose: line.Purpose(command.Selected().Name), Who: a.Who}, a.Who)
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
	return c.sign(line.Line{Purpose: line.SetAccount, Account: &saved}, "account "+saved.ID+" ("+saved.Username+")")
}

// sign prints the line alone on standard output, and what it does on standard error.
func (c *signLine) sign(l line.Line, who string) error {
	key, err := hybrid.ParsePrivateKey(string(c.Key))
	if err != nil {
		return err
	}
	now := time.Now()
	l.Audience = c.Portal
	if c.Valid == 0 {
		c.Valid = l.Purpose.Lifetime()
	}
	text, err := line.Sign(key, l, now, c.Valid)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s for %s at %s, until %s\n", l.Purpose, who, c.Portal, now.Add(c.Valid).Format(time.TimeOnly))
	fmt.Println(text)
	return nil
}
