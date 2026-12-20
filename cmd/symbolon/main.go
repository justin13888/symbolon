// Command symbolon is a small OpenID Connect provider that signs people in with passkeys only.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/recovery"
	"github.com/justin13888/symbolon/internal/server"
)

// cli is every command and its flags.
type cli struct {
	Serve   serve       `cmd:"" help:"Run the server."`
	Check   check       `cmd:"" help:"Check a configuration and every file it names."`
	Keygen  keygen      `cmd:"" help:"Print a new private key."`
	Public  publicKey   `cmd:"" help:"Print the public half of a hybrid key."`
	Recover recoverLine `cmd:"" help:"Print a recovery line, which works once for 30 minutes."`
}

// main runs the command named on the command line.
func main() {
	command := kong.Parse(&cli{}, kong.Description("Passkey-only OpenID Connect provider."), kong.UsageOnError())
	command.FatalIfErrorf(command.Run())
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
	Config string `required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file."`
}

// Run loads the configuration and reports every problem.
func (c *check) Run() error {
	_, err := config.Load(c.Config)
	return err
}

// keygen groups the commands that make keys.
type keygen struct {
	Signing signingKey `cmd:"" help:"A key for signing_keys."`
	Hybrid  hybridKey  `cmd:"" help:"A key for recovery lines, or for a replica."`
}

// signingKey is the command that makes a key for signing ID tokens.
type signingKey struct{}

// Run prints an RSA key as PEM.
func (signingKey) Run() error {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return pem.Encode(os.Stdout, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// hybridKey is the command that makes a key for recovery or replicas.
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

// recoverLine is the command that signs a recovery line. It needs no server.
type recoverLine struct {
	Key     []byte           `required:"" type:"filecontent" placeholder:"FILE" help:"Recovery key file, or - for standard input."`
	Portal  string           `required:"" placeholder:"URL" help:"The portal's URL."`
	Email   string           `required:"" placeholder:"EMAIL" help:"The person's exact email."`
	Purpose recovery.Purpose `enum:"add-passkey,unblock" default:"add-passkey" help:"One of: ${enum}."`
}

// Run prints the line alone on standard output, and what it allows on standard error.
func (c *recoverLine) Run() error {
	key, err := hybrid.ParsePrivateKey(string(c.Key))
	if err != nil {
		return err
	}
	now := time.Now()
	line, err := recovery.Sign(key, c.Portal, c.Purpose, c.Email, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s for %s at %s, until %s\n", c.Purpose, c.Email, c.Portal, now.Add(recovery.Lifetime).Format(time.TimeOnly))
	fmt.Println(line)
	return nil
}
