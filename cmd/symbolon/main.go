// Command symbolon is a small OpenID Connect provider that signs people in with passkeys only.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/recovery"
	"github.com/justin13888/symbolon/internal/server"
)

var errUsage = errors.New(strings.TrimSpace(`usage:
  symbolon serve -config FILE
  symbolon check -config FILE              check a configuration and everything it names
  symbolon keygen signing                  print a key for signing_keys
  symbolon keygen hybrid                   print a private key for recovery or a replica
  symbolon public -key FILE                print the public half of a hybrid key
  symbolon recover -key FILE -portal URL -email EMAIL [-purpose add-passkey|unblock]
                                           print a recovery line
`))

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "symbolon:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	configPath := flags.String("config", "", "configuration file")
	keyPath := flags.String("key", "", "private key file")
	portal := flags.String("portal", "", "the portal's URL")
	email := flags.String("email", "", "the person's exact email")
	purpose := flags.String("purpose", string(recovery.AddPasskey), "add-passkey or unblock")

	if args[0] == "keygen" && len(args) == 2 {
		return keygen(args[1])
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return errUsage
	}
	switch args[0] {
	case "serve":
		return serve(*configPath)
	case "check":
		_, err := config.Load(*configPath)
		return err
	case "public":
		key, err := readKey(*keyPath)
		if err != nil {
			return err
		}
		fmt.Println(key.Public())
		return nil
	case "recover":
		key, err := readKey(*keyPath)
		if err != nil {
			return err
		}
		now := time.Now()
		line, err := recovery.Sign(key, *portal, recovery.Purpose(*purpose), *email, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "%s for %s at %s, until %s\n", *purpose, *email, *portal, now.Add(recovery.Lifetime).Format(time.TimeOnly))
		fmt.Println(line)
		return nil
	}
	return errUsage
}

func serve(path string) error {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	s, err := server.New(ctx, c)
	if err != nil {
		return err
	}
	return s.Run(ctx)
}

func readKey(path string) (*hybrid.PrivateKey, error) {
	text, err := os.ReadFile(path) //nolint:gosec // the caller's own file
	if err != nil {
		return nil, err
	}
	return hybrid.ParsePrivateKey(string(text))
}

func keygen(kind string) error {
	switch kind {
	case "signing":
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		return pem.Encode(os.Stdout, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	case "hybrid":
		key, err := hybrid.GenerateKey()
		if err != nil {
			return err
		}
		fmt.Println(key.Encode())
		return nil
	}
	return errUsage
}
