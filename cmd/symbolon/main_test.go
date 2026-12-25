package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// symbolon runs one command, which must succeed, and returns what it prints.
func symbolon(t *testing.T, args ...string) string {
	t.Helper()
	text, err := try(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// try runs one command and returns what it prints.
func try(t *testing.T, args ...string) (string, error) {
	t.Helper()
	parser, err := kong.New(&cli{})
	if err != nil {
		t.Fatal(err)
	}
	command, err := parser.Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	out := os.Stdout
	defer func() { os.Stdout = out }()
	read, write, _ := os.Pipe()
	os.Stdout = write
	err = command.Run(command)
	_ = write.Close()
	text, _ := io.ReadAll(read)
	return string(text), err
}

func TestEndSessions(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	command := endSessions{Config: filepath.Join(filepath.Dir(c.Database), "0.toml")}
	if err := command.Run(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("without a database: %v", err)
	}
	if _, err := os.Stat(c.Database); err == nil {
		t.Error("it made a database")
	}
	db, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if got := symbolon(t, "end-sessions", "--config", command.Config); got != "ended 0 sessions\n" {
		t.Errorf("got %q", got)
	}
}

func TestCommands(t *testing.T) {
	if got := symbolon(t, "keygen", "signing"); !strings.HasPrefix(got, "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("signing key: %s", got)
	}
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte(symbolon(t, "keygen", "hybrid")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := symbolon(t, "public", "--key", key); !strings.HasPrefix(got, "symbolon-public-v1.") {
		t.Errorf("public half: %s", got)
	}
	for want, args := range map[time.Duration][]string{
		facts.MaxLifetime: {"set-account", "../../account.example.toml"},
		5 * time.Minute:   {"invite", "ada", "--start-over", "--valid", "5m"},
		2 * time.Minute:   {"remove-account", "7", "--valid", "2m"},
	} {
		got := symbolon(t, append([]string{"line", "--key", key, "--rp-id", "example.com"}, args...)...)
		l, err := facts.Read(strings.TrimSpace(got))
		if err != nil || strings.Count(got, "\n") != 1 || string(l.Purpose) != args[0] || l.Audience != "example.com" || time.Duration(l.Expires-l.Time)*time.Millisecond != want {
			t.Errorf("%q: %+v, %v", args, l, err)
		}
	}
	if got := symbolon(t, "keygen", "secret"); len(got) != 53 { // 52 letters of 5 bits, and a new line
		t.Errorf("secret: %d characters", len(got))
	}
}
