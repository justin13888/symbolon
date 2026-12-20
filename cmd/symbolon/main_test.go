package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"

	"github.com/justin13888/symbolon/internal/line"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// symbolon runs one command and returns what it prints.
func symbolon(t *testing.T, args ...string) string {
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
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(read)
	return string(text)
}

func TestEndSessions(t *testing.T) {
	c, _, _ := testkit.Configs(t)
	command := endSessions{Config: filepath.Join(filepath.Dir(c.Database), "portal.toml")}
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
	for _, args := range [][]string{{"unblock", "ada@example.com"}, {"start-over", "ada"}, {"set-account", "../../account.example.toml"}} {
		got := symbolon(t, append([]string{"line", "--key", key, "--portal", "https://account.example.com"}, args...)...)
		payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(got, ".")[1])
		if !strings.HasPrefix(got, "symbolon-line-v1.") || strings.Count(got, "\n") != 1 || !strings.Contains(string(payload), `"purpose":"`+args[0]+`"`) {
			t.Errorf("%s: %s", args[0], got)
		}
	}
	for want, args := range map[time.Duration][]string{
		5 * time.Minute:  {"add-passkey", "ada"},
		30 * time.Minute: {"unblock", "ada"},
		2 * time.Minute:  {"unblock", "ada", "--valid", "2m"},
	} {
		got := symbolon(t, append([]string{"line", "--key", key, "--portal", "https://account.example.com"}, args...)...)
		raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(got, ".")[1])
		var l line.Line
		if err := json.Unmarshal(raw, &l); err != nil || l.Expires.Sub(l.Created) != want {
			t.Errorf("%q: works for %s, want %s", args, l.Expires.Sub(l.Created), want)
		}
	}
	if got := symbolon(t, "keygen", "secret"); len(got) != 53 { // 52 letters of 5 bits, and a new line
		t.Errorf("secret: %d characters", len(got))
	}
}
