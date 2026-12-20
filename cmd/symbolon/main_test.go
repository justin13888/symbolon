package main

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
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
	if got := symbolon(t, "keygen", "secret"); len(got) != 53 { // 52 letters of 5 bits, and a new line
		t.Errorf("secret: %d characters", len(got))
	}
}
