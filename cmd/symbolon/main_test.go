package main

import (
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
	err = command.Run()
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
	got := symbolon(t, "recover", "--key", key, "--portal", "https://account.example.com", "--email", "ada@example.com")
	if !strings.HasPrefix(got, "symbolon-recovery-v1.") || strings.Count(got, "\n") != 1 {
		t.Errorf("recovery line: %s", got)
	}
}
