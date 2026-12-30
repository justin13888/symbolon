package main

import (
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/server"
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

// The last line says yes or no, and nothing is changed either way.
func TestCheckSaysYesOrNo(t *testing.T) {
	c := testkit.Servers(t, 2)[0]
	file := filepath.Join(filepath.Dir(c.Database), "0.toml")
	said := func(want ...string) {
		t.Helper()
		got := symbolon(t, "check", "--config", file)
		for _, one := range want {
			if !strings.Contains(got, one) {
				t.Errorf("no %q in %s", one, got)
			}
		}
		if !strings.HasSuffix(got, "\nyes: this version can start here\n") {
			t.Errorf("no yes at the end of %s", got)
		}
	}
	refused := func(want string) {
		t.Helper()
		if got, err := try(t, "check", "--config", file); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(got, "yes:") {
			t.Errorf("got %v, not %q, after %s", err, want, got)
		}
	}
	said("0.db is new")
	if got := symbolon(t, "check", "--without-keys", "--config", file); !strings.HasSuffix(got, "not checked: there's no database at "+c.Database+"\n") {
		t.Errorf("without keys: %s", got)
	}

	db, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	if err := db.Trust(t.Context(), c.LineKey, c.RPID); err != nil {
		t.Fatal(err)
	}
	said("is from 0.7, and stays as it is", "going back: 0.6 can use", "before going back: take [trail] ", "server auth2.example.com: not heard from yet")
	hears := func(version string) {
		t.Helper()
		if err := db.Heard(t.Context(), store.Peer{Name: "auth2.example.com", Holds: "x", Says: facts.Says{Version: version}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	hears("")
	said("server auth2.example.com: a version that doesn't say, such as 0.6")
	defer func(before string) { server.Version = before }(server.Version)
	server.Version = "v0.7.0"
	hears("v0.7.1")
	said("server auth2.example.com: v0.7.1")
	server.Version = "v0.8.0"
	hears("")
	refused("no: upgrade auth2.example.com first")
	server.Version = "dev"

	guide, err := os.ReadFile("../../docs/deployment.md")
	if err != nil {
		t.Fatal(err)
	}
	_, back, _ := strings.Cut(string(guide), "\n### Back\n")
	_, back, _ = strings.Cut(back, "Go on if it says `")
	goOn, _, _ := strings.Cut(back, "`")
	said(goOn)
	raw, err := sql.Open("sqlite", c.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close() //nolint:errcheck // a test
	run := func(change string) {
		t.Helper()
		if _, err := raw.ExecContext(t.Context(), change); err != nil {
			t.Fatal(err)
		}
	}
	machine := testkit.Accounts()[2]
	learn := func(l facts.Line) {
		t.Helper()
		if err := db.Learn(t.Context(), []facts.Line{testkit.Sign(t, l)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	learn(facts.Line{Purpose: facts.SetAccount, Account: &machine})
	said(`warning: account "3": it doesn't say where the machine calls from`, "names no servers", goOn)
	machine.From = []string{accounts.Anywhere} // which 0.6 would ignore
	learn(facts.Line{Purpose: facts.SetAccount, Account: &machine})
	said(`warning: account "3": from = ["anywhere"]`, "going back: NOT POSSIBLE to 0.6. 0.7.0-rc.2 can use what's in it\n")
	machine.From = nil // as only a command could sign it now
	learn(facts.Line{Purpose: facts.SetAccount, Account: &machine})
	said(goOn)
	run("INSERT INTO meta VALUES ('oldest', '15')")
	said("is from 0.7, and stays as it is", "going back: NOT POSSIBLE. No older version")
	if got := symbolon(t, "check", "--config", file); strings.Contains(got, goOn) {
		t.Errorf("the guide goes back on %q in %s", goOn, got)
	}
	run("DELETE FROM meta WHERE key = 'oldest'")
	// What 0.6 leaves has none of what came after it.
	run("DROP TABLE copies; DROP TABLE marks; DROP TABLE disputed; DROP TABLE followed; DROP TABLE trail; DROP TRIGGER sessions_note_end; DROP TRIGGER meta_note_older; DROP TABLE noted; ALTER TABLE peers DROP COLUMN version; ALTER TABLE peers DROP COLUMN reads; DROP TABLE later; DROP TABLE secret_uses; DROP TABLE logouts; DROP TABLE visits; DROP TRIGGER grants_visit; DROP TRIGGER sessions_end; DROP TRIGGER refusals_end; DROP TABLE joins; DROP TABLE devices; DROP TABLE cookies; DROP INDEX sessions_device; ALTER TABLE sessions DROP COLUMN device; ALTER TABLE sessions DROP COLUMN address; ALTER TABLE machine_tokens DROP COLUMN key; PRAGMA user_version = 7")
	said("is from 0.6, and gets cookies.browser, cookies.shared, copies.hash, copies.id, copies.number, copies.peer, copies.text, copies.time, devices.created, devices.expires, devices.id, devices.name, devices.person, devices.shared, disputed.id, disputed.now, disputed.peer, disputed.time, disputed.was, followed.alarmed, followed.copied, followed.heard, followed.newest, followed.peer, followed.place, followed.said, followed.size, joins.device, joins.mark, joins.portal, joins.server, joins.signed_in, later.text, logouts.app, logouts.expires, logouts.next, logouts.person, logouts.session, logouts.tries, machine_tokens.key, marks.number, marks.peer, marks.time, noted.more, noted.number, noted.text, peers.reads, peers.version, secret_uses.account, secret_uses.secret, secret_uses.used, sessions.address, sessions.device, trail.number, trail.text, trail.time, visits.app, visits.person, visits.session\n", "snapshot: "+store.Snapshot(c.Database)+" is made first\n", "going back: 0.6 can use", goOn)
	run("PRAGMA user_version = 6")
	refused("go through 0.6.1 first")
	run("PRAGMA user_version = 7")

	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	key := symbolon(t, "keygen", "hybrid")
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "other.key"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	public := strings.TrimSpace(symbolon(t, "public", "--key", filepath.Join(filepath.Dir(file), "other.key")))
	if err := os.WriteFile(file, []byte(strings.Replace(string(text), c.LineKeyText, public, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("no: this server would wait for symbolon approve --baseline")

	if err := os.WriteFile(file, []byte(strings.Replace(string(text), c.Database, file, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("isn't a database of symbolon's")
	if err := os.WriteFile(file, []byte(strings.Replace(string(text), c.Database, "/nowhere/0.db", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("/nowhere")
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
	if got := symbolon(t, "keygen", "secret"); len(got) != 69 { // the prefix, 52 letters of 5 bits, and a new line
		t.Errorf("secret: %d characters", len(got))
	}
	for _, days := range []int{0, 401, 1 << 60} {
		if (&newSecret{Days: days}).Run() == nil {
			t.Errorf("a secret for %d days", days)
		}
	}
}
