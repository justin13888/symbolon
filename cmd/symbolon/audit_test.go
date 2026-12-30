package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
	"github.com/justin13888/symbolon/internal/trail"
)

func TestAudit(t *testing.T) {
	c := testkit.Servers(t, 1)[0]
	file := filepath.Join(filepath.Dir(c.Database), "0.toml")
	db, err := store.Open(t.Context(), c.Database)
	if err != nil {
		t.Fatal(err)
	}
	day := func(n int) time.Time { return time.Date(2026, 10, n, 12, 0, 0, 0, time.UTC) }
	if _, err := db.Record(t.Context(), []trail.Entry{
		{ID: "a", Time: day(1), Event: "signed_in", Person: "1", Session: "s1", Device: "d1", Passkey: "p1", Client: "192.0.2.1"},
		{ID: "b", Time: day(2), Event: "app_opened", Person: "1", Session: "s1", Device: "d1", Passkey: "p1", App: "notes", SID: "x1", Client: "192.0.2.1"},
		{ID: "c", Time: day(3), Event: "signed_in", Person: "2", Session: "s2", Device: "d2", Passkey: "p2", Client: "192.0.2.2"},
		{ID: "d", Time: day(4), Event: "session_ended", Person: "2", By: "1", Session: "s1", Device: "d1", Target: "s2"},
		{ID: "e", Time: day(9), Event: "token_used", Person: "2", Session: "s2", Times: 7, First: day(5), Last: day(9), Client: "2001:db8:1::/48"},
		{ID: "f", Time: day(10), Event: "token_used", Person: "2", By: "1", App: "1"}, // an app with the ID of an account
	}, 1000); err != nil {
		t.Fatal(err)
	}
	symbolon(t, "end-sessions", "--config", file)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	whole := symbolon(t, "audit", "--config", file)
	lines := strings.SplitAfter(strings.TrimSuffix(whole, "\n"), "\n")
	if len(lines) != 8 || !strings.Contains(lines[6], `"event":"everything_ended"`) || !strings.HasPrefix(lines[7], `{"end":"7 `) {
		t.Fatalf("got %s", whole)
	}
	for want, filter := range map[string][]string{
		"ab d ": {"--account", "1"},
		"cdef":  {"--account", "2"},
		"ab d":  {"--device", "d1"}, "ab": {"--passkey", "p1"},
		"cd e": {"--session", "s2"}, "b": {"--session", "x1"},
		"c": {"--address", "192.0.2.2"}, " e": {"--address", "2001:db8:1:2::3"}, "  ": {"--address", "2001:db8:2::3"},
		"de": {"--since", "2026-10-04T00:00:00Z", "--until", "2026-10-08T00:00:00Z"}, "": {"--account", "3"},
	} {
		got := ""
		for line := range strings.Lines(symbolon(t, append([]string{"audit", "--config", file}, filter...)...)) {
			_, id, _ := strings.Cut(line, `"id":"`)
			got += id[:1]
		}
		if got != strings.ReplaceAll(want, " ", "") {
			t.Errorf("%q: got %q, not %q", filter, got, want)
		}
	}

	// An ID that's cut short doesn't look like nothing happened, nor a trail that lost its oldest entries like a whole one.
	if said, err := says(t, "audit", "--config", file, "--device", "d"); err != nil || !strings.Contains(said, "0 of 7 entries fit, and the oldest one has the number 1\n") {
		t.Errorf("%v: %s", err, said)
	}
	if said, err := says(t, "audit", "--copy", keep(t, lines[2:]...), "--account", "2"); err == nil || !strings.Contains(said, "4 of 5 entries fit, and the oldest one has the number 3\n") {
		t.Errorf("%v: %s", err, said)
	}

	// The copy needs no server, and nothing else of it.
	if err := os.RemoveAll(filepath.Dir(c.Database)); err != nil {
		t.Fatal(err)
	}
	if got := symbolon(t, "audit", "--copy", keep(t, lines...)); got != whole {
		t.Errorf("the copy of the copy is %s", got)
	}
	for name, lines := range map[string][]string{
		"changed":          append([]string{strings.Replace(lines[0], "192.0.2.1", "192.0.2.9", 1)}, lines[1:]...),
		"removed":          slices.Concat(lines[:2], lines[3:]),
		"put in between":   slices.Insert(slices.Clone(lines), 3, strings.Replace(lines[2], `"s2"`, `"s3"`, 1)),
		"the first gone":   lines[1:],
		"the last gone":    slices.Concat(lines[:6], lines[7:]),
		"cut short":        lines[:4],
		"followed by more": append(slices.Clone(lines), "\n", lines[0]),
		"filtered":         {lines[0], lines[1]},
		"empty":            nil,
	} {
		if _, err := try(t, "audit", "--copy", keep(t, lines...)); err == nil {
			t.Errorf("%s: it doesn't show", name)
		}
	}
}

// keep writes a copy of a trail and returns where it is.
func keep(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "copy")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// says runs one command and returns what it says beside what it prints.
func says(t *testing.T, args ...string) (string, error) {
	t.Helper()
	stderr := os.Stderr
	defer func() { os.Stderr = stderr }()
	read, write, _ := os.Pipe()
	os.Stderr = write
	_, err := try(t, args...)
	_ = write.Close()
	said, _ := io.ReadAll(read)
	return string(said), err
}

// TestAuditOfAnotherServer reads what a server has of another one's trail, and shows when that isn't what the other one signed.
func TestAuditOfAnotherServer(t *testing.T) {
	all := testkit.Servers(t, 2)
	home, of := all[0], all[1]
	file := filepath.Join(filepath.Dir(home.Database), "0.toml")
	db, err := store.Open(t.Context(), home.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	fails := func(when, want string, more ...string) {
		t.Helper()
		if out, err := try(t, append([]string{"audit", "--server", of.Name()}, more...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %s", when, err, out)
		}
	}
	fails("before it said anything", "has said nothing", "--config", file)
	var texts []string
	before := ""
	for i, person := range []string{"1", "2"} {
		text, err := (&trail.Entry{Number: int64(i + 1), Before: before, ID: "x", Time: time.Now(), Server: of.Name(), Event: "signed_in", Person: person}).Text()
		if err != nil {
			t.Fatal(err)
		}
		before = trail.Hash(text)
		texts = append(texts, text)
	}
	follow := func(as *config.Config, has int64, hash, end string, texts ...string) {
		t.Helper()
		last, _ := trail.Parse(end)
		statement, err := json.Marshal(trail.Statement{Server: of.Name(), Has: has, Hash: hash, First: 1, Last: last, End: end})
		if err != nil {
			t.Fatal(err)
		}
		signature, err := as.Link.Key.Sign(trail.Purpose, statement)
		if err != nil {
			t.Fatal(err)
		}
		m, err := trail.ReadMessage(strings.Join(append([]string{string(statement), base64.StdEncoding.EncodeToString(signature)}, texts...), "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := db.Follow(t.Context(), of.Name(), m, 1<<20, time.Hour, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	end := trail.End(2, before)
	follow(of, 0, "", end, texts...)
	if got := symbolon(t, "audit", "--server", of.Name(), "--config", file); got != strings.Join(texts, "\n")+"\n" {
		t.Errorf("got %s", got)
	}
	if got := symbolon(t, "audit", "--server", of.Name(), "--config", file, "--account", "2"); got != texts[1]+"\n" {
		t.Errorf("got %s", got)
	}
	fails("with a copy", "needs --config", "--copy", file)
	// Entries that say they're another server's could pass as that one's.
	texts[1], err = (&trail.Entry{Number: 3, Before: before, ID: "x", Server: home.Name()}).Text()
	if err != nil {
		t.Fatal(err)
	}
	follow(of, 2, before, trail.End(3, trail.Hash(texts[1])), texts[1])
	fails("one of another server's", "1 things are wrong", "--config", file)
	before, end = trail.Hash(texts[1]), trail.End(3, trail.Hash(texts[1]))
	raw, err := sql.Open("sqlite", home.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close() //nolint:errcheck // a test
	if _, err := raw.ExecContext(t.Context(), "DELETE FROM copies WHERE number = 2"); err != nil {
		t.Fatal(err)
	}
	fails("one is gone", "isn't what was written", "--config", file)
	follow(home, 3, before, end) // which a thief of the database could store, without the other one's key
	const not = "WRONG: not with the key in the configuration: auth2.example.com "
	signed := func(when string, want ...string) {
		t.Helper()
		said, err := says(t, "audit", "--server", of.Name(), "--config", file)
		var got []string
		for _, one := range regexp.MustCompile(`(?m)^(.*signed.*): .*"end":"\d+ (.{4})`).FindAllStringSubmatch(said, -1) {
			got = append(got, one[1]+" "+one[2])
		}
		if err == nil || !slices.Equal(got, want) { // some entries are wrong too
			t.Errorf("%s: %v, and it says %s", when, err, said)
		}
	}
	signed("someone else signed", not+"signed last "+before[:4])

	// What contradicts what it said before is shown, with who signed it. Once its link key is replaced, that's neither for what the old one signed.
	follow(of, 3, before, end)
	other, first := trail.Hash("another"), trail.Hash(texts[0])
	follow(of, 3, other, trail.End(3, other))
	const name = "auth2.example.com "
	signed("one alarm", name+"signed "+before[:4], name+"but then signed "+other[:4], name+"signed last "+other[:4])
	key, err := hybrid.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.ReplaceAll(text, []byte(of.Link.Key.Public().String()), []byte(key.Public().String())), 0o600); err != nil {
		t.Fatal(err)
	}
	of.Link.Key = key
	follow(of, 0, "", trail.End(1, first), texts[0]) // shorter
	signed("another key", not+"signed "+before[:4], not+"but then signed "+other[:4], not+"signed "+other[:4], name+"but then signed "+first[:4], name+"signed last "+first[:4])
	if err := os.WriteFile(file, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(t.Context(), "UPDATE disputed SET was = replace(was, '\"last\":3', '\"last\":4')"); err != nil {
		t.Fatal(err)
	}
	signed("an accusation that's made up", not+"signed "+before[:4], name+"but then signed "+other[:4], not+"signed "+other[:4], not+"but then signed "+first[:4], not+"signed last "+first[:4])
}
