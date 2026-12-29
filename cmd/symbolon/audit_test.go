package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

	// The copy needs no server, and nothing else of it.
	dir := t.TempDir()
	if err := os.RemoveAll(filepath.Dir(c.Database)); err != nil {
		t.Fatal(err)
	}
	copied := func(lines ...string) string {
		path := filepath.Join(dir, "copy")
		if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if got := symbolon(t, "audit", "--copy", copied(lines...)); got != whole {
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
		if _, err := try(t, "audit", "--copy", copied(lines...)); err == nil {
			t.Errorf("%s: it doesn't show", name)
		}
	}
}
