// Package docs holds no code. Its tests keep the documents true.
package docs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// table is one of a document's tables.
type table struct {
	heading []string
	rows    [][]string
}

// read returns a file's text.
func read(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// tables returns every table in a document.
func tables(t *testing.T, path string) (out []table) {
	t.Helper()
	lines := strings.Split(read(t, path), "\n")
	cells := func(line string) []string {
		all := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"), "|")
		for i := range all {
			all[i] = strings.TrimSpace(all[i])
		}
		return all
	}
	for i, line := range lines {
		switch {
		case !strings.HasPrefix(line, "|"), strings.HasPrefix(line, "| ---"):
		case i+1 < len(lines) && strings.HasPrefix(lines[i+1], "| ---"):
			out = append(out, table{heading: cells(line)})
		case len(out) == 0:
			t.Fatalf("%s: a row without a heading: %s", path, line)
		default:
			last := &out[len(out)-1]
			last.rows = append(last.rows, cells(line))
			if len(cells(line)) != len(last.heading) {
				t.Errorf("%s: %d cells under %d headings: %s", path, len(cells(line)), len(last.heading), line)
			}
		}
	}
	return out
}

// tests counts the tests of each name, in every package.
func tests(t *testing.T) map[string]int {
	t.Helper()
	found := map[string]int{}
	function := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	each(t, "..", func(path string, text []byte) {
		if strings.HasSuffix(path, "_test.go") {
			for _, match := range function.FindAllSubmatch(text, -1) {
				found[string(match[1])]++
			}
		}
	})
	return found
}

// each calls do with every file of ours under a directory.
func each(t *testing.T, dir string, do func(path string, text []byte)) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name := entry.Name(); entry.IsDir() && (name == "node_modules" || name == "dist" || strings.HasPrefix(name, ".") && name != "..") {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		text, err := os.ReadFile(path)
		if err == nil {
			do(path, text)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// named checks that a list names tests that exist, each once.
func named(t *testing.T, exist map[string]int, what, list string) {
	t.Helper()
	for item := range strings.SplitSeq(list, ", ") {
		name := strings.Trim(item, "`")
		if item != "`"+name+"`" || exist[name] != 1 {
			t.Errorf("%q: there are %d tests called %s", what, exist[name], item)
		}
	}
}

// The copies are worth reading only if they're what was published.
func TestStandardsAreUnchanged(t *testing.T) {
	listed := map[string]bool{"README.md": true}
	for _, row := range tables(t, "standards/README.md")[0].rows {
		name := strings.Trim(row[0], "`")
		listed[name] = true
		text, err := os.ReadFile(filepath.Join("standards", name))
		if sum := sha256.Sum256(text); err != nil || hex.EncodeToString(sum[:]) != strings.Trim(row[3], "`") {
			t.Errorf("%s has changed: %v", name, err)
		}
	}
	files, err := os.ReadDir("standards")
	if err != nil || len(files) < 10 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	for _, file := range files {
		if !listed[file.Name()] {
			t.Errorf("%s isn't listed", file.Name())
		}
	}
}

// Every row that's checked names tests or files that exist. Every other row names nothing. What isn't there at all has a reason.
func TestCheckedRowsAreShown(t *testing.T) {
	exist, seen := tests(t), map[string]int{}
	link := regexp.MustCompile("^\\[`[^`]+`\\]\\(([^)#]+)\\)$")
	for _, table := range tables(t, "standards.md") {
		kind := table.heading[0]
		for _, row := range table.rows {
			if kind != "Section" && kind != "Control" {
				if slices.Contains(row, "") {
					t.Errorf("no reason or condition: %v", row)
				}
				seen[kind]++
				continue
			}
			if len(row) != 5 {
				continue // which tables reports
			}
			box, requirement, shown := row[2], row[3], row[4]
			switch {
			case box == "[x]" && kind == "Section":
				named(t, exist, requirement, shown)
				seen[kind]++
			case box == "[x]":
				for _, item := range strings.Split(shown, ", ") {
					match := link.FindStringSubmatch(item)
					if match == nil {
						t.Errorf("%q names no file: %q", requirement, item)
					} else if _, err := os.Stat(match[1]); err != nil {
						t.Errorf("%q: %v", requirement, err)
					}
				}
				seen[kind]++
			case box != "[ ]" && box != map[string]string{"Section": "proxy", "Control": "GitHub"}[kind], shown != "–":
				t.Errorf("%q: %s shown by %s", requirement, box, shown)
			}
		}
	}
	if seen["Section"] < 200 || seen["Control"] < 20 || seen["What"] < 15 {
		t.Errorf("read only %v", seen)
	}
}

// A goal is worth stating only with what it leaves out and with tests that try to break it, or with what it still waits for.
func TestGoalsAreTried(t *testing.T) {
	exist := tests(t)
	goals := strings.Split(read(t, "goals.md"), "\n## ")[1:]
	tried := regexp.MustCompile(`(?m)^\*\*Tried by:\*\* (.+)$`)
	missing := regexp.MustCompile(`(?m)^\*\*Not yet:\*\* \[#\d+\]\(https://github\.com/justin13888/symbolon/issues/\d+\)`)
	except := regexp.MustCompile(`(?m)^\*\*Except:\*\*\n\n- `)
	for i, goal := range goals {
		title, _, _ := strings.Cut(goal, "\n")
		if !strings.HasPrefix(title, fmt.Sprintf("%d. ", i+1)) {
			t.Errorf("goal %d is %q", i+1, title)
		}
		by := tried.FindAllStringSubmatch(goal, -1)
		switch waits := missing.MatchString(goal); {
		case len(by) == 1:
			named(t, exist, title, by[0][1])
			if !except.MatchString(goal) {
				t.Errorf("%q has no exceptions", title)
			}
		case !waits || len(by) > 1:
			t.Errorf("%q names %d lists of tests, and no issue it waits for", title, len(by))
		}
	}
	if len(goals) != 11 {
		t.Errorf("there are %d goals", len(goals))
	}
}

// One person can audit only so much. Raising a limit takes a change of the goal, which someone then reads. release.yml counts the same.
func TestItStaysSmall(t *testing.T) {
	code, pages, modules := 0, 0, 0
	for _, dir := range []string{"../cmd", "../internal", "../ui"} {
		each(t, dir, func(path string, text []byte) {
			lines := bytes.Count(text, []byte("\n"))
			switch extension := filepath.Ext(path); {
			case strings.HasSuffix(path, "_test.go") || strings.Contains(path, "/testkit/") || strings.Contains(path, "/testdata/"):
			case extension == ".go" || extension == ".sql":
				code += lines
			case strings.HasPrefix(path, "../ui/src/") && !strings.HasSuffix(path, ".d.ts"):
				pages += lines
			}
		})
	}
	direct, _, _ := strings.Cut(strings.SplitN(read(t, "../go.mod"), "require (\n", 2)[1], ")")
	for line := range strings.Lines(direct) {
		if strings.TrimSpace(line) != "" && !strings.Contains(line, "// indirect") {
			modules++
		}
	}
	goal := read(t, "goals.md")
	for _, limit := range []struct {
		is   int
		text string
	}{{code, "lines of Go and SQL"}, {pages, "lines of pages"}, {modules, "Go modules"}} {
		match := regexp.MustCompile(`([\d,]+) ` + limit.text).FindStringSubmatch(goal)
		if match == nil {
			t.Fatalf("no limit for %s", limit.text)
		}
		var most int
		if _, err := fmt.Sscan(strings.ReplaceAll(match[1], ",", ""), &most); err != nil || limit.is > most || limit.is < most/2 {
			t.Errorf("%d %s, and the goal says at most %s: %v", limit.is, limit.text, match[1], err)
		}
	}
}

// Whoever reads an entry after a theft must find what each word in it means.
func TestTrailIsExplained(t *testing.T) {
	text := read(t, "trail.md")
	for file, names := range map[string]string{
		"../internal/telemetry/telemetry.go": ` Event += "([a-z_]+)"`,
		"../internal/trail/entry.go":         `(?:json:"|= ")([a-z_]+)`,
	} {
		found := regexp.MustCompile(names).FindAllStringSubmatch(read(t, file), -1)
		if len(found) < 30 {
			t.Errorf("%s has only %d names", file, len(found))
		}
		for _, name := range found {
			if name[1] != "end" && !strings.Contains(text, "`"+name[1]+"`") { // the last line's, which isn't an entry
				t.Errorf("trail.md doesn't say what %s is", name[1])
			}
		}
	}
}

// A page that moved leaves readers with nothing, and most of what's said here is in only one place.
func TestLinksLead(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading := regexp.MustCompile(`(?m)^#+ (.+)$`)
	dropped := regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
	anchors := func(path string) map[string]bool {
		all := map[string]bool{}
		for _, match := range heading.FindAllStringSubmatch(read(t, path), -1) {
			all[strings.ReplaceAll(dropped.ReplaceAllString(strings.ToLower(match[1]), ""), " ", "-")] = true
		}
		return all
	}
	const here = "https://github.com/justin13888/symbolon/blob/master/"
	count := 0
	for _, path := range []string{
		"goals.md", "standards.md", "peers.md", "deployment.md", "conformance.md", "trail.md", "exercise.md", "standards/README.md", "../README.md", "../SECURITY.md", "../CHANGELOG.md",
		"../.github/ISSUE_TEMPLATE/proposal.yml", "../.github/ISSUE_TEMPLATE/bug.yml",
	} {
		for _, match := range link.FindAllStringSubmatch(read(t, path), -1) {
			target, anchor, _ := strings.Cut(match[1], "#")
			file := filepath.Join(filepath.Dir(path), target)
			if ours, found := strings.CutPrefix(target, here); found {
				file = filepath.Join("..", ours)
			} else if strings.Contains(target, ":") {
				continue // elsewhere
			} else if target == "" {
				file = path
			}
			count++
			if _, err := os.Stat(file); err != nil {
				t.Errorf("%s: %v", path, err)
			} else if anchor != "" && !anchors(file)[anchor] {
				t.Errorf("%s: %s has no heading for #%s", path, file, anchor)
			}
		}
	}
	if count < 50 {
		t.Errorf("read only %d links", count)
	}
}
