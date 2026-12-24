// Package docs holds no code. Its tests keep the documents true.
package docs

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// rows returns the cells of every row in a document's tables, without the headings.
func rows(t *testing.T, path string) [][]string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	lines := strings.Split(string(text), "\n")
	for i, line := range lines {
		heading := i+1 < len(lines) && strings.HasPrefix(lines[i+1], "| ---")
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| ---") || heading {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		out = append(out, cells)
	}
	return out
}

// The copies are worth reading only if they're what was published.
func TestStandardsAreUnchanged(t *testing.T) {
	listed := map[string]bool{"README.md": true}
	for _, row := range rows(t, "standards/README.md") {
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

// Every row that's checked names a test or a file, and it exists. Every other row names nothing.
func TestCheckedRowsAreShown(t *testing.T) {
	tests := map[string]bool{}
	function := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	err := filepath.WalkDir("..", func(path string, _ fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, "_test.go") {
			var text []byte
			text, err = os.ReadFile(path)
			for _, match := range function.FindAllStringSubmatch(string(text), -1) {
				tests[match[1]] = true
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	checked, name := 0, regexp.MustCompile("^`([^`]+)`$")
	for _, row := range rows(t, "standards.md") {
		if len(row) != 5 {
			t.Errorf("%d cells: %v", len(row), row)
			continue
		}
		box, requirement, shown := row[2], row[3], strings.TrimSpace(row[4])
		if box != "[x]" {
			if (box != "[ ]" && box != "proxy") || shown != "–" {
				t.Errorf("%q: %s shown by %s", requirement, box, shown)
			}
			continue
		}
		checked++
		for _, item := range strings.Split(shown, ", ") {
			match := name.FindStringSubmatch(item)
			if match == nil {
				t.Errorf("%q names no test or file: %q", requirement, item)
				continue
			}
			if _, err := os.Stat(filepath.Join("..", match[1])); !tests[match[1]] && err != nil {
				t.Errorf("%q: there's no %s", requirement, match[1])
			}
		}
	}
	if checked < 100 {
		t.Errorf("read only %d checked rows", checked)
	}
}
