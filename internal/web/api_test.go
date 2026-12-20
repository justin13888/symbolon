package web

import (
	"bytes"
	"os"
	"testing"
)

// The pages' types are generated from this file. `mise run api` rewrites it.
func TestDescriptionIsCurrent(t *testing.T) {
	const file = "../../ui/openapi.json"
	want, err := Describe()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_API") != "" {
		if err := os.WriteFile(file, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, want) {
		t.Error("ui/openapi.json is out of date: run `mise run api`")
	}
}
