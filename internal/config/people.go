package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Person is someone who can sign in.
type Person struct {
	// ID is the subject apps see. It never changes and is never reused.
	ID       string `toml:"id"`
	Username string `toml:"username"`
	Name     string `toml:"name"`
	Email    string `toml:"email"`
	// Admin lets them block people and end sessions in the portal.
	Admin bool `toml:"admin"`
	// Apps maps each app they may use to their groups in it.
	Apps map[string][]string `toml:"apps"`
}

// People is the people file.
type People struct {
	// Hash names this version of the file without revealing its content.
	Hash string
	list []*Person
}

// loadPeople reads and checks the people file.
func loadPeople(path string) (*People, error) {
	var file struct {
		Person []*Person `toml:"person"`
	}
	if err := decode(path, &file); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the path is the deploy's own setting
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	people := &People{hex.EncodeToString(sum[:8]), file.Person}
	return people, people.check()
}

// check refuses people an app could mix up: same ID, username or email.
func (p *People) check() error {
	var errs []error
	if len(p.list) == 0 {
		errs = append(errs, errors.New("people file: nobody is listed"))
	}
	seen := map[string]bool{}
	for i, person := range p.list {
		// WebAuthn limits a user handle to 64 bytes, and ':' separates it in access tokens.
		if !identifier.MatchString(person.ID) || len(person.ID) > 64 {
			errs = append(errs, fmt.Errorf("person %d: id must be 1 to 64 lowercase letters, digits, '-', '_' or '.'", i+1))
		}
		if person.Username == "" || person.Name == "" || !strings.Contains(person.Email, "@") {
			errs = append(errs, fmt.Errorf("person %d: username, name and email are required", i+1))
		}
		for _, key := range []string{"id " + person.ID, "username " + person.Username, "email " + strings.ToLower(person.Email)} {
			if seen[key] {
				errs = append(errs, fmt.Errorf("person %d: id, username and email must be unique", i+1))
			}
			seen[key] = true
		}
	}
	return errors.Join(errs...)
}

// ByID returns the person with this ID, or nil.
func (p *People) ByID(id string) *Person {
	return p.find(func(person *Person) bool { return person.ID == id })
}

// ByEmail returns the person with exactly this email, or nil.
func (p *People) ByEmail(email string) *Person {
	return p.find(func(person *Person) bool { return person.Email == email })
}

// find returns the first person that matches, or nil.
func (p *People) find(match func(*Person) bool) *Person {
	if i := slices.IndexFunc(p.list, match); i >= 0 {
		return p.list[i]
	}
	return nil
}

// All returns everyone, in the file's order.
func (p *People) All() []*Person { return p.list }

// CanUse reports whether the person may sign in to the app.
func (p *Person) CanUse(app string) bool {
	_, ok := p.Apps[app]
	return ok
}
