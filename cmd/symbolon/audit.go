package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/config"
	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/trail"
)

// audit is the command that prints the audit trail, and checks that nothing in it was changed.
type audit struct {
	Config string `xor:"from" required:"" type:"existingfile" placeholder:"FILE" help:"Configuration file of the server whose trail it is. The server may run meanwhile."`
	Copy   string `xor:"from" required:"" type:"existingfile" placeholder:"FILE" help:"A copy that this command printed without a filter. It needs nothing else."`

	Account string    `placeholder:"ID" help:"Only what's about this account, or what it did."`
	Device  string    `placeholder:"ID" help:"Only what was done on this device, or to it."`
	Passkey string    `placeholder:"HASH" help:"Only what was done with this passkey, or to it."`
	Session string    `placeholder:"ID" help:"Only what was done in this session, or to it. The ID that an app has in its log, sid, does too."`
	Address string    `placeholder:"IP" help:"Only what came from this address, or may have, if only its network is known."`
	Since   time.Time `placeholder:"TIME" help:"Only from this time on, such as 2026-10-01T00:00:00Z."`
	Until   time.Time `placeholder:"TIME" help:"Only up to this time."`
}

// fits reports whether an entry is one of those asked for.
func (c *audit) fits(e trail.Entry) bool {
	if e.App != "" { // then it's an app, which may have the ID of an account
		e.By = ""
	}
	for _, f := range []struct {
		want string
		in   []string
	}{
		{c.Account, []string{e.Person, e.By}},
		{c.Device, []string{e.Device, e.Target}},
		{c.Passkey, []string{e.Passkey, e.Target}},
		{c.Session, []string{e.Session, e.SID, e.Target}},
	} {
		if f.want != "" && !slices.Contains(f.in, f.want) {
			return false
		}
	}
	if from, err := netip.ParsePrefix(e.Client); c.Address != "" && c.Address != e.Client {
		if at, bad := netip.ParseAddr(c.Address); err != nil || bad != nil || !from.Contains(at) {
			return false
		}
	}
	return (c.Since.IsZero() || !e.Time.Before(c.Since)) && (c.Until.IsZero() || !cmp.Or(e.First, e.Time).After(c.Until))
}

// filters reports whether anything is left out, so that what's printed is no copy to check.
func (c *audit) filters() bool {
	return cmp.Or(c.Account, c.Device, c.Passkey, c.Session, c.Address) != "" || !c.Since.IsZero() || !c.Until.IsZero()
}

// Run prints one entry in each line as it's stored, checks all of them, and fails if anything is wrong.
func (c *audit) Run() error {
	out := bufio.NewWriter(os.Stdout)
	var chain trail.Check
	wrong := 0
	complain := func(what string) {
		wrong++
		fmt.Fprintln(os.Stderr, "WRONG:", what)
	}
	next := func(text string) error {
		e, bad := chain.Next(text)
		if bad != "" {
			complain(bad)
		}
		if !c.fits(e) {
			return nil
		}
		_, err := fmt.Fprintln(out, text)
		return err
	}
	read := c.stored
	if c.Copy != "" {
		read = c.copied
	}
	end, err := read(next)
	if err == nil && !c.filters() {
		err = json.NewEncoder(out).Encode(trail.Closing{End: end})
	}
	if err := errors.Join(err, out.Flush()); err != nil {
		return err
	}
	for _, bad := range chain.Finish(end) {
		complain(bad)
	}
	if wrong > 0 {
		return fmt.Errorf("the trail isn't what was written: %d things are wrong", wrong)
	}
	fmt.Fprintln(os.Stderr, "whole and unchanged up to entry", cmp.Or(chain.End(), "0"))
	return nil
}

// stored gives the entries in the configured database to do, and returns where they must end.
func (c *audit) stored(do func(string) error) (string, error) {
	loaded, err := config.LoadWithoutKeys(c.Config)
	if err != nil {
		return "", err
	}
	ctx := context.Background()
	db, err := store.OpenAsIs(ctx, loaded.Database)
	if err != nil {
		return "", err
	}
	end, _, err := db.Trail(ctx, "", do)
	return end, errors.Join(err, db.Close())
}

// copied is stored for a copy, whose last line says where it must end.
func (c *audit) copied(do func(string) error) (string, error) {
	file, err := os.Open(c.Copy)
	if err != nil {
		return "", err
	}
	defer file.Close() //nolint:errcheck // it's only read
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		text := lines.Text()
		var last trail.Closing
		if strings.HasPrefix(text, `{"end":`) && json.Unmarshal([]byte(text), &last) == nil {
			if lines.Scan() {
				return "", errors.New("something comes after the last line")
			}
			return last.End, lines.Err()
		}
		if err := do(text); err != nil {
			return "", err
		}
	}
	return "", errors.Join(errors.New("the copy has no last line: it was cut short, or printed with a filter"), lines.Err())
}
