package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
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
	Server string `placeholder:"NAME" help:"In place of its own trail, what the server of --config has of another one's, such as auth2.example.com. Also says what that one signed last, and what else that contradicts."`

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
	return cmp.Or(c.Server, c.Account, c.Device, c.Passkey, c.Session, c.Address) != "" || !c.Since.IsZero() || !c.Until.IsZero()
}

// Run prints one entry in each line as it's stored, checks all of them, and fails if anything is wrong.
func (c *audit) Run() error {
	out := bufio.NewWriter(os.Stdout)
	var chain trail.Check
	wrong, all, fit, first := 0, 0, 0, int64(0)
	complain := func(what string) {
		wrong++
		fmt.Fprintln(os.Stderr, "WRONG:", what)
	}
	next := func(text string) error {
		e, bad := chain.Next(text)
		if bad != "" {
			complain(bad)
		}
		if all++; all == 1 {
			first = e.Number
		}
		if c.Server != "" && e.Server != c.Server { // or it could pass as that one's
			complain(fmt.Sprintf("entry %d says that it's from %q", e.Number, e.Server))
		}
		if !c.fits(e) {
			return nil
		}
		fit++
		_, err := fmt.Fprintln(out, text)
		return err
	}
	read := c.stored
	if c.Copy != "" {
		if read = c.copied; c.Server != "" {
			return errors.New("--server needs --config")
		}
	}
	end, err := read(next, complain)
	if err == nil && !c.filters() {
		err = json.NewEncoder(out).Encode(trail.Closing{End: end})
	}
	if err := errors.Join(err, out.Flush()); err != nil {
		return err
	}
	// Or an ID that's mistyped would look like nothing happened, and a trail of which most is gone like one that's whole.
	fmt.Fprintf(os.Stderr, "%d of %d entries fit, and the oldest one has the number %d\n", fit, all, first)
	if c.Server == "" {
		for _, bad := range chain.Finish(end) {
			complain(bad)
		}
	} else if chain.End() != "" && chain.End() != end {
		complain("this isn't all that the server had, or it wrote its trail again and hasn't sent all of that yet")
	}
	if wrong > 0 {
		return fmt.Errorf("the trail isn't what was written: %d things are wrong", wrong)
	}
	if c.Server != "" && chain.End() == "" {
		fmt.Fprintln(os.Stderr, "there are no entries of its here")
		return nil
	}
	fmt.Fprintln(os.Stderr, "whole and unchanged up to entry", cmp.Or(chain.End(), "0"))
	return nil
}

// stored gives the entries in the configured database to do, and returns where they must end.
func (c *audit) stored(do func(string) error, complain func(string)) (string, error) {
	loaded, err := config.LoadWithoutKeys(c.Config)
	if err != nil {
		return "", err
	}
	ctx := context.Background()
	db, err := store.OpenAsIs(ctx, loaded.Database)
	if err != nil {
		return "", err
	}
	end, said, err := db.Trail(ctx, c.Server, do)
	if c.Server != "" && err == nil {
		var disputed []string
		if disputed, err = db.Disputed(ctx, c.Server); err == nil {
			err = c.signed(loaded.Peers, append(disputed, said), complain)
		}
	}
	return end, errors.Join(err, db.Close())
}

// signed prints what another server said of its trail: each two statements that contradict each other, and then the last one. It
// complains of each that the key in the configuration didn't sign, and goes on, since the others count all the same.
func (c *audit) signed(peers []*config.Peer, all []string, complain func(string)) error {
	if all[len(all)-1] == "" {
		return fmt.Errorf("%s has said nothing of its trail here", c.Server)
	}
	i := slices.IndexFunc(peers, func(p *config.Peer) bool { return p.Name() == c.Server })
	if i < 0 {
		fmt.Fprintln(os.Stderr, "not checked: the configuration has no key of", c.Server)
	}
	for at, said := range all {
		text, signature, _ := strings.Cut(said, "\n")
		raw, _ := base64.StdEncoding.DecodeString(signature) // or none, which is wrong
		when := []string{"signed:", "but then signed:"}[at%2]
		if at == len(all)-1 {
			when = "signed last:"
		}
		if i >= 0 && said != "" && peers[i].Key.Verify(trail.Purpose, []byte(text), raw) != nil {
			complain(fmt.Sprintf("not with the key in the configuration: %s %s %s", c.Server, when, text))
			continue
		}
		fmt.Fprintln(os.Stderr, c.Server, when, text)
	}
	return nil
}

// copied is stored for a copy, whose last line says where it must end.
func (c *audit) copied(do func(string) error, _ func(string)) (string, error) {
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
