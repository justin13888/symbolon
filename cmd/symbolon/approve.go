package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/justin13888/symbolon/internal/approve"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/server"
)

// approval is the command that signs what waits for approval.
type approval struct {
	Key    []byte   `required:"" type:"filecontent" placeholder:"FILE" help:"Line key file, or - for standard input."`
	Server []string `sep:"none" placeholder:"URL[=URL]" help:"A portal, and where to reach it if that's elsewhere, such as http://localhost:8080. Give every server's."`

	Show    bool     `xor:"how" help:"Print the changes as JSON, each with its hash and all warnings, and sign nothing."`
	Approve []string `xor:"how" placeholder:"HASH" help:"Sign the change that --show gave this hash, without asking."`

	Baseline string   `placeholder:"URL" help:"Sign a list of every account and passkey, as the server with this portal has them: after an upgrade from 0.5 or with a new line key."`
	Without  []string `placeholder:"NAME" help:"With --baseline: a server that has no portal, or is gone. It isn't asked, and an account or passkey that only it has is lost."`

	Request string `type:"existingfile" placeholder:"FILE" help:"Sign the request in this file, and print the line to paste, instead of asking servers."`
}

// Run fetches, shows, asks, signs and sends.
func (c *approval) Run() error {
	key, err := hybrid.ParsePrivateKey(string(c.Key))
	if err != nil {
		return err
	}
	a := &approver{approval: c, key: key, ctx: context.Background()}
	if c.Request != "" {
		if len(c.Server) > 0 || c.Baseline != "" {
			return errors.New("--request needs no server")
		}
		text, err := os.ReadFile(c.Request)
		if err != nil {
			return err
		}
		held, err := approve.ReadRequest(string(text))
		if err != nil {
			return err
		}
		if a.world, err = approve.Merge(key.Public(), []*approve.Held{held}, time.Now()); err != nil {
			return err
		}
		a.world.Alone = true
		a.ignored(a.world)
		return a.changes()
	}
	for _, text := range c.Server {
		s, err := approve.ParseServer(text)
		if err != nil {
			return err
		}
		s.Version = server.Version
		a.servers = append(a.servers, s)
	}
	if len(a.servers) == 0 {
		return errors.New("give each server's portal with --server")
	}
	if a.world, err = a.fetch(c.Baseline != ""); err != nil {
		return err
	}
	if c.Baseline != "" {
		return a.baseline()
	}
	return a.changes()
}

// approver is one run of the command.
type approver struct {
	*approval
	ctx     context.Context
	key     *hybrid.PrivateKey
	servers []approve.Server
	world   *approve.World
	// warnings are what warn said so far.
	warnings []string
}

// note tells the person something that isn't the command's result.
func note(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

// warn notes something to know before saying yes, which --show then has too.
func (a *approver) warn(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	note("%s", text)
	a.warnings = append(a.warnings, text)
}

// ignored warns of what doesn't count.
func (a *approver) ignored(world *approve.World) {
	for _, problem := range world.Problems {
		a.warn("Ignored: %s", problem)
	}
}

// fetch asks every server what it holds. Unless all must answer, it goes on with those that do.
func (a *approver) fetch(all bool) (*approve.World, error) {
	var held []*approve.Held
	for _, s := range a.servers {
		one, err := s.Fetch(a.ctx, a.key)
		if err != nil {
			if all {
				return nil, fmt.Errorf("every server must answer: %w", err)
			}
			a.warn("%s didn't answer, and gets what you approve from the others: %v", s.Portal, err)
			continue
		}
		held = append(held, one)
	}
	world, err := approve.Merge(a.key.Public(), held, time.Now())
	if err != nil {
		return nil, err
	}
	for _, one := range held {
		if err := world.InDomain(one.Portal); err != nil {
			return nil, err
		}
	}
	a.ignored(world)
	return world, nil
}

// changes goes through what waits, one by one.
func (a *approver) changes() error {
	changes, problems := a.world.Changes()
	for _, problem := range problems {
		a.warn("Can't be approved: %s", problem)
	}
	if a.Show {
		return a.show(changes)
	}
	var lines []string
	sign := func(c approve.Change) error {
		text, err := a.world.Sign(a.key, c)
		lines = append(lines, text)
		return err
	}
	if len(a.Approve) > 0 {
		for _, hash := range a.Approve {
			i := slices.IndexFunc(changes, func(c approve.Change) bool { return c.Hash == hash })
			if i < 0 {
				return errors.New("a change is no longer what was shown. Nothing was signed: look again")
			}
			if err := sign(changes[i]); err != nil {
				return err
			}
			changes, _ = a.world.Changes() // what comes next is measured against this one
		}
		return a.send(lines)
	}

	if len(changes) == 0 {
		note("Nothing waits for approval.")
		return nil
	}
	asked := map[string]bool{}
	for len(changes) > 0 {
		c := changes[0]
		changes = changes[1:]
		if asked[c.Hash] {
			continue
		}
		asked[c.Hash] = true
		yes, err := ask(c.Title+"\n"+c.Text, "Sign this?")
		if err != nil {
			return err
		}
		if yes {
			if err := sign(c); err != nil {
				return err
			}
			changes, _ = a.world.Changes()
		}
	}
	return a.send(lines)
}

// show prints changes for a program that asks, each with all the warnings. Without a change there's nothing to say yes to, and only
// standard error has them.
func (a *approver) show(changes []approve.Change) error {
	if changes == nil {
		changes = []approve.Change{}
	}
	for i := range changes {
		changes[i].Warnings = a.warnings
	}
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	return out.Encode(changes)
}

// baseline goes through the differences between servers, then the whole list.
func (a *approver) baseline() error {
	list, err := a.world.Baseline(strings.TrimSuffix(a.Baseline, "/"), a.Without)
	if err != nil {
		return err
	}
	if a.Show || len(a.Approve) > 0 {
		change, err := list.Change()
		if err != nil {
			return err
		}
		differences := make([]string, len(list.Differences))
		for i, d := range list.Differences {
			differences[i] = d.Text
		}
		if len(differences) > 0 {
			change.Text = "DIFFERENCES. Say yes only if each is right.\n\n" + strings.Join(differences, "\n\n") + "\n\nTHE LIST\n\n" + change.Text
		}
		if a.Show {
			return a.show([]approve.Change{*change})
		}
		if len(a.Approve) != 1 || a.Approve[0] != change.Hash {
			return errors.New("the list is no longer what was shown. Nothing was signed: look again")
		}
		return a.signList(*change, list.Unheard)
	}
	for _, d := range list.Differences {
		if list.Gone(d) {
			continue
		}
		yes, err := ask(d.Text, "Yes?")
		if err != nil {
			return err
		}
		if !yes && !list.Leave(d) {
			return errors.New("nothing was signed. Bring the servers to what you want first, or take the list from another")
		}
	}
	change, err := list.Change()
	if err != nil {
		return err
	}
	yes, err := ask(change.Title+"\n"+change.Text, "Sign this list?")
	if err != nil || !yes {
		return err
	}
	return a.signList(*change, list.Unheard)
}

// signList signs and sends a baseline, if nothing changed since it was made.
func (a *approver) signList(c approve.Change, unheard []string) error {
	now, err := a.fetch(true)
	if err != nil {
		return err
	}
	if !a.world.Same(now) {
		return errors.New("something changed at a server meanwhile. Nothing was signed: start over")
	}
	text, err := a.world.Sign(a.key, c)
	if err != nil {
		return err
	}
	if err := a.send([]string{text}); err != nil {
		return err
	}
	for _, name := range unheard {
		note("%q has never answered that server. If it's still there, run this again once the portal says that it waits.", name)
	}
	return nil
}

// send gives every server the lines, and says which took them. Without servers it prints them.
func (a *approver) send(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	if a.Request != "" {
		for _, text := range lines {
			fmt.Println(text)
		}
		return nil
	}
	took := 0
	for _, s := range a.servers {
		taken, err := s.Send(a.ctx, a.key, lines)
		switch {
		case err != nil:
			note("%s didn't take it, and gets it from the others: %v", s.Portal, err)
			continue
		case len(taken.Refused) != len(lines):
			note("%s answered without sense", s.Portal)
			continue
		}
		refused := false
		for _, why := range taken.Refused {
			if why != "" {
				refused = true
				note("%s refused it: %q", s.Portal, why)
			}
		}
		if refused {
			continue
		}
		took++
		if taken.Waits {
			note("%s keeps it, but IT HAS NO EFFECT THERE YET: that server waits for a baseline. Run this with --baseline.", s.Portal)
		} else {
			note("%s took it.", s.Portal)
		}
	}
	if took == 0 {
		return errors.New("no server took it")
	}
	return nil
}

// ask shows something on the terminal, and returns whether the answer is yes. The key may come on standard input, so the
// terminal is opened by itself.
func ask(text, question string) (bool, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, fmt.Errorf("no terminal to ask on. Use --show and --approve: %w", err)
	}
	defer terminal.Close() //nolint:errcheck // nothing is lost
	if _, err := fmt.Fprintf(terminal, "\n%s\n\n%s Type yes or no: ", text, question); err != nil {
		return false, err
	}
	for input := bufio.NewReader(terminal); ; {
		answer, err := input.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "yes":
			return true, nil
		case "no":
			return false, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		if _, err := fmt.Fprint(terminal, "Type yes or no: "); err != nil {
			return false, err
		}
	}
}
