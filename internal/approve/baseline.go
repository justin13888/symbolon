package approve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
)

// Difference is something that the chosen server doesn't have as another one does, or as it was signed.
type Difference struct {
	Text string
	// account or passkey is what to leave out if the answer is no. If neither is set, only the whole list can be refused.
	account string
	passkey string
}

// Baseline is a list of every account and passkey, ready to be shown and signed.
type Baseline struct {
	Differences []Difference
	// Unheard are the servers that weren't asked and that the chosen one hasn't heard from. If they wait, this doesn't end it.
	Unheard []string
	list    facts.List
	// others are the waits of those that weren't asked, by name, as the chosen server heard them.
	others  map[string]string
	without []string
	world   *World
}

// Baseline takes the list from the server with this portal. Every server that another one names must have answered, or be
// among those left out: gone, or without a portal. Nothing is taken from those but the ID of their wait, which ends with this.
func (w *World) Baseline(portal string, without []string) (*Baseline, error) {
	var from *Held
	answered := slices.Clone(without)
	for _, h := range w.Held {
		if h.Portal == portal {
			from = h
		}
		answered = append(answered, h.Name)
	}
	if from == nil {
		return nil, fmt.Errorf("%s didn't answer", portal)
	}
	if w.outdated != "" {
		return nil, errors.New(w.outdated)
	}
	for _, h := range w.Held {
		all := facts.Line{Baseline: &facts.List{Accounts: h.Accounts, Passkeys: h.Passkeys}}
		if all.Unread() {
			h.Needs = append(h.Needs, "")
		}
		if !h.OK(facts.Say("")) {
			return nil, fmt.Errorf("the list of %s takes %s", h.label(), h.Refused())
		}
	}
	b := &Baseline{world: w, others: map[string]string{}, without: without, list: facts.List{Accounts: from.Accounts, Passkeys: from.Passkeys}}
	for _, h := range w.Held {
		for _, p := range h.Peers {
			if !slices.Contains(answered, p) {
				return nil, fmt.Errorf("%s has another server in its list, %s. Give its portal too. If it has none or is gone, use --without %s: an account or passkey that only it has is then lost", h.label(), ascii(p), ascii(p))
			}
		}
		if h.Wait != "" {
			b.list.Waits = append(b.list.Waits, h.Wait)
		}
	}
	for _, name := range without {
		if wait, heard := from.PeerWaits[name]; !heard {
			b.Unheard = append(b.Unheard, name)
		} else if wait != "" {
			b.others[name] = wait
		}
	}
	for _, h := range w.Held {
		if h != from {
			b.compareWith(h.label()+" has", h.Accounts, h.Passkeys)
		}
	}
	signed := w.set.State()
	people, passkeys := slices.Concat(signed.Accounts, signed.Clashes), signed.Passkeys
	if !slices.ContainsFunc(w.set.Lines, func(l facts.Line) bool { return l.Purpose == facts.Baseline }) { // then what no line is about was never signed
		for _, a := range from.Accounts {
			if w.set.Newest(a.ID) == nil {
				people = append(people, a)
			}
		}
		for _, p := range from.Passkeys {
			if !slices.ContainsFunc(w.set.Lines, func(l facts.Line) bool {
				return l.About() == p.Person && (l.Purpose == facts.StartOver || l.Purpose == facts.RemoveAccount)
			}) {
				passkeys = append(passkeys, p)
			}
		}
	}
	b.compareWith("What was signed has", people, passkeys)
	return b, nil
}

// compareWith adds what differs from another list.
func (b *Baseline) compareWith(who string, people []accounts.Account, passkeys []facts.Passkey) {
	add := func(account, passkey, format string, args ...any) {
		b.Differences = append(b.Differences, Difference{fmt.Sprintf(format, args...), account, passkey})
	}
	for _, a := range b.list.Accounts {
		i := slices.IndexFunc(people, func(other accounts.Account) bool { return other.ID == a.ID })
		if i < 0 {
			add(a.ID, "", "%s no account %s. Keep it?\n%s", who, ascii(a.ID), lines(nil, rows(&a)))
		} else if text, differ := compare(rows(&people[i]), rows(&a), "there", "in the list"); differ {
			add(a.ID, "", "%s account %s in another form. Keep the one in the list?\n%s", who, ascii(a.ID), strings.Join(text, "\n"))
		}
	}
	for _, a := range people {
		if !slices.ContainsFunc(b.list.Accounts, func(own accounts.Account) bool { return own.ID == a.ID }) {
			add("", "", "%s an account %s that the list doesn't. It will be gone. Go on?\n%s", who, ascii(a.ID), lines(rows(&a), nil))
		}
	}
	for _, p := range b.list.Passkeys {
		if !slices.ContainsFunc(passkeys, func(other facts.Passkey) bool { return other.Person == p.Person && other.Key() == p.Key() }) {
			add("", p.Key(), "%s no such passkey for account %s. Keep it?\n  %s", who, ascii(p.Person), describe(p))
		}
	}
	for _, p := range passkeys {
		if !slices.ContainsFunc(b.list.Passkeys, func(own facts.Passkey) bool { return own.Person == p.Person && own.Key() == p.Key() }) {
			add("", "", "%s a passkey for account %s that the list doesn't. It will be gone. Go on?\n  %s", who, ascii(p.Person), describe(p))
		}
	}
}

// lines shows one side alone.
func lines(there, listed []row) string {
	text, _ := compare(there, listed, "there", "in the list")
	return strings.Join(text, "\n")
}

// Leave takes what a difference is about out of the list. It reports whether the rest can still be signed.
func (b *Baseline) Leave(d Difference) bool {
	if d.account == "" && d.passkey == "" {
		return false
	}
	b.list.Accounts = slices.DeleteFunc(slices.Clone(b.list.Accounts), func(a accounts.Account) bool { return a.ID == d.account })
	b.list.Passkeys = slices.DeleteFunc(slices.Clone(b.list.Passkeys), func(p facts.Passkey) bool {
		return p.Person == d.account || p.Key() == d.passkey
	})
	return true
}

// Gone reports whether a difference is about something that was left out already.
func (b *Baseline) Gone(d Difference) bool {
	return d.account != "" && !slices.ContainsFunc(b.list.Accounts, func(a accounts.Account) bool { return a.ID == d.account }) ||
		d.passkey != "" && !slices.ContainsFunc(b.list.Passkeys, func(p facts.Passkey) bool { return p.Key() == d.passkey })
}

// Change returns the list as it is now, to show and sign.
func (b *Baseline) Change() (*Change, error) {
	c := &Change{Title: fmt.Sprintf("A list of everything: %s and %s, in place of all that was signed before",
		plural(len(b.list.Accounts), "account"), plural(len(b.list.Passkeys), "passkey"))}
	text := []string{"For the deployment " + ascii(b.world.RPID) + "."}
	for _, a := range b.list.Accounts {
		text = append(text, "Account "+ascii(a.ID))
		for _, r := range rows(&a) {
			text = append(text, "    "+r.name+": "+r.value)
		}
		for _, p := range b.list.Passkeys {
			if p.Person == a.ID {
				text = append(text, "    "+describe(p))
			}
		}
	}
	for _, name := range b.without {
		if slices.Contains(b.Unheard, name) {
			text = append(text, ascii(name)+" was never heard. If it waits, this doesn't end that.")
		} else { // it may start or stop between looking and signing
			text = append(text, ascii(name)+" wasn't asked. If the chosen server has heard that it waits, this ends it.")
		}
	}
	list := b.list
	c.line = facts.Line{Audience: b.world.RPID, Purpose: facts.Baseline, Baseline: &list}
	if err := c.line.Check(); err != nil {
		return nil, err
	}
	c.Text = strings.Join(text, "\n")
	// The waits of the others stay out of the hash, or one of those servers could stop this for ever by changing its own.
	raw, err := json.Marshal([]any{c.line.Content(), b.without, b.Differences, b.world.set.Latest()})
	list.Waits = slices.Clone(list.Waits)
	for _, name := range slices.Sorted(maps.Keys(b.others)) {
		list.Waits = append(list.Waits, b.others[name])
	}
	sum := sha256.Sum256(raw)
	c.Hash = hex.EncodeToString(sum[:])
	return c, err
}

// Same reports whether another look at the servers found what this one did, for all that a baseline replaces. Refusals aren't
// among it, and a hostile server could stop the list by making more.
func (w *World) Same(other *World) bool {
	if len(w.Held) != len(other.Held) || (&facts.Set{Lines: w.set.Lines}).Hash() != (&facts.Set{Lines: other.set.Lines}).Hash() {
		return false
	}
	for i, h := range w.Held {
		o := other.Held[i]
		a, _ := json.Marshal([]any{h.Name, h.Wait, h.Accounts, h.Passkeys}) // plain fields always marshal
		b, _ := json.Marshal([]any{o.Name, o.Wait, o.Accounts, o.Passkeys})
		if string(a) != string(b) {
			return false
		}
	}
	return true
}
