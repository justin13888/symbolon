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
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
)

// Difference is something that the chosen server doesn't have as another one does, or as it was signed.
type Difference struct {
	Text string
	// about is what to leave out if the answer is no. If it's empty, only the whole list can be refused.
	about string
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
	// left has what was left out, named as in a Difference.
	left  map[string]bool
	world *World
	// before has the accounts as they were signed, or as the chosen server has them if nothing signed says.
	before []accounts.Account
}

// ofAccount names an account that a Difference is about.
func ofAccount(id string) string { return "account " + id }

// ofPasskey names a passkey that a Difference is about.
func ofPasskey(key string) string { return "passkey " + key }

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
	b := &Baseline{world: w, left: map[string]bool{}, others: map[string]string{}, without: without, list: facts.List{Accounts: from.Accounts, Passkeys: from.Passkeys}}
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
		named, ended := map[string]bool{}, map[string]bool{}
		for _, l := range w.set.Lines {
			named[l.About()] = true
			ended[l.About()] = ended[l.About()] || l.Purpose == facts.StartOver || l.Purpose == facts.RemoveAccount
		}
		for _, a := range from.Accounts {
			if !named[a.ID] {
				people = append(people, a)
			}
		}
		for _, p := range from.Passkeys { // after the signed ones, which count if it has another form
			if !ended[p.Person] {
				passkeys = append(passkeys, p)
			}
		}
	}
	b.before = people
	b.compareWith("What was signed has", people, passkeys)
	return b, nil
}

// compareWith adds what differs from another list. Another server decides how long that is.
func (b *Baseline) compareWith(who string, people []accounts.Account, passkeys []facts.Passkey) {
	add := func(about, format string, args ...any) {
		b.Differences = append(b.Differences, Difference{fmt.Sprintf(format, args...), about})
	}
	theirs, own := byName(people, accountID), byName(b.list.Accounts, accountID)
	for _, a := range b.list.Accounts {
		if other := theirs[a.ID]; other == nil {
			add(ofAccount(a.ID), "%s no account %s. Keep it?\n%s", who, ascii(a.ID), lines(nil, rows(&a)))
		} else if text, differ := compare(rows(other), rows(&a), "there", "in the list"); differ {
			add(ofAccount(a.ID), "%s account %s in another form. Keep the one in the list?\n%s", who, ascii(a.ID), strings.Join(text, "\n"))
		}
	}
	for _, a := range people {
		if own[a.ID] == nil {
			add("", "%s an account %s that the list doesn't. It will be gone. Go on?\n%s", who, ascii(a.ID), lines(rows(&a), nil))
		}
	}
	keys, ownKeys := byName(passkeys, passkeyOf), byName(b.list.Passkeys, passkeyOf)
	for _, p := range b.list.Passkeys {
		if other := keys[passkeyOf(p)]; other == nil {
			add(ofPasskey(p.Key()), "%s no such passkey for account %s. Keep it?\n  %s", who, ascii(p.Person), describe(p))
		} else if text, differ := compare(details(*other), details(p), "there", "in the list"); differ {
			add(ofPasskey(p.Key()), "%s passkey %s of account %s in another form. Keep the one in the list?\n%s", who, p.Key()[:16], ascii(p.Person), strings.Join(text, "\n"))
		}
	}
	for _, p := range passkeys {
		if ownKeys[passkeyOf(p)] == nil {
			add("", "%s a passkey for account %s that the list doesn't. It will be gone. Go on?\n  %s", who, ascii(p.Person), describe(p))
		}
	}
}

// byName finds each thing by its name, or the first that has it.
func byName[T any](all []T, name func(T) string) map[string]*T {
	found := map[string]*T{}
	for i := range all {
		if key := name(all[i]); found[key] == nil {
			found[key] = &all[i]
		}
	}
	return found
}

// accountID is what makes two accounts the same, in whatever form.
func accountID(a accounts.Account) string { return a.ID }

// passkeyOf is what makes two passkeys the same, in whatever form.
func passkeyOf(p facts.Passkey) string { return p.Person + " " + p.Key() }

// details returns everything that a passkey says beside whose it is, its ID and its public key, such as its flags and transports. The
// hash is of the credential as it's stored, whatever that says or leaves out.
func details(p facts.Passkey) []row {
	sum := sha256.Sum256([]byte(p.Credential))
	all := []row{{"name", show(p.Name)}, {"made", time.UnixMilli(p.Created).UTC().Format(time.RFC3339Nano)}, {"hash", hex.EncodeToString(sum[:])}}
	inside := map[string]json.RawMessage{}
	_ = json.Unmarshal([]byte(p.Credential), &inside) // the hash is there anyway
	for _, name := range slices.Sorted(maps.Keys(inside)) {
		if name != "id" && name != "publicKey" {
			all = append(all, row{ascii(name), ascii(string(inside[name]))})
		}
	}
	return all
}

// lines shows one side alone.
func lines(there, listed []row) string {
	text, _ := compare(there, listed, "there", "in the list")
	return strings.Join(text, "\n")
}

// Leave takes what a difference is about out of the list. It reports whether the rest can still be signed.
func (b *Baseline) Leave(d Difference) bool {
	if d.about == "" {
		return false
	}
	b.left[d.about] = true
	b.list.Accounts = slices.DeleteFunc(slices.Clone(b.list.Accounts), func(a accounts.Account) bool { return ofAccount(a.ID) == d.about })
	b.list.Passkeys = slices.DeleteFunc(slices.Clone(b.list.Passkeys), func(p facts.Passkey) bool {
		key := ofPasskey(p.Key())
		b.left[key] = b.left[key] || ofAccount(p.Person) == d.about
		return b.left[key]
	})
	return true
}

// Gone reports whether a difference is about something that was left out already.
func (b *Baseline) Gone(d Difference) bool { return b.left[d.about] }

// Change returns the list as it is now, to show and sign. It fails if that has a machine that couldn't be saved by itself, unless it's as
// it was signed.
func (b *Baseline) Change() (*Change, error) {
	c := &Change{Title: fmt.Sprintf("A list of everything: %s and %s, in place of all that was signed before",
		plural(len(b.list.Accounts), "account"), plural(len(b.list.Passkeys), "passkey"))}
	text := []string{"For the deployment " + ascii(b.world.RPID) + "."}
	passkeys := map[string][]string{}
	for _, p := range b.list.Passkeys {
		passkeys[p.Person] = append(passkeys[p.Person], "    "+describe(p))
	}
	for _, a := range b.list.Accounts {
		text = append(text, "Account "+ascii(a.ID))
		for _, r := range rows(&a) {
			text = append(text, "    "+r.name+": "+r.value)
		}
		text = append(text, passkeys[a.ID]...)
	}
	for _, name := range b.without {
		if slices.Contains(b.Unheard, name) {
			text = append(text, ascii(name)+" was never heard. If it waits, this doesn't end that.")
		} else { // it may start or stop between looking and signing
			text = append(text, ascii(name)+" wasn't asked. If the chosen server has heard that it waits, this ends it.")
		}
	}
	list := b.list
	if err := list.CheckNew(b.before, len(b.world.lacking(facts.Restricted)) == 0, len(b.world.lacking(facts.Keys)) == 0); err != nil {
		return nil, fmt.Errorf("the list can't be signed: %w. Say no where it asks about that account, and save it anew once the list is signed", err)
	}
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
