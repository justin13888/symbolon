package facts

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/justin13888/symbolon/internal/accounts"
)

// Kind is what a refusal keeps out.
type Kind string

// The kinds of refusal.
const (
	// Block keeps an account out.
	Block Kind = "block"
	// RemovedPasskey keeps one passkey out for good.
	RemovedPasskey Kind = "passkey"
)

// Refusal keeps someone out. Any server may make one, so nothing in it is ever trusted to let anyone in.
type Refusal struct {
	Kind    Kind   `json:"kind"`
	Account string `json:"account"`
	// ID is random for a Block, and a Passkey's Key for a RemovedPasskey. It means something only together with Account.
	ID string `json:"id"`
	// Rest marks a block that stands for more than the server would keep.
	Rest bool `json:"rest,omitempty"`
}

// Valid bounds what another server may send.
func (r Refusal) Valid() bool {
	return (r.Kind == Block || r.Kind == RemovedPasskey) && accounts.Identifier.MatchString(r.Account) && r.ID != "" && len(r.ID) <= maxLabel
}

// same reports whether two refusals are one.
func (r Refusal) same(other Refusal) bool {
	return r.Kind == other.Kind && r.Account == other.Account && r.ID == other.ID
}

// about names what the refusal is about: an account, or one passkey of it.
func (r Refusal) about() string {
	if r.Kind == Block {
		return "account " + r.Account
	}
	return "passkey " + r.Account + " " + r.ID
}

// maxBlocks is how many blocks of one account are kept that aren't lifted, before one stands for the rest.
const maxBlocks = 16

// Set is every fact a server knows.
type Set struct {
	Lines    []Line
	Refusals []Refusal
}

// State is what the facts come to.
type State struct {
	Accounts []accounts.Account `json:"accounts"`
	Passkeys []Passkey          `json:"passkeys"`
	// Blocks are the blocks that aren't lifted.
	Blocks []Refusal `json:"blocks"`
	// Clashes are accounts that can't be used, since another has the same username or email.
	Clashes []accounts.Account `json:"clashes"`
}

// before orders lines about one account (rule 2): by time, then a removal last, then by ID.
func before(a, b *Line) bool {
	removal := func(l *Line) int {
		if l.Purpose == RemoveAccount {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(a.Time, b.Time), cmp.Compare(removal(a), removal(b)), strings.Compare(a.ID, b.ID)) < 0
}

// baseline returns the newest baseline, or an empty one from before all time.
func (s *Set) baseline() *Line {
	newest := &Line{Baseline: &List{}}
	for i := range s.Lines {
		if l := &s.Lines[i]; l.Purpose == Baseline && before(newest, l) {
			newest = l
		}
	}
	return newest
}

// Baseline returns the waits that the newest baseline ends.
func (s *Set) Baseline() (waits []string) { return s.baseline().Baseline.Waits }

// Lifted reports whether a line of the block's own account names it (rule 5).
func (s *Set) Lifted(block Refusal) bool {
	return slices.ContainsFunc(s.Lines, func(l Line) bool {
		return (l.Purpose == Unblock || l.Purpose == StartOver) && l.Who == block.Account && slices.Contains(l.Lifts, block.ID)
	})
}

// Blocks returns the blocks that aren't lifted.
func (s *Set) Blocks() []Refusal {
	open := []Refusal{}
	for _, r := range s.Refusals {
		if r.Kind == Block && !s.Lifted(r) {
			open = append(open, r)
		}
	}
	return open
}

// State applies the rules. It depends on nothing but what's in the set, in any order.
func (s *Set) State() State {
	base := s.baseline()
	newest, saved := map[string]*Line{}, map[string]accounts.Account{}
	for _, a := range base.Baseline.Accounts {
		newest[a.ID], saved[a.ID] = base, a
	}
	type grant struct {
		*Passkey
		by *Line
	}
	var grants []grant
	for i := range base.Baseline.Passkeys {
		grants = append(grants, grant{&base.Baseline.Passkeys[i], base})
	}
	var ends []*Line
	for i := range s.Lines {
		l := &s.Lines[i]
		if l.Time <= base.Time { // rule 7
			continue
		}
		switch l.Purpose {
		case SetAccount, RemoveAccount:
			if old := newest[l.About()]; old == nil || before(old, l) {
				newest[l.About()] = l
				if delete(saved, l.About()); l.Account != nil {
					saved[l.About()] = *l.Account
				}
			}
		case AddPasskey, StartOver:
			grants = append(grants, grant{l.Passkey, l})
		}
		if l.Purpose == RemoveAccount || l.Purpose == StartOver {
			ends = append(ends, l)
		}
	}

	out := State{Accounts: []accounts.Account{}, Passkeys: []Passkey{}, Blocks: s.Blocks(), Clashes: []accounts.Account{}}
	slices.SortFunc(grants, func(a, b grant) int { // the first to be signed has an ID that two claim (rule 8)
		return cmp.Or(cmp.Compare(a.by.Time, b.by.Time), strings.Compare(a.by.ID, b.by.ID))
	})
	taken, removed := map[string]bool{}, map[string]bool{}
	for _, r := range s.Refusals {
		if r.Kind == RemovedPasskey {
			removed[r.about()] = true
		}
	}
	for _, g := range grants {
		person, exists := saved[g.Person]
		ended := slices.ContainsFunc(ends, func(l *Line) bool { return l != g.by && l.Who == g.Person && l.Time >= g.by.Time })
		if exists && !person.Machine && !ended && !removed[Refusal{Kind: RemovedPasskey, Account: g.Person, ID: g.Key()}.about()] && !taken[string(g.ID)] { // rules 3 and 4
			taken[string(g.ID)] = true
			out.Passkeys = append(out.Passkeys, *g.Passkey)
		}
	}

	names := map[string]int{}
	for _, a := range saved {
		names[a.Username]++
		names[strings.ToLower(a.Email)]++
	}
	clash := map[string]bool{}
	for _, a := range saved {
		if names[a.Username] > 1 || a.Email != "" && names[strings.ToLower(a.Email)] > 1 { // rule 8
			out.Clashes, clash[a.ID] = append(out.Clashes, a), true
		} else {
			out.Accounts = append(out.Accounts, a)
		}
	}
	out.Passkeys = slices.DeleteFunc(out.Passkeys, func(p Passkey) bool { return clash[p.Person] })
	byID := func(a, b accounts.Account) int { return strings.Compare(a.ID, b.ID) }
	slices.SortFunc(out.Accounts, byID)
	slices.SortFunc(out.Clashes, byID)
	slices.SortFunc(out.Passkeys, func(a, b Passkey) int { return slices.Compare(a.ID, b.ID) })
	slices.SortFunc(out.Blocks, func(a, b Refusal) int {
		return cmp.Or(strings.Compare(a.Account, b.Account), strings.Compare(a.ID, b.ID))
	})
	return out
}

// Clashing reports whether an account clashes here that didn't in an earlier state.
func (s State) Clashing(before State) bool {
	return slices.ContainsFunc(s.Clashes, func(a accounts.Account) bool {
		return !slices.ContainsFunc(before.Clashes, func(b accounts.Account) bool { return b.ID == a.ID })
	})
}

// Removed reports whether a passkey was removed for good (rule 4).
func (s *Set) Removed(p Passkey) bool {
	return slices.ContainsFunc(s.Refusals, Refusal{Kind: RemovedPasskey, Account: p.Person, ID: p.Key()}.same)
}

// Latest returns the latest time in any line.
func (s *Set) Latest() (latest int64) {
	for _, l := range s.Lines {
		latest = max(latest, l.Time)
	}
	return latest
}

// Newest returns the newest line about an account, which may be a baseline, or nil.
func (s *Set) Newest(account string) *Line {
	newest := s.baseline()
	for i := range s.Lines {
		if l := &s.Lines[i]; l.About() == account && before(newest, l) {
			newest = l
		}
	}
	if newest.ID == "" {
		return nil
	}
	return newest
}

// known returns the names of everything that a refusal may be about: what's in the set, and what else the server has.
func (s *Set) known(held State) map[string]bool {
	names := map[string]bool{}
	add := func(people []accounts.Account, passkeys []Passkey) {
		for _, a := range people {
			names[Refusal{Kind: Block, Account: a.ID}.about()] = true
		}
		for _, p := range passkeys {
			names[Refusal{Kind: RemovedPasskey, Account: p.Person, ID: p.Key()}.about()] = true
		}
	}
	add(held.Accounts, held.Passkeys)
	for i := range s.Lines {
		l := &s.Lines[i]
		if l.Baseline != nil {
			add(l.Baseline.Accounts, l.Baseline.Passkeys)
			continue
		}
		add([]accounts.Account{{ID: l.About()}}, nil)
		if l.Passkey != nil {
			add(nil, []Passkey{*l.Passkey})
		}
	}
	return names
}

// Learn adds facts to the set (rule 1), and returns the refusals that are new. The caller has checked the lines. held is
// what the server has that no line may say yet.
func (s *Set) Learn(lines []Line, refusals []Refusal, held State) (fresh []Refusal) {
	for _, l := range lines {
		if !slices.ContainsFunc(s.Lines, func(known Line) bool { return known.ID == l.ID }) { // rule 9
			s.Lines = append(s.Lines, l)
		}
	}
	known := s.known(held)
	for _, r := range refusals {
		if !r.Valid() || slices.ContainsFunc(s.Refusals, r.same) || !known[r.about()] {
			continue
		}
		if r.Kind == Block && !s.Lifted(r) {
			open := slices.DeleteFunc(s.Blocks(), func(b Refusal) bool { return b.Account != r.Account })
			if len(open) >= maxBlocks {
				if slices.ContainsFunc(open, func(b Refusal) bool { return b.Rest }) {
					continue
				}
				r = Refusal{Block, r.Account, rand.Text(), true}
			}
		}
		s.Refusals, fresh = append(s.Refusals, r), append(fresh, r)
	}
	s.forget()
	return fresh
}

// forget drops lines that no longer change anything.
func (s *Set) forget() {
	base, latest := *s.baseline(), map[string]*Line{} // a copy, since deleting moves the lines
	for _, l := range slices.Clone(s.Lines) {
		key := string(l.Purpose) + " " + l.About()
		if (l.Purpose == SetAccount || l.Purpose == RemoveAccount) && (latest[key] == nil || before(latest[key], &l)) {
			latest[key] = &l
		}
	}
	s.Lines = slices.DeleteFunc(s.Lines, func(l Line) bool {
		if l.Purpose == Baseline {
			return l.ID != base.ID
		}
		if len(l.Lifts) > 0 {
			return false
		}
		if l.Time <= base.Time {
			return true
		}
		newer := latest[string(l.Purpose)+" "+l.About()]
		return newer != nil && newer.ID != l.ID
	})
}

// Hash names the facts, so that two servers can be compared. It leaves out refusals about what no line names, which a
// server that learned them in another order may not have.
func (s *Set) Hash() string {
	names := []string{}
	for _, l := range s.Lines {
		names = append(names, l.ID)
	}
	known, rest, open := s.known(State{}), map[string]bool{}, map[string]int{}
	for _, b := range s.Blocks() {
		rest[b.Account] = rest[b.Account] || b.Rest
		open[b.Account]++
	}
	for _, r := range s.Refusals {
		switch {
		case !known[r.about()]:
		case r.Kind == Block && rest[r.Account] && open[r.Account] >= maxBlocks && !s.Lifted(r): // then each server keeps others, and a Rest of its own
			names = append(names, "many blocks "+r.Account)
		default:
			names = append(names, string(r.Kind)+" "+r.Account+" "+r.ID)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	raw, _ := json.Marshal(names) // text always marshals
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
