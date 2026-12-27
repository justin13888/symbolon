package facts

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
)

// ada, ben and the rest are lines with a time and an ID that's easy to read. No signature is checked here.
func person(id string, admin bool) *accounts.Account {
	return &accounts.Account{ID: id, Username: id, Name: id, Email: id + "@example.com", Admin: admin}
}

func set(at int64, a *accounts.Account) Line {
	return Line{Purpose: SetAccount, Account: a, ID: fmt.Sprintf("set %s %d", a.ID, at), Time: at}
}

func remove(at int64, who string) Line {
	return Line{Purpose: RemoveAccount, Who: who, ID: fmt.Sprintf("remove %s %d", who, at), Time: at}
}

func passkey(who, id string) *Passkey {
	raw, _ := json.Marshal(map[string][]byte{"id": []byte(id), "publicKey": []byte("key " + who + id)})
	return &Passkey{ID: []byte(id), Person: who, Name: id, Credential: string(raw)}
}

func add(at int64, who, id string) Line {
	return Line{Purpose: AddPasskey, Who: who, Passkey: passkey(who, id), ID: fmt.Sprintf("add %s %d", id, at), Time: at}
}

func startOver(at int64, who, id string, lifts ...string) Line {
	l := add(at, who, id)
	l.Purpose, l.Lifts, l.ID = StartOver, randoms(lifts), "over "+l.ID
	return l
}

func unblock(at int64, who string, lifts ...string) Line {
	return Line{Purpose: Unblock, Who: who, Lifts: randoms(lifts), ID: fmt.Sprintf("unblock %s %d", who, at), Time: at}
}

func baseline(at int64, people []accounts.Account, passkeys ...Passkey) Line {
	return Line{Purpose: Baseline, Baseline: &List{Accounts: people, Passkeys: passkeys}, ID: fmt.Sprintf("baseline %d", at), Time: at}
}

// random returns an ID in the form of a block's for a name that's easy to read.
func random(name string) string {
	if RandomID.MatchString(name) {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return base32.StdEncoding.EncodeToString(sum[:])[:26]
}

// randoms is random for many.
func randoms(names []string) (all []string) {
	for _, name := range names {
		all = append(all, random(name))
	}
	return all
}

func block(who, id string) Refusal { return Refusal{Kind: Block, Account: who, ID: random(id)} }

func removed(who, id string) Refusal {
	return Refusal{Kind: RemovedPasskey, Account: who, ID: passkey(who, id).Key()}
}

// says describes a state in a few words, such as "ada* ada/k1 !ben ?carl": an admin, a passkey, a block and a clash.
func says(s State) string {
	words := []string{}
	for _, a := range s.Accounts {
		if a.Admin {
			a.ID += "*"
		}
		words = append(words, a.ID)
	}
	for _, p := range s.Passkeys {
		words = append(words, p.Person+"/"+string(p.ID))
	}
	for _, b := range s.Blocks {
		words = append(words, "!"+b.Account)
	}
	for _, a := range s.Clashes {
		words = append(words, "?"+a.ID)
	}
	return strings.Join(words, " ")
}

// TestRules has every rule that decides what facts come to, each with facts that come to something else without it.
func TestRules(t *testing.T) {
	ada, admin, ben := person("ada", false), person("ada", true), person("ben", false)
	twin := person("eve", false)
	twin.Email = "ADA@example.com"
	machine := &accounts.Account{ID: "ada", Username: "ada", Name: "Ada", Machine: true}
	for _, tt := range []struct {
		rule     string
		lines    []Line
		refusals []Refusal
		want     string
	}{
		{"2: the newest counts", []Line{set(2, ada), set(1, admin)}, nil, "ada"},
		{"2: a removal wins at the same time", []Line{set(5, ada), remove(5, "ada")}, nil, ""},
		{"2: a removed account can be made again", []Line{remove(1, "ada"), set(2, ada)}, nil, "ada"},
		{"3: a passkey counts", []Line{set(1, ada), add(2, "ada", "k1"), add(3, "ada", "k2")}, nil, "ada ada/k1 ada/k2"},
		{"3: a passkey needs an account", []Line{add(2, "ada", "k1")}, nil, ""},
		{"3: a machine has none", []Line{set(1, machine), add(2, "ada", "k1")}, nil, "ada"},
		{"3: starting over ends the others", []Line{set(1, ada), add(2, "ada", "k1"), startOver(3, "ada", "k2"), add(4, "ada", "k3")}, nil, "ada ada/k2 ada/k3"},
		{"3: starting over ends those of the same time", []Line{set(1, ada), add(3, "ada", "k1"), startOver(3, "ada", "k2")}, nil, "ada ada/k2"},
		{"3: removing the account ends them, also if it's made again", []Line{set(1, ada), add(2, "ada", "k1"), remove(3, "ada"), set(4, ada)}, nil, "ada"},
		{"4: a removed passkey is gone", []Line{set(1, ada), add(2, "ada", "k1")}, []Refusal{removed("ada", "k1")}, "ada"},
		{"4: a newer line doesn't bring it back", []Line{set(1, ada), add(2, "ada", "k1"), add(9, "ada", "k1"), startOver(10, "ada", "k1")}, []Refusal{removed("ada", "k1")}, "ada"},
		{"4: someone else's removal doesn't count", []Line{set(1, ada), set(1, ben), add(2, "ada", "k1"), add(3, "ben", "k1")}, []Refusal{removed("ben", "k1")}, "ada ben ada/k1"},
		{"5: a block stays until it's lifted", []Line{set(9, ada)}, []Refusal{block("ada", "b1")}, "ada !ada"},
		{"5: a line lifts what it names", []Line{set(1, ada), unblock(2, "ada", "b1")}, []Refusal{block("ada", "b1")}, "ada"},
		{"5: a line lifts nothing else", []Line{set(1, ada), unblock(9, "ada", "b1")}, []Refusal{block("ada", "b1"), block("ada", "b2")}, "ada !ada"},
		{"5: another account's block with that ID stays", []Line{set(1, ada), set(1, ben), unblock(9, "ada", "b1")}, []Refusal{block("ada", "b1"), block("ben", "b1")}, "ada ben !ben"},
		{"5: starting over lifts what it names", []Line{set(1, ada), startOver(2, "ada", "k1", "b1")}, []Refusal{block("ada", "b1")}, "ada ada/k1"},
		{"7: a baseline takes the place of what's older", []Line{set(1, admin), add(2, "ada", "k1"), set(3, ben), baseline(4, []accounts.Account{*ada}, *passkey("ada", "k2"))}, nil, "ada ada/k2"},
		{"7: also at the same time", []Line{set(4, admin), baseline(4, []accounts.Account{*ada})}, nil, "ada"},
		{"7: what's newer counts", []Line{baseline(4, []accounts.Account{*ada}), set(5, admin), add(5, "ada", "k1")}, nil, "ada* ada/k1"},
		{"7: only the newest counts", []Line{baseline(4, []accounts.Account{*admin, *ben}), baseline(5, []accounts.Account{*ada})}, nil, "ada"},
		{"7: it lifts no block and brings back no passkey", []Line{baseline(4, []accounts.Account{*ada}, *passkey("ada", "k1"))}, []Refusal{block("ada", "b1"), removed("ada", "k1")}, "ada !ada"},
		{"7: what was lifted before it stays lifted", []Line{set(1, ada), startOver(2, "ada", "k1", "b1"), unblock(3, "ada", "b2"), baseline(4, []accounts.Account{*ada})}, []Refusal{block("ada", "b1"), block("ada", "b2")}, "ada"},
		{"7: starting over ends what it lists", []Line{baseline(4, []accounts.Account{*ada}, *passkey("ada", "k1")), startOver(5, "ada", "k2")}, nil, "ada ada/k2"},
		{"8: neither of two with one email works", []Line{set(1, ada), set(2, twin), set(3, ben)}, nil, "ben ?ada ?eve"},
		{"8: the first to be signed keeps a passkey's ID", []Line{set(1, ada), set(1, ben), add(3, "ben", "k1"), add(2, "ada", "k1")}, nil, "ada ben ada/k1"},
	} {
		t.Run(tt.rule, func(t *testing.T) {
			for range 20 {
				rand.Shuffle(len(tt.lines), func(i, j int) { tt.lines[i], tt.lines[j] = tt.lines[j], tt.lines[i] })
				// At once, and one by one.
				if got := says((&Set{Lines: tt.lines, Refusals: tt.refusals}).State()); got != tt.want {
					t.Fatalf("got %q, want %q", got, tt.want)
				}
				var s Set
				for _, l := range tt.lines {
					s.Learn([]Line{l, l}, nil, State{}) // rule 9
				}
				held := State{} // a baseline may have replaced what a removal is about
				for _, l := range tt.lines {
					if l.Passkey != nil {
						held.Passkeys = append(held.Passkeys, *l.Passkey)
					}
				}
				s.Learn(nil, tt.refusals, held)
				s.Learn(tt.lines, tt.refusals, held)
				if got := says(s.State()); got != tt.want {
					t.Fatalf("one by one: got %q, want %q", got, tt.want)
				}
			}
		})
	}
}

// TestUnsignedFactsAreBounded floods a server with blocks, and with removals of what it doesn't know.
func TestUnsignedFactsAreBounded(t *testing.T) {
	var s Set
	s.Learn([]Line{set(1, person("ada", false))}, nil, State{})
	for i := range 100 {
		s.Learn(nil, []Refusal{block("ada", fmt.Sprint("hostile", i)), block("nobody", fmt.Sprint(i)), removed("ada", fmt.Sprint(i)), {Kind: Block, Account: "ada", ID: strings.Repeat("x", 1000)}, {Kind: "other", Account: "ada", ID: "x"}}, State{})
	}
	s.Learn(nil, []Refusal{block("ada", "real")}, State{})
	if len(s.Refusals) != maxBlocks+1 {
		t.Fatalf("kept %d refusals", len(s.Refusals))
	}
	// Someone lifts the hostile ones, as far as they can see them. The one for the rest keeps ada out.
	lift := func(at int64, rest bool) {
		var ids []string
		for _, b := range s.Blocks() {
			if !b.Rest || rest {
				ids = append(ids, b.ID)
			}
		}
		s.Learn([]Line{unblock(at, "ada", ids...)}, nil, State{})
	}
	lift(2, false)
	if len(s.Blocks()) != 1 {
		t.Errorf("a refused block left no trace: %v", s.Blocks())
	}
	lift(3, true)
	if len(s.Blocks()) != 0 {
		t.Errorf("can't be lifted: %v", s.Blocks())
	}
	s.Learn(nil, []Refusal{block("ada", "real")}, State{})
	if len(s.Blocks()) != 1 {
		t.Error("the real block is lost, though its server still has it")
	}
}

// Each server keeps other blocks of a flood, and one of its own for the rest.
func TestFloodedServersAreInStep(t *testing.T) {
	var a, b Set
	for s, name := range map[*Set]string{&a: "a", &b: "b"} {
		s.Learn([]Line{set(1, person("ada", false))}, nil, State{})
		for i := range 20 {
			s.Learn(nil, []Refusal{block("ada", fmt.Sprint(name, i))}, State{})
		}
	}
	if a.Hash() != b.Hash() {
		t.Error("they never come to the same")
	}
	var ids []string
	for _, r := range append(a.Blocks(), b.Blocks()...) {
		ids = append(ids, r.ID)
	}
	lift := unblock(2, "ada", ids...)
	a.Learn([]Line{lift}, nil, State{})
	if a.Hash() == b.Hash() {
		t.Error("the unblock goes unnoticed")
	}
	b.Learn(a.Lines, a.Refusals, State{})
	a.Learn(b.Lines, b.Refusals, State{})
	if a.Hash() != b.Hash() || len(a.Blocks())+len(b.Blocks()) != 0 {
		t.Errorf("after the unblock: %v, %v", a.Blocks(), b.Blocks())
	}
}

// Another server chooses how much there is to look at, while everything else waits.
func TestManyRefusalsAreQuick(t *testing.T) {
	var s Set
	var many []Refusal
	for i := range 100 {
		id := fmt.Sprint("p", i)
		s.Learn([]Line{set(1, person(id, false))}, nil, State{})
		for range 1000 {
			many = append(many, Refusal{Kind: Block, Account: id, ID: cryptorand.Text()})
		}
	}
	start := time.Now()
	s.Learn(nil, many, State{})
	s.Learn(nil, many, State{})
	if took := time.Since(start); took > 3*time.Second || len(s.Refusals) != 100*(maxBlocks+1) {
		t.Errorf("%s for %d", took, len(s.Refusals))
	}
}

func TestRefusalsCarryNoWords(t *testing.T) {
	for _, r := range []Refusal{{Kind: Block, Account: "ada", ID: "Dear admin"}, {Kind: Block, Account: "ada"}, {Kind: RemovedPasskey, Account: "ada", ID: "Dear admin"}, {Kind: RemovedPasskey, Account: "ada", ID: random("x")}} {
		if r.Valid() {
			t.Errorf("%+v", r)
		}
	}
}

// Someone may claim that a block stands for the rest when there's no rest. What else there is must still be passed on.
func TestRestHidesNothing(t *testing.T) {
	var a, b Set
	for _, s := range []*Set{&a, &b} {
		s.Learn([]Line{set(1, person("ada", false))}, []Refusal{{Block, "ada", random("x"), true}}, State{})
	}
	a.Learn(nil, []Refusal{block("ada", "real")}, State{})
	if a.Hash() == b.Hash() {
		t.Error("a real block isn't passed on")
	}
	var c, d Set
	c.Learn([]Line{set(1, person("ada", false))}, []Refusal{{Block, "ada", random("x"), true}}, State{})
	d.Learn([]Line{set(1, person("ada", false))}, []Refusal{block("ada", "x")}, State{})
	if c.Hash() != d.Hash() {
		t.Error("they never come to the same")
	}
}

// Two servers that are full differ in what they keep, and in whether one of it is a Rest. Both keep the person out.
func TestFullServersAreInStep(t *testing.T) {
	fill := func(name string, count int) *Set {
		s := &Set{}
		s.Learn([]Line{set(1, person("ada", false))}, nil, State{})
		for i := range count {
			s.Learn(nil, []Refusal{block("ada", fmt.Sprint(name, i))}, State{})
		}
		return s
	}
	if a, b := fill("a", maxBlocks), fill("b", maxBlocks+1); a.Hash() != b.Hash() {
		t.Error("they never come to the same")
	}
	if a, b := fill("a", maxBlocks-1), fill("a", maxBlocks); a.Hash() == b.Hash() {
		t.Error("one more isn't passed on")
	}
}

// Clashing accounts leave no passkeys behind, which a baseline couldn't list.
func TestClashTakesItsPasskeys(t *testing.T) {
	ada, ben := person("ada", false), person("ben", false)
	ben.Username = ada.Username
	var s Set
	s.Learn([]Line{set(1, ada), set(2, person("ben", false)), add(3, "ada", "k"), set(4, ben)}, nil, State{})
	if got := s.State(); len(got.Clashes) != 2 || len(got.Passkeys) != 0 {
		t.Errorf("got %+v", got)
	}
	s.Learn([]Line{set(5, person("ben", false))}, nil, State{})
	if got := s.State(); len(got.Clashes) != 0 || len(got.Passkeys) != 1 {
		t.Errorf("once it's settled: %+v", got)
	}
}

// TestAnyOrder has three servers learn random facts in any order, more than once, and lose some on the way. One of them is
// hostile: it withholds, repeats and invents what needs no signature. In the end all come to the same state, in which nobody
// has an account or passkey that wasn't signed for them.
func TestAnyOrder(t *testing.T) {
	for seed := range uint64(3000) {
		r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // a test
		people := []string{"ada", "ben", "eve"}
		var servers [3]Set
		var all Set // what an honest server would have learned
		signed := map[string]bool{}
		for step := range int64(25) {
			at, who := r.Int64N(20)+1, people[r.IntN(3)]
			var l Line
			var refusal *Refusal
			switch r.IntN(9) {
			case 0, 1:
				l = set(at, person(who, r.IntN(2) == 0))
			case 2:
				l = remove(at, who)
			case 3:
				l = add(at, who, fmt.Sprint("k", r.IntN(4)))
			case 4:
				l = startOver(at, who, fmt.Sprint("k", r.IntN(4)), fmt.Sprint("b", r.IntN(4)))
			case 5:
				l = unblock(at, who, fmt.Sprint("b", r.IntN(4)))
			case 6:
				list := all.State()
				l = baseline(at, list.Accounts, list.Passkeys...)
			case 7:
				one := block(who, fmt.Sprint("b", r.IntN(4)))
				refusal = &one
			case 8:
				one := removed(who, fmt.Sprint("k", r.IntN(4)))
				refusal = &one
			}
			at0 := r.IntN(3)
			if refusal != nil {
				fresh := servers[at0].Learn(nil, []Refusal{*refusal}, State{})
				all.Learn(nil, fresh, State{})
			} else {
				l.ID = fmt.Sprint(step, " ", l.ID)
				signed[l.ID] = true
				servers[at0].Learn([]Line{l}, nil, State{})
				all.Learn([]Line{l}, nil, State{})
			}
			// Sometimes two of them talk. The hostile one tells only part, and makes up refusals.
			from, to := r.IntN(3), r.IntN(3)
			if r.IntN(2) == 0 {
				tell := Set{Lines: slices.Clone(servers[from].Lines), Refusals: slices.Clone(servers[from].Refusals)}
				if from == 2 {
					tell.Lines = slices.DeleteFunc(tell.Lines, func(Line) bool { return r.IntN(2) == 0 })
					tell.Refusals = append(tell.Refusals, block(people[r.IntN(3)], fmt.Sprint("invented", r.IntN(3))))
				}
				servers[to].Learn(tell.Lines, tell.Refusals, State{})
			}
		}
		// At last each hears from each, twice, in some order.
		for range 3 {
			for _, i := range r.Perm(9) {
				servers[i/3].Learn(servers[i%3].Lines, servers[i%3].Refusals, State{})
			}
		}
		// A server may also know a block of an account that no line names any more. The others learn it if one does again.
		result := func(s *Set) string {
			state, known := s.State(), s.known(State{})
			state.Blocks = slices.DeleteFunc(state.Blocks, func(b Refusal) bool { return !known[b.about()] })
			return says(state)
		}
		want := result(&servers[0])
		for i := range servers {
			if got := result(&servers[i]); got != want || servers[i].Hash() != servers[0].Hash() {
				t.Fatalf("seed %d: server %d has %q, and server 0 %q", seed, i, got, want)
			}
			for _, l := range servers[i].Lines {
				if !signed[l.ID] {
					t.Fatalf("seed %d: %q was never signed", seed, l.ID)
				}
			}
		}
		// The hostile server only ever kept people out.
		honest := all.State()
		for _, a := range servers[0].State().Accounts {
			if !slices.ContainsFunc(append(honest.Accounts, honest.Clashes...), func(b accounts.Account) bool { return a.ID == b.ID && a.Admin == b.Admin }) {
				t.Fatalf("seed %d: %s is an account that nobody signed: %q", seed, a.ID, says(honest))
			}
		}
		for _, p := range servers[0].State().Passkeys {
			if !slices.ContainsFunc(honest.Passkeys, func(b Passkey) bool { return p.Person == b.Person && p.Key() == b.Key() }) {
				t.Fatalf("seed %d: %s got in, but not with every fact: %q", seed, p.ID, says(honest))
			}
		}
	}
}

// Two servers that keep a line which neither understands are in step, and one that lacks it isn't. Once there are too many to keep,
// which ones doesn't matter.
func TestHashNamesLaterLines(t *testing.T) {
	var none, first, second, full Set
	first.Later, second.Later = []string{"a", "b"}, []string{"b", "a"}
	if first.Hash() != second.Hash() || first.Hash() == none.Hash() {
		t.Error("the hash doesn't tell who has which")
	}
	for i := range MaxLater + 1 {
		full.Later = append(full.Later, fmt.Sprint(i))
	}
	if (&Set{Later: full.Later[1:]}).Hash() != full.Hash() || (&Set{Later: full.Later[:MaxLater]}).Hash() != full.Hash() {
		t.Error("two full servers never agree")
	}
}
