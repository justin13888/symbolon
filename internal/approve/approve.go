package approve

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/store"
)

// World is what all servers together know, as far as it's signed.
type World struct {
	RPID string
	// Held is what each server said, in the order they were asked.
	Held []*Held
	// Problems are what a server said that can't be true, or that only a newer command can read. It's ignored.
	Problems []string
	// Alone means that there's only a request from a file, which may leave out what was signed before.
	Alone bool

	set facts.Set
	// outdated says why this command must sign nothing, or is empty.
	outdated string
	// signed has the content of what was signed in this run, which servers still have pending.
	signed map[string]bool
}

// label names a server by its address, or for a request in a file, as that says.
func (h *Held) label() string {
	if h.Portal != "" {
		return h.Portal
	}
	return ascii(h.Name)
}

// Merge checks every signature, and puts together what the servers know. It refuses if this machine's clock differs from all
// of theirs, since a line would then come too early or too late.
func Merge(key *hybrid.PublicKey, all []*Held, now time.Time) (*World, error) {
	if len(all) == 0 {
		return nil, errors.New("no server answered")
	}
	w := &World{RPID: all[0].RPID, Held: all, signed: map[string]bool{}}
	near := false
	for _, h := range all {
		if h.RPID == "" || h.RPID != w.RPID {
			return nil, fmt.Errorf("%s has rp_id %q, and %s %q: they aren't one deployment", h.label(), h.RPID, all[0].label(), w.RPID)
		}
		age := now.Sub(time.UnixMilli(h.Now))
		near = near || age.Abs() <= facts.Skew || h.Portal == "" && age > 0 && age <= facts.MaxLifetime // a request may be as old as the change
		var lines []facts.Line
		later, unread, unsigned := 0, 0, 0
		for _, text := range h.Lines {
			l, err := facts.Verify(key, w.RPID, text)
			if errors.Is(err, facts.ErrLaterUnsigned) {
				later++
				continue
			}
			if errors.Is(err, facts.ErrLater) || err == nil && l.Partial {
				unread++
				continue
			}
			if err != nil {
				unsigned++
				continue
			}
			lines = append(lines, *l)
		}
		if unsigned > 0 { // counted, as a hostile server may send any number
			w.Problems = append(w.Problems, fmt.Sprintf("%s holds %s that this key didn't sign, or not for this deployment", h.label(), plural(unsigned, "line")))
		}
		if later > 0 {
			w.Problems = append(w.Problems, fmt.Sprintf("%s holds %s of a later version, which this key didn't sign", h.label(), plural(later, "line")))
		}
		if unread > 0 {
			w.outdated = fmt.Sprintf("update this command: %s holds %s that it can't read, and what it signs could undo them", h.label(), plural(unread, "signed line"))
		}
		w.set.Learn(lines, nil, facts.State{})
		w.refuse(h.Refusals)
	}
	if !near {
		return nil, errors.New("this machine's clock is more than a minute from that of every server")
	}
	return w, nil
}

// maxRefusals is how many blocks of one account a server can have that aren't lifted.
const maxRefusals = 17

// refuse adds what one server refuses. All of it, since a change must name every block that it lifts, but no more than a
// server can have.
func (w *World) refuse(refusals []facts.Refusal) {
	count, lifted, known := map[string]int{}, w.set.Lifted(), map[facts.Refusal]bool{}
	for _, r := range w.set.Refusals {
		known[facts.Refusal{Kind: r.Kind, Account: r.Account, ID: r.ID}] = true
	}
	for _, r := range refusals {
		if !r.Valid() {
			continue
		}
		if r.Kind == facts.Block && !lifted(r) {
			if count[r.Account]++; count[r.Account] > maxRefusals {
				continue
			}
		}
		if name := (facts.Refusal{Kind: r.Kind, Account: r.Account, ID: r.ID}); !known[name] {
			known[name], w.set.Refusals = true, append(w.set.Refusals, r)
		}
	}
}

// InDomain fails unless the portal is under the rp_id that its server claims.
func (w *World) InDomain(portal string) error {
	u, err := url.Parse(portal)
	if err != nil || u.Hostname() != w.RPID && !strings.HasSuffix(u.Hostname(), "."+w.RPID) {
		return fmt.Errorf("%s isn't under the rp_id %q that its server has", portal, w.RPID)
	}
	return nil
}

// Change is one pending change, ready to be shown and signed.
type Change struct {
	Title string `json:"title"`
	// Text is what it does, in full.
	Text string `json:"text"`
	// Hash names all of it: what would be signed, and what it changes.
	Hash string `json:"hash"`
	// Warnings are what else to know before saying yes to anything, the same with each change. Hash doesn't name them.
	Warnings []string `json:"warnings,omitempty"`

	line facts.Line
}

// Changes returns what waits at every server, each once, and why some of it can't be approved.
func (w *World) Changes() (changes []Change, problems []string) {
	if w.outdated != "" {
		return nil, []string{w.outdated}
	}
	seen, before := map[string]bool{}, w.set.State()
	for _, h := range w.Held {
		for _, p := range h.Pending {
			c, err := w.change(before, h, p)
			if err == nil && w.signed[c.line.Content()] {
				continue
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %.500s", h.label(), err))
			} else if !seen[c.Hash] {
				seen[c.Hash], changes = true, append(changes, *c)
			}
		}
	}
	return changes, problems
}

// change says what one pending change comes to, after what was signed before.
func (w *World) change(before facts.State, from *Held, p Pending) (*Change, error) {
	l := p.Line
	if p.By != "" && !accounts.Identifier.MatchString(p.By) || !accounts.Identifier.MatchString(l.About()) {
		return nil, fmt.Errorf("a change of account %.70s, asked by %.70s: that isn't how an ID looks", ascii(l.About()), ascii(p.By))
	}
	if l.Partial { // whatever the server says of it
		p.Needs = append(p.Needs, "")
	}
	if !p.OK(facts.Say("")) {
		return nil, fmt.Errorf("a change of account %s takes %s", ascii(l.About()), p.Refused())
	}
	l.Audience, l.Lifts = w.RPID, nil // which are never the server's word
	old := before.Find(l.About())
	blocks := slices.DeleteFunc(slices.Clone(before.Blocks), func(b facts.Refusal) bool { return b.Account != l.About() })
	if l.Purpose == facts.Unblock || l.Purpose == facts.StartOver {
		for _, b := range blocks {
			l.Lifts = append(l.Lifts, b.ID)
		}
		if l.Purpose == facts.Unblock && len(blocks) == 0 {
			return nil, fmt.Errorf("account %s isn't blocked", ascii(l.About()))
		}
	}
	if err := l.Check(); err != nil {
		return nil, fmt.Errorf("a change that can't be signed: %w", err)
	}
	for _, h := range w.Held {
		if h.Lacks(facts.Needs(l)) {
			return nil, fmt.Errorf("a change of account %s takes an upgrade of %s first, which runs %s", ascii(l.About()), h.label(), cmp.Or(h.Kept().Version, "0.6 or before"))
		}
	}

	unknown, now := w.Alone && !w.tells(l.About()), "no such account"
	if unknown {
		now = "unknown"
	}
	who := "account " + ascii(l.About()) // the ID comes last, since the name could look like one
	if old != nil {
		who = show(old.Name) + ", " + who
	} else if unknown {
		who += ", which the request has nothing signed about"
	}
	c := &Change{line: l}
	var text []string
	switch l.Purpose {
	case facts.SetAccount:
		if old != nil && old.Machine != l.Account.Machine {
			return nil, fmt.Errorf("account %s would turn from a person into a machine, or the reverse", ascii(l.About()))
		}
		if w.with(l).Clashing(before) {
			return nil, fmt.Errorf("account %s would have the username or email of another", ascii(l.About()))
		}
		lacking, keyless := w.lacking(facts.Restricted), w.lacking(facts.Keys)
		if err := l.Account.CheckNew(old, len(lacking) == 0, len(keyless) == 0); err != nil {
			return nil, fmt.Errorf("account %s can't be approved: %w", ascii(l.About()), err)
		}
		if text, _ = compare(rows(old), rows(l.Account), "now", "after"); old == nil {
			text = append([]string{"  now: " + now}, text...)
		}
		if l.Account.Machine && len(lacking) > 0 {
			text = append(text, "", "  It can't say where it calls from, or where its secrets work, before an upgrade of "+strings.Join(lacking, ", ")+".")
		}
		if len(l.Account.Secrets) > 0 && len(keyless) > 0 {
			text = append(text, "", "  It can't have keys in place of secrets before an upgrade of "+strings.Join(keyless, ", ")+".")
		}
		switch c.Title = "Change " + who; {
		case unknown:
			c.Title = "Save " + who
		case old == nil:
			c.Title = "New " + who
		}
	case facts.RemoveAccount:
		if old == nil && !unknown {
			return nil, fmt.Errorf("account %s doesn't exist", ascii(l.About()))
		}
		c.Title = "Remove " + who
		if text, _ = compare(rows(old), nil, "now", "after"); old == nil {
			text = []string{"  now: " + now}
		}
	case facts.Unblock:
		c.Title, text = "Unblock "+who, w.lifts(blocks)
	case facts.AddPasskey, facts.StartOver:
		if old == nil && !unknown || old != nil && old.Machine {
			return nil, fmt.Errorf("account %s doesn't exist, or is a machine", ascii(l.About()))
		}
		if w.set.Removed(*l.Passkey) {
			return nil, fmt.Errorf("a passkey for account %s that was removed for good", ascii(l.About()))
		}
		if l.Purpose == facts.AddPasskey && len(blocks) > 0 {
			return nil, fmt.Errorf("account %s is blocked", ascii(l.About()))
		}
		count := 0
		for _, k := range before.Passkeys {
			if k.Person == l.Who {
				count++
			}
		}
		others, has := plural(count, "other passkey"), "They have "+plural(count, "passkey")+" now."
		if w.Alone { // a request never says
			others, has = "other passkeys, an unknown number,", "How many passkeys they have now is unknown."
		}
		text = append(text, "  "+describe(*l.Passkey))
		if c.Title = "New passkey for " + who; l.Purpose == facts.StartOver {
			c.Title = "Start over with a new passkey for " + who
			text = append(text, "  It ends their "+others+" and every session.")
			text = append(text, w.lifts(blocks)...)
		} else {
			text = append(text, "  "+has)
		}
		if slices.ContainsFunc(before.Clashes, func(a accounts.Account) bool { return a.ID == l.Who }) {
			text = append(text, "  Another account has the same username or email, so neither can be used, and passkeys they had aren't counted here.")
		}
		text = append(text, "", "  WHOEVER HOLDS THIS PASSKEY CAN BE THIS PERSON. No server can prove whose it is.",
			"  Approve only while this person is asking you now, and says that they just made it.")
	default:
		return nil, fmt.Errorf("%q isn't something to approve", l.Purpose)
	}
	asked := "whoever has the link"
	if p.By != "" {
		asked = "account " + ascii(p.By)
		if a := before.Find(p.By); a != nil {
			asked = show(a.Name) + ", " + asked
		}
	}
	head := []string{"  For the deployment " + ascii(w.RPID) + ".", fmt.Sprintf("  Asked by %s, says %s.", asked, from.label())}
	if w.Alone {
		head = append(head, "  The request is from "+day(from.Now)+". What was signed since isn't shown here, and this would undo it.")
	}
	signed := int64(0)
	if n := w.set.Newest(l.About()); n != nil {
		signed = n.Time
		head = append(head, "  What was there before was signed "+day(n.Time)+".")
	}
	c.Text = strings.Join(append(append(head, ""), text...), "\n")
	raw, err := json.Marshal([]any{l.Content(), l.Lifts, w.RPID, old, signed})
	sum := sha256.Sum256(raw)
	c.Hash = hex.EncodeToString(sum[:])
	return c, err
}

// lacking returns the servers that can't read facts.Restricted or facts.Keys, among those asked and those that they name.
func (w *World) lacking(feature string) (names []string) {
	for _, h := range w.Held {
		if h.Lacks([]string{feature}) {
			names = append(names, h.label())
		}
		others := h.Lacking
		if feature == facts.Keys {
			others = slices.Concat(others, h.LackingKeys) // whoever can't read the older one can't read this
		}
		for _, name := range others {
			names = append(names, ascii(name))
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// tells reports whether something signed says what an account is, or that there's none.
func (w *World) tells(account string) bool {
	return slices.ContainsFunc(w.set.Lines, func(l facts.Line) bool { return l.Purpose == facts.Baseline || l.Replaces() && l.About() == account })
}

// with returns what one more line, which comes last, makes of what was signed.
func (w *World) with(l facts.Line) facts.State {
	l.ID, l.Time = "next", w.set.Latest()+1
	return (&facts.Set{Lines: append(slices.Clone(w.set.Lines), l)}).State()
}

// Sign signs a change, later than all that's signed, and counts it from then on.
func (w *World) Sign(key *hybrid.PrivateKey, c Change) (string, error) {
	l, err := facts.Sign(key, c.line, time.Now(), w.set.Latest(), facts.MaxLifetime)
	if err != nil {
		return "", err
	}
	w.set.Learn([]facts.Line{*l}, nil, facts.State{})
	w.signed[c.line.Content()] = true
	return l.Text, nil
}

// show quotes words that people chose, such as a name, and leaves their letters readable. Everything that isn't a visible character is
// escaped.
func show(text string) string { return visible(strconv.Quote(text)) }

// ascii quotes what must be told apart exactly, such as an email or a group, where a letter of another script could look like ours.
func ascii(text string) string { return visible(strconv.QuoteToASCII(text)) }

// visible escapes what Go calls printable, but nobody sees. So is a space after another, since many could push the rest onto a line
// that looks like one of ours.
func visible(quoted string) string {
	var out strings.Builder
	var last rune
	for _, r := range quoted {
		if r == ' ' && last == ' ' || r == '\u2800' || unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			fmt.Fprintf(&out, "\\U%08x", r)
		} else {
			out.WriteRune(r)
		}
		last = r
	}
	return out.String()
}

// day writes a time for people.
func day(at int64) string { return time.UnixMilli(at).Local().Format("2006-01-02 15:04") }

// plural counts something.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// lifts lists the blocks a change lifts, and when servers learned of each.
func (w *World) lifts(blocks []facts.Refusal) (text []string) {
	for _, b := range blocks {
		var when []string
		for _, h := range w.Held {
			if i := slices.IndexFunc(h.Blocks, func(known store.Learned) bool { return known.Account == b.Account && known.ID == b.ID }); i >= 0 { // once, however often it says so
				when = append(when, fmt.Sprintf("%s since %s", h.label(), day(h.Blocks[i].At)))
			}
		}
		line := "  It lifts a block, known to " + strings.Join(when, " and ") + "."
		if b.Rest {
			line = "  It lifts one that stands for more blocks than a server keeps. " + strings.Join(when, " and ") + "."
		}
		text = append(text, line)
	}
	return text
}

// describe names a passkey.
func describe(p facts.Passkey) string {
	return fmt.Sprintf("passkey %s, made %s, %s", show(p.Name), day(p.Created), p.Key()[:16])
}

// row is one field of an account.
type row struct{ name, value string }

// rows returns everything an account says.
func rows(a *accounts.Account) []row {
	if a == nil {
		return nil
	}
	all := []row{{"name", show(a.Name)}, {"username", ascii(a.Username)}, {"email", ascii(a.Email)}, {"admin", yes(a.Admin)}, {"machine", yes(a.Machine)}}
	for _, app := range slices.Sorted(maps.Keys(a.Apps)) {
		groups := make([]string, len(a.Apps[app]))
		for i, g := range a.Apps[app] {
			groups[i] = ascii(g)
		}
		all = append(all, row{"app " + ascii(app), cmp.Or(strings.Join(groups, ", "), "no groups")})
	}
	for _, name := range slices.Sorted(maps.Keys(a.Attributes)) {
		all = append(all, row{"attribute " + ascii(name), show(a.Attributes[name])})
	}
	if a.Machine {
		all = append(all, row{"calls from", places(a.From, "ANYWHERE", a.Open())})
	}
	switch {
	case len(a.Keys) > 0:
		all = append(all, row{"tokens", "work only with a key that it proves"})
	case a.LegacyWithoutDPoP:
		all = append(all, row{"tokens", "WORK FOR WHOEVER HOLDS THEM"})
	case len(a.Secrets) > 0:
		all = append(all, row{"tokens", "WORK FOR WHOEVER HOLDS THEM, since it doesn't say"})
	}
	for _, key := range a.Keys {
		all = append(all, row{"key " + ascii(key.Text()), "Ed25519"})
	}
	for _, s := range a.Secrets {
		all = append(all, row{"secret " + ascii(s.Hash), "until " + s.Expires.UTC().Format(time.RFC3339) + ", at " + places(s.Servers, "EVERY SERVER", len(s.Servers) == 0)})
	}
	return all
}

// Differ returns what isn't the same on two sides of an account, either of which may be nil, for the audit trail. It names secrets as the
// logs do, since that keeps no hash of one.
func Differ(old, after *accounts.Account) (was, is string) {
	side := func(a *accounts.Account) []row {
		if a == nil {
			return nil
		}
		named := *a
		named.Secrets = slices.Clone(a.Secrets)
		for i := range named.Secrets {
			named.Secrets[i].Hash = a.Secrets[i].Name()
		}
		return rows(&named)
	}
	left, right := side(old), side(after)
	text := func(all, other []row) string {
		var lines []string
		for _, r := range all {
			if !slices.Contains(other, r) {
				lines = append(lines, r.name+": "+r.value)
			}
		}
		return strings.Join(lines, "\n")
	}
	return text(left, right), text(right, left)
}

// places lists where something is allowed, or says in capitals that it's everywhere, and whether that was chosen.
func places(named []string, all string, open bool) string {
	if open && len(named) == 0 {
		return all + ", since it doesn't say"
	}
	if open {
		return all
	}
	quoted := make([]string, len(named))
	for i, name := range named {
		quoted[i] = ascii(name)
	}
	return strings.Join(quoted, ", ")
}

// yes writes a choice.
func yes(chosen bool) string {
	if chosen {
		return "yes"
	}
	return "no"
}

// compare shows two sides in full, either of which may be nil, and reports whether they differ. What does is marked, and has a line for
// each side, called was and is: on one line, text that runs from right to left could swap them.
func compare(old, after []row, was, is string) (text []string, differ bool) {
	left, right := map[string]string{}, map[string]string{}
	var names []string
	for _, r := range old {
		left[r.name], names = r.value, append(names, r.name)
	}
	for _, r := range after {
		if right[r.name] = r.value; left[r.name] == "" {
			names = append(names, r.name)
		}
	}
	for _, name := range names {
		if left[name] == right[name] {
			text = append(text, "    "+name+": "+left[name])
			continue
		}
		differ = true
		if old != nil {
			text = append(text, "  * "+name+", "+was+": "+cmp.Or(left[name], "-"))
		}
		if after != nil {
			text = append(text, "  * "+name+", "+is+": "+cmp.Or(right[name], "-"))
		}
	}
	return text, differ
}
