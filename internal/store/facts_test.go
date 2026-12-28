package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

// tell gives one store what another knows, as two servers do.
func tell(t *testing.T, from, to *Store) {
	t.Helper()
	known, _, _, err := from.Facts(t.Context())
	check(t, err, nil)
	check(t, to.Learn(t.Context(), known.Lines, known.Refusals), nil)
}

// live returns how many sessions there are.
func live(t *testing.T, s *Store) int {
	t.Helper()
	return len(must[[]Session](t)(s.Sessions(t.Context())))
}

func TestTwoServersComeToTheSame(t *testing.T) {
	a, b, ctx := openSeeded(t), open(t), t.Context()
	addPasskeys(t, a, "1", "a", "b", "c")
	addPasskeys(t, a, "2", "d")
	tell(t, a, b)
	if tables(t, a) != tables(t, b) {
		t.Fatal("the tables differ")
	}
	kept := must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})).ID
	must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("b"), Length: hour}))
	must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "2", Passkey: []byte("d"), Length: hour}))
	// Each changes something while they don't talk.
	check(t, a.RemovePasskey(ctx, "1", []byte("b")), nil)
	check(t, b.RemovePasskey(ctx, "1", []byte("c")), nil)
	check(t, a.Block(ctx, "2"), nil)
	enter(t, b, facts.Line{Purpose: facts.RemoveAccount, Who: "3"})
	tell(t, a, b)
	tell(t, b, a)
	if tables(t, a) != tables(t, b) {
		t.Error("the tables differ after both changed something")
	}
	if left := must[[]Session](t)(b.Sessions(ctx)); len(left) != 1 || left[0].ID != kept {
		t.Errorf("got %+v, want only the kept session", left)
	}
	if got := must[[]Passkey](t)(a.Passkeys(ctx, "1")); len(got) != 1 {
		t.Errorf("got %d passkeys: a removed one is back", len(got))
	}
}

// Rule 6: a block that was lifted before a server heard of it still ends what the account had there, and only that.
func TestShortBlockEndsSessionsElsewhere(t *testing.T) {
	a, b, ctx := openSeeded(t), open(t), t.Context()
	addPasskeys(t, a, "1", "a")
	addPasskeys(t, a, "2", "b")
	tell(t, a, b)
	must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour}))
	kept := must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "2", Passkey: []byte("b"), Length: hour})).ID
	token := must[string](t)(b.CreateMachineToken(ctx, MachineAccess{Account: "3", Credential: testkit.Accounts()[2].Secrets[0].Hash, App: "notes"}, hour, 100))
	for _, id := range []string{"1", "3"} {
		check(t, a.Block(ctx, id), nil)
		unblock(t, a, id)
	}
	tell(t, a, b)
	if left := must[[]Session](t)(b.Sessions(ctx)); len(left) != 1 || left[0].ID != kept {
		t.Errorf("got %+v, want only the other person's session", left)
	}
	_, err := b.MachineToken(ctx, token, "notes", "auth.example.com")
	check(t, err, ErrNotFound)
	// What they start afterwards stays when the same facts come again.
	must[Session](t)(b.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour}))
	tell(t, a, b)
	if live(t, b) != 2 {
		t.Error("an old block ended a new session")
	}
}

// unblock lifts every block of someone's that the store knows.
func unblock(t *testing.T, s *Store, who string) {
	t.Helper()
	var ids []string
	for _, b := range must[map[string][]Learned](t)(s.Learned(t.Context()))[who] {
		if b.At < now()-10_000 || b.At > now() {
			t.Errorf("learned at %d", b.At)
		}
		ids = append(ids, b.ID)
	}
	enter(t, s, facts.Line{Purpose: facts.Unblock, Who: who, Lifts: ids})
}

func TestBlockedPersonCantReturn(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	check(t, s.Block(ctx, "1"), nil)
	_, err := s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})
	check(t, err, ErrBlocked)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "b"), Permit{Passkey: []byte("a")}), ErrBlocked)
	unblock(t, s, "1")
	must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour}))
}

func TestEnterRefuses(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	people := testkit.Accounts()
	older := testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &people[1]})
	ben := people[1]
	ben.Name = "Benjamin"
	newer := enter(t, s, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	_, err := s.Enter(ctx, older)
	check(t, err, ErrOlder) // it would change nothing, and whoever brought it must hear that
	_, err = s.Enter(ctx, newer)
	check(t, err, nil) // another server may have sent it already
	twin := accounts.Account{ID: "9", Username: "other", Name: "Other", Email: "BEN@example.com"}
	_, err = s.Enter(ctx, testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &twin}))
	check(t, err, ErrTaken)
	if got := must[*accounts.Account](t)(s.Account(ctx, "2")); got.Name != "Benjamin" {
		t.Errorf("got %+v", got)
	}
}

// A prompt from before a block or a removal can't add a passkey after it.
func TestRefusalEndsPrompts(t *testing.T) {
	for name, refuse := range map[string]func(*Store) error{
		"a block": func(s *Store) error { return s.Block(t.Context(), "1") }, "a removal": func(s *Store) error { return s.RemovePasskey(t.Context(), "1", []byte("a")) },
	} {
		s := openSeeded(t)
		addPasskeys(t, s, "1", "a", "b", "c")
		id := must[string](t)(s.CreateCeremony(t.Context(), "browser", Ceremony{Purpose: "add", Person: "1", Data: "{}"}))
		check(t, refuse(s), nil)
		if _, err := s.TakeCeremony(t.Context(), "browser", id); err == nil {
			t.Errorf("%s leaves the prompt", name)
		}
	}
}

func TestSuggestions(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a", "b", "c")
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	edit := facts.Line{Purpose: facts.SetAccount, Account: &ben}
	check(t, s.Suggest(ctx, edit, "1"), nil)
	check(t, s.Suggest(ctx, edit, "1"), ErrPending)
	if got := must[*accounts.Account](t)(s.Account(ctx, "2")); got.Name != "Ben" {
		t.Error("a pending change changed the account")
	}
	waiting := must[[]Pending](t)(s.Pending(ctx))
	if len(waiting) != 1 || waiting[0].By != "1" || waiting[0].Line.Account.Name != "Benjamin" || waiting[0].Expires > now()+facts.MaxLifetime.Milliseconds() {
		t.Fatalf("got %+v", waiting)
	}
	check(t, s.Withdraw(ctx, waiting[0].ID, "2"), ErrNotFound) // it isn't Ben's own
	check(t, s.Withdraw(ctx, waiting[0].ID, ""), nil)
	check(t, s.Suggest(ctx, edit, "1"), nil)
	// Another change of the same account leaves it, and the approved one takes it away, wherever it was signed.
	enter(t, s, facts.Line{Purpose: facts.SetAccount, Account: &testkit.Accounts()[1]})
	if len(must[[]Pending](t)(s.Pending(ctx))) != 1 {
		t.Error("it's gone though nobody approved it")
	}
	check(t, s.Learn(ctx, []facts.Line{testkit.Sign(t, edit)}, nil), nil)
	if len(must[[]Pending](t)(s.Pending(ctx))) != 0 {
		t.Error("it still waits after it was approved")
	}

	twin := accounts.Account{ID: "9", Username: "ben", Name: "Other", Email: "other@example.com"}
	check(t, s.Suggest(ctx, facts.Line{Purpose: facts.SetAccount, Account: &twin}, "1"), ErrTaken)
	robot := accounts.Account{ID: "2", Username: "ben", Name: "Robot", Machine: true}
	check(t, s.Suggest(ctx, facts.Line{Purpose: facts.SetAccount, Account: &robot}, "1"), ErrTaken)
	check(t, s.Suggest(ctx, edit, "1"), nil)
	_, err := s.db.ExecContext(ctx, "UPDATE pending SET expires = ?", now())
	check(t, err, nil)
	if len(must[[]Pending](t)(s.Pending(ctx))) != 0 {
		t.Error("it outlives its time")
	}
	check(t, s.Suggest(ctx, edit, "1"), nil) // the old one makes room
	for i := range MaxSuggested - 1 {
		name := fmt.Sprintf("n%d", i)
		check(t, s.Suggest(ctx, facts.Line{Purpose: facts.SetAccount, Account: &accounts.Account{ID: name, Username: name, Name: name, Email: name + "@example.com"}}, "1"), nil)
	}
	check(t, s.Suggest(ctx, facts.Line{Purpose: facts.RemoveAccount, Who: "1"}, "1"), ErrBusy)
}

// A pending change that a newer version made may say more than this one can read, so another that looks the same doesn't approve it.
func TestPartialChangeStaysPending(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	ben := testkit.Accounts()[1]
	ben.Name = "Benjamin"
	edit := facts.Line{Purpose: facts.SetAccount, Account: &ben}
	check(t, s.Suggest(ctx, edit, "1"), nil)
	_, err := s.db.ExecContext(ctx, "UPDATE pending SET line = json_set(line, '$.account.colour', 'red')")
	check(t, err, nil)
	enter(t, s, edit)
	if waiting := must[[]Pending](t)(s.Pending(ctx)); len(waiting) != 1 || !waiting[0].Line.Partial {
		t.Errorf("got %+v", waiting)
	}
}

// Every change writes the tables, and a baseline has as many accounts as fit in it. The time for each mustn't grow with their number.
func TestManyAccountsAreQuick(t *testing.T) {
	s, ctx := open(t), t.Context()
	const many = 1000
	list, more := &facts.List{}, map[string]string{} // big accounts take long to compare, and little else
	for i := range 40 {
		more[fmt.Sprint("attribute", i)] = "a value of it"
	}
	for i := range many {
		id := fmt.Sprint("a", i)
		list.Accounts = append(list.Accounts, accounts.Account{ID: id, Username: id, Name: id, Email: id + "@example.com", Attributes: more})
		list.Passkeys = append(list.Passkeys, testkit.FakePasskey(id, id))
	}
	check(t, s.Learn(ctx, []facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: list})}, nil), nil)
	began := time.Now()
	check(t, s.Block(ctx, "a1"), nil)
	if took := time.Since(began); took > 15*time.Second {
		t.Errorf("a block took %v", took)
	}
	if held := must[table](t)(loadTables(ctx, s.db)); len(held.Accounts) != many || len(held.Passkeys) != many || !slices.Equal(held.blocked, []string{"a1"}) {
		t.Errorf("got %d accounts and %d passkeys, with %q blocked", len(held.Accounts), len(held.Passkeys), held.blocked)
	}
}

// Whoever took over an admin's session may have asked for a change of anyone, which another admin could then approve.
func TestBlockedAdminsChangesGo(t *testing.T) {
	a, b, ctx := openSeeded(t), openSeeded(t), t.Context()
	ben, eve := testkit.Accounts()[1], accounts.Account{ID: "9", Username: "eve", Name: "Eve", Email: "eve@example.com"}
	ben.Admin = true
	edit := facts.Line{Purpose: facts.SetAccount, Account: &ben}
	for _, s := range []*Store{a, b} {
		check(t, s.Suggest(ctx, edit, "1"), nil)
		check(t, s.Suggest(ctx, facts.Line{Purpose: facts.RemoveAccount, Who: "3"}, "2"), nil)
		check(t, s.Suggest(ctx, facts.Line{Purpose: facts.SetAccount, Account: &eve}, "1"), nil)
	}
	check(t, a.Block(ctx, "1"), nil)
	tell(t, a, b)
	for name, s := range map[string]*Store{"where the block was made": a, "at another server": b} {
		if left := must[[]Pending](t)(s.Pending(ctx)); len(left) != 1 || left[0].By != "2" {
			t.Errorf("%s: %+v", name, left)
		}
		check(t, s.Suggest(ctx, edit, "1"), ErrBlocked) // from a page that was asked just before
	}
}

func TestNewPasskeyWaits(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a", "b", "stolen")
	addPasskeys(t, s, "2", "x")
	by := func(id string) Permit { return Permit{Passkey: []byte(id)} }
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("2", "new"), by("stolen")), ErrNotFound) // someone else's
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "a"), by("b")), ErrKnown)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "new"), by("stolen")), nil)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "newer"), by("a")), ErrPending) // nobody swaps it
	if got := must[[]Passkey](t)(s.Passkeys(ctx, "1")); len(got) != 3 {
		t.Error("a pending passkey counts")
	}
	check(t, s.RemovePasskey(ctx, "1", []byte("stolen")), nil)
	if len(must[[]Pending](t)(s.Pending(ctx))) != 0 {
		t.Error("it outlives the passkey that allowed it")
	}
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "new"), by("a")), nil)
	check(t, s.Block(ctx, "1"), nil)
	if len(must[[]Pending](t)(s.Pending(ctx))) != 0 {
		t.Error("it outlives a block")
	}
	for i := range MaxPasskeys - 1 {
		addPasskeys(t, s, "2", fmt.Sprint("p", i))
	}
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("2", "new"), by("x")), ErrTooMany)
}

func TestInvite(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	soon := time.Now().Add(hour)
	check(t, s.NewInvite(ctx, "1", false, "one", soon), nil)
	check(t, s.NewInvite(ctx, "1", false, "one", soon), ErrUsed)
	check(t, s.NewInvite(ctx, "nobody", false, "two", soon), ErrUsed)
	_, err := s.Invite(ctx, "guess")
	check(t, err, ErrNotFound)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("2", "b"), Permit{Invite: "one"}), ErrNotFound) // it's for someone else
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "b"), Permit{Invite: "one"}), nil)
	waiting := must[[]Pending](t)(s.Pending(ctx))
	if len(waiting) != 1 || waiting[0].Line.Purpose != facts.AddPasskey || waiting[0].By != "" {
		t.Fatalf("got %+v", waiting)
	}
	check(t, s.Withdraw(ctx, waiting[0].ID, ""), nil)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "c"), Permit{Invite: "one"}), ErrNotFound) // it worked once
	if got := must[Invite](t)(s.Invite(ctx, "one")); string(got.Passkey) != "b" {
		t.Errorf("got %+v", got)
	}

	check(t, s.NewInvite(ctx, "1", false, "late", time.Now()), nil)
	_, err = s.Invite(ctx, "late")
	check(t, err, ErrNotFound)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "c"), Permit{Invite: "late"}), ErrNotFound)
	check(t, s.NewInvite(ctx, "1", true, "early", soon), nil)
	check(t, s.Block(ctx, "1"), nil)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "c"), Permit{Invite: "early"}), ErrNotFound) // a block ends links too
	check(t, s.NewInvite(ctx, "1", true, "replace", soon), nil)
	check(t, s.SuggestPasskey(ctx, testkit.FakePasskey("1", "c"), Permit{Invite: "replace"}), nil)
	if waiting := must[[]Pending](t)(s.Pending(ctx)); len(waiting) != 1 || waiting[0].Line.Purpose != facts.StartOver {
		t.Errorf("got %+v", waiting)
	}
}

// meddle writes to the database as nothing here does, so without a fact.
func meddle(t *testing.T, s *Store, change string) {
	t.Helper()
	_, err := s.db.ExecContext(t.Context(), change)
	check(t, err, nil)
}

// approve signs a baseline of what the store holds, for the waits of all.
func approve(t *testing.T, from *Store, all ...*Store) facts.Line {
	t.Helper()
	_, held, _, err := from.Facts(t.Context())
	check(t, err, nil)
	list := facts.List{Accounts: held.Accounts, Passkeys: held.Passkeys}
	for _, s := range all {
		list.Waits = append(list.Waits, must[string](t)(s.Wait(t.Context())))
	}
	return testkit.Sign(t, facts.Line{Purpose: facts.Baseline, Baseline: &list})
}

// meddled returns two servers whose tables something else wrote.
func meddled(t *testing.T) (portal, replica *Store) {
	t.Helper()
	portal, replica = openSeeded(t), open(t)
	addPasskeys(t, portal, "1", "a", "b", "c")
	tell(t, portal, replica)
	for _, s := range []*Store{portal, replica} {
		meddle(t, s, "UPDATE accounts SET data = json_set(data, '$.name', 'Changed by hand') WHERE id = '2'")
		meddle(t, s, "DELETE FROM accounts WHERE id = '3'")
		check(t, s.Learn(t.Context(), nil, nil), nil)
		if must[string](t)(s.Wait(t.Context())) == "" {
			t.Fatal("it doesn't notice that something else wrote here")
		}
	}
	return portal, replica
}

func TestWaitForABaseline(t *testing.T) {
	portal, replica := meddled(t)
	ctx := t.Context()
	before := tables(t, portal)
	session := must[Session](t)(portal.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})).ID

	// Old facts from elsewhere bring nothing back.
	hostile := openSeeded(t)
	tell(t, hostile, portal)
	waiting, err := portal.Enter(ctx, testkit.Sign(t, facts.Line{Purpose: facts.RemoveAccount, Who: "2"}))
	check(t, err, nil)
	if !waiting || tables(t, portal) != before {
		t.Error("a signed fact counts while the server waits, or it doesn't say that it waits")
	}
	check(t, portal.Suggest(ctx, facts.Line{Purpose: facts.RemoveAccount, Who: "2"}, "1"), ErrWaiting)

	// What keeps people out works at once, in the tables too.
	check(t, replica.RemovePasskey(ctx, "1", []byte("b")), nil)
	check(t, replica.Block(ctx, "2"), nil)
	wait := must[string](t)(portal.Wait(ctx))
	tell(t, replica, portal)
	if got := must[[]Passkey](t)(portal.Passkeys(ctx, "1")); len(got) != 2 {
		t.Error("a removed passkey works while the server waits")
	}
	if got := must[[]string](t)(portal.Blocked(ctx)); !slices.Equal(got, []string{"2"}) {
		t.Errorf("blocked: %v", got)
	}
	if must[string](t)(portal.Wait(ctx)) != wait {
		t.Error("its own writes began another wait")
	}

	// So does letting them in again, and it stays that way: the table's row isn't taken for one that something else wrote.
	var lifts []string
	for _, b := range must[map[string][]Learned](t)(portal.Learned(ctx))["2"] {
		lifts = append(lifts, b.ID)
	}
	must[bool](t)(portal.Enter(ctx, testkit.Sign(t, facts.Line{Purpose: facts.Unblock, Who: "2", Lifts: lifts})))
	check(t, portal.Learn(ctx, nil, nil), nil)
	if got := must[[]string](t)(portal.Blocked(ctx)); len(got) != 0 || must[string](t)(portal.Wait(ctx)) != wait {
		t.Errorf("a lifted block is back: %v", got)
	}
	check(t, replica.Block(ctx, "2"), nil)
	tell(t, replica, portal)

	list := approve(t, portal, portal, replica)
	for _, s := range []*Store{portal, replica} {
		if waiting, err := s.Enter(ctx, list); err != nil || waiting {
			t.Errorf("still waiting: %v", err)
		}
	}
	if tables(t, portal) != tables(t, replica) {
		t.Error("the tables differ")
	}
	if got := must[*accounts.Account](t)(replica.Account(ctx, "2")); got.Name != "Changed by hand" {
		t.Errorf("got %+v", got)
	}
	_, err = portal.Account(ctx, "3")
	check(t, err, ErrNotFound)
	if left := must[[]Session](t)(portal.Sessions(ctx)); len(left) != 1 || left[0].ID != session {
		t.Error("someone was signed out")
	}
	if got := must[[]string](t)(portal.Blocked(ctx)); len(got) != 1 {
		t.Error("the baseline lifted a block")
	}
}

// A baseline from another time, or for a server that changed since, ends no wait.
func TestBaselineEndsOnlyTheWaitItNames(t *testing.T) {
	portal, replica := meddled(t)
	ctx := t.Context()
	list := approve(t, portal, replica)
	if waiting := must[bool](t)(portal.Enter(ctx, list)); !waiting {
		t.Error("a baseline ended a wait that it doesn't name")
	}
	list = approve(t, portal, portal, replica)
	// Something removes someone after the list was fetched.
	meddle(t, portal, "DELETE FROM accounts WHERE id = '2'")
	if waiting := must[bool](t)(portal.Enter(ctx, list)); !waiting {
		t.Error("a baseline ended a wait though the tables have changed")
	}
	_, err := portal.Account(ctx, "2")
	check(t, err, ErrNotFound)
	list = approve(t, portal, portal, replica)
	if waiting := must[bool](t)(portal.Enter(ctx, list)); waiting {
		t.Error("still waiting")
	}
	// It also writes after the baseline.
	meddle(t, portal, "INSERT INTO blocks (person, created) VALUES ('1', 1)")
	check(t, portal.Learn(ctx, nil, nil), nil)
	if must[string](t)(portal.Wait(ctx)) == "" {
		t.Error("it doesn't notice a late write")
	}
	tell(t, portal, replica)
	if got := must[[]string](t)(replica.Blocked(ctx)); !slices.Equal(got, []string{"1"}) {
		t.Errorf("that block didn't become a fact: %v", got)
	}
}

func TestAnotherLineKey(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "test.db"), t.Context()
	s := openAt(t, path)
	seed(t, s)
	addPasskeys(t, s, "1", "a")
	before := tables(t, s)
	key, _ := hybrid.GenerateKey()
	other := must[*Store](t)(Open(ctx, path))
	defer other.Close() //nolint:errcheck // a test
	check(t, other.Trust(ctx, key.Public(), testkit.RPID), nil)
	known, _, wait, err := other.Facts(ctx)
	check(t, err, nil)
	if len(known.Lines) != 0 || wait == "" || tables(t, other) != before {
		t.Errorf("kept %d lines, wait %q", len(known.Lines), wait)
	}
	// The process with the old key may still run, and must not bring in what that key signed.
	check(t, s.Learn(ctx, testkit.Seed(t), nil), ErrOtherKey)
	list := approve(t, other, other)
	list = testkit.SignWith(t, key, facts.Line{Purpose: facts.Baseline, Baseline: list.Baseline})
	if waiting := must[bool](t)(other.Enter(ctx, list)); waiting || tables(t, other) != before {
		t.Error("the new key's baseline doesn't end the wait")
	}
}

func TestNewServerDoesntWait(t *testing.T) {
	s, b := open(t), openSeeded(t)
	if must[string](t)(s.Wait(t.Context())) != "" {
		t.Error("an empty server waits")
	}
	tell(t, b, s)
	if tables(t, s) != tables(t, b) {
		t.Error("it isn't filled")
	}
}

func TestSessionsElsewhere(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	one := Session{ID: "one", Person: "1", Expires: now() + 1e6}
	two := Session{ID: "two", Person: "1", Expires: now() + 1e6}
	old := Session{ID: "old", Person: "1", Expires: now() - 1}
	check(t, s.Heard(ctx, Peer{Name: "b", Holds: "x", Sessions: []Session{one, two, old}}, nil), nil)
	check(t, s.EndElsewhere(ctx, "b", "one"), nil)
	if got := must[Peer](t)(s.Peer(ctx, "b")); len(got.Sessions) != 1 || got.Sessions[0].ID != "two" || got.Holds != "x" {
		t.Errorf("got %+v", got)
	}
	if got := must[[]string](t)(s.Endings(ctx, "c")); len(got) != 0 {
		t.Error("another server is asked to end it")
	}
	// An answer to what was sent before that must not withdraw the request.
	check(t, s.Heard(ctx, Peer{Name: "b", Sessions: []Session{one, two}}, nil), nil)
	if got := must[[]string](t)(s.Endings(ctx, "b")); len(got) != 1 {
		t.Errorf("got %v", got)
	}
	check(t, s.Heard(ctx, Peer{Name: "b", Sessions: []Session{two}}, []string{"one"}), nil)
	if got := must[[]string](t)(s.Endings(ctx, "b")); len(got) != 0 {
		t.Errorf("still asking for %v", got)
	}

	mine := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})).ID
	must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour}))
	if ended := must[[]Session](t)(s.EndSessions(ctx, []string{mine, "unknown"})); len(ended) != 1 || ended[0].ID != mine || ended[0].Person != "1" {
		t.Errorf("ended %+v", ended)
	}
	if live(t, s) != 1 {
		t.Errorf("%d sessions left", live(t, s))
	}
}

// Nobody's text can become part of another account's name for a block.
func TestLearnedKeepsAccountsApart(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	check(t, s.Learn(ctx, nil, []facts.Refusal{{Kind: facts.Block, Account: "1", ID: testkit.BlockID("same")}, {Kind: facts.Block, Account: "2", ID: testkit.BlockID("same")}, {Kind: facts.Block, Account: "1", ID: strings.Repeat("x", 65)}}), nil)
	unblock(t, s, "1")
	if got := must[[]string](t)(s.Blocked(ctx)); !slices.Equal(got, []string{"2"}) {
		t.Errorf("blocked: %v", got)
	}
}

// A newer version on the same database may give accounts a field that this one doesn't know.
func TestNewAccountFieldStartsNoWait(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "test.db"), t.Context()
	s := openAt(t, path)
	seed(t, s)
	ben := testkit.Accounts()[1]
	plain := facts.Line{Purpose: facts.SetAccount, Account: &ben}
	signed, err := facts.Verify(testkit.LineKey().Public(), testkit.RPID, testkit.Newer(t, plain, `"account":{`))
	check(t, err, nil)
	check(t, s.Learn(ctx, []facts.Line{*signed}, nil), nil)
	meddle(t, s, "UPDATE accounts SET data = json_set(data, '$.colour', 'red') WHERE id = '2'")
	newer := must[table](t)(loadTables(ctx, s.read)).hash()
	meddle(t, s, "UPDATE meta SET value = '"+newer+"' WHERE key = 'written'") // as that version leaves it
	s = openAt(t, path)
	enter(t, s, addPasskey("2", "a"))
	if wait := must[string](t)(s.Wait(ctx)); wait != "" {
		t.Error("it waits for a baseline")
	}
	if got := must[table](t)(loadTables(ctx, s.read)); !strings.Contains(fmt.Sprintf("%s", got.stored), "colour") {
		t.Error("another change dropped the field")
	}
	// Once a newer server signs just that field away, it goes, or the account would stay one that this version can't read.
	enter(t, s, plain)
	if known, held, wait, err := s.Facts(ctx); err != nil || wait != "" || known.Partial() || slices.ContainsFunc(held.Accounts, func(a accounts.Account) bool { return a.Partial }) {
		t.Errorf("signed away: %+v, waits for %q, %v", held.Accounts, wait, err)
	}
	// Someone who changes just that field, without the hash, is noticed.
	meddle(t, s, "UPDATE accounts SET data = json_set(data, '$.colour', 'blue') WHERE id = '2'")
	check(t, s.Learn(ctx, nil, nil), nil)
	if wait := must[string](t)(s.Wait(ctx)); wait == "" {
		t.Error("it doesn't notice that something else wrote the field")
	}
}

// After going back, only a line of a later version may say what signed a field that this version doesn't know. So while there's one,
// nothing here takes the field away, unless a line that can be read says something else about the account.
func TestLaterLineKeepsNewAccountField(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "test.db"), t.Context()
	s := openAt(t, path)
	seed(t, s)
	later := testkit.Later(t, testkit.LineKey(), "gives 2 and 3 a colour")
	meddle(t, s, "INSERT INTO signed (id, text) VALUES ('later', '"+later+"')")
	meddle(t, s, "UPDATE accounts SET data = json_set(data, '$.colour', 'red') WHERE id IN ('2', '3')")
	newer := must[table](t)(loadTables(ctx, s.read)).hash()
	meddle(t, s, "UPDATE meta SET value = '"+newer+"' WHERE key = 'written'") // as that version leaves it
	coloured := func(after string, want ...string) {
		t.Helper()
		got, err := query(ctx, s.read, scanText, "SELECT id FROM accounts WHERE data ->> 'colour' = 'red' ORDER BY id")
		check(t, err, nil)
		if wait := must[string](t)(s.Wait(ctx)); !slices.Equal(got, want) || wait != "" {
			t.Errorf("after %s, %q have the field, and it waits for %q", after, got, wait)
		}
	}

	s = openAt(t, path)
	coloured("a start", "2", "3")
	if written := must[string](t)(get(ctx, s.read, metaWritten)); written != newer {
		t.Error("the newer version would take its own accounts for changed")
	}
	enter(t, s, addPasskey("2", "a"))
	coloured("another change", "2", "3")
	ben, machine := testkit.Accounts()[1], testkit.Accounts()[2]
	enter(t, s, facts.Line{Purpose: facts.SetAccount, Account: &ben})
	coloured("a line that says the same of the rest", "2", "3")
	check(t, s.Block(ctx, "2"), nil)
	coloured("a block", "2", "3")
	machine.Name = "Someone Else"
	enter(t, s, facts.Line{Purpose: facts.SetAccount, Account: &machine})
	coloured("a line that says something else of 3", "2")

	// Once every line can be read, none of them has the field, so it was signed away.
	meddle(t, s, "DELETE FROM signed WHERE id = 'later'")
	check(t, s.Learn(ctx, nil, nil), nil)
	coloured("the last later line went")
}

// The hash is the one that 0.6 writes, so that neither it nor this version takes the other for an older one.
func TestHashIsThatOf06(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a")
	check(t, s.Block(t.Context(), "2"), nil)
	held := must[table](t)(loadTables(t.Context(), s.read))
	held.Passkeys[0].Name = ""
	raw, err := json.Marshal([]any{held.Accounts, held.Passkeys, held.blocked})
	check(t, err, nil)
	if sum := sha256.Sum256(raw); held.hash() != hex.EncodeToString(sum[:]) {
		t.Error("an upgrade from 0.6 would wait for a baseline")
	}
}

// A line of a later version is there after a rollback, or because another server sent it.
func TestLaterLinesAreKept(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "test.db"), t.Context()
	s := openAt(t, path)
	seed(t, s)
	before := tables(t, s)
	rolled, sent := testkit.Later(t, testkit.LineKey(), "rolled back"), testkit.Later(t, testkit.LineKey(), "sent")
	meddle(t, s, "INSERT INTO signed (id, text) VALUES ('later', '"+rolled+"')")
	check(t, s.Keep(ctx, []string{sent, rolled, sent}), nil)

	s = openAt(t, path)
	enter(t, s, addPasskey("1", "a"))
	known, _, wait, err := s.Facts(ctx)
	check(t, err, nil)
	if len(known.Later) != 2 || !slices.Contains(known.Later, rolled) || !slices.Contains(known.Later, sent) || wait != "" {
		t.Errorf("it has %d later lines, and waits: %q", len(known.Later), wait)
	}
	if len(known.Lines) != 4 || tables(t, s) == before {
		t.Error("the other lines don't count")
	}
	// But one of our version that isn't a line is no later one.
	meddle(t, s, "INSERT INTO signed (id, text) VALUES ('broken', 'symbolon-line-v2.e30.AAAA')")
	check(t, s.Learn(ctx, nil, nil), facts.ErrMalformed)
}

// Nothing here can tell which later lines are still needed, so there's a limit.
func TestLaterLinesAreBounded(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	check(t, s.Keep(ctx, []string{testkit.Later(t, testkit.LineKey(), strings.Repeat("x", facts.MaxLaterSize))}), nil)
	for round := range 2 {
		var many []string
		for i := range facts.MaxLater {
			many = append(many, testkit.Later(t, testkit.LineKey(), fmt.Sprint(round, "/", i)))
		}
		check(t, s.Keep(ctx, many), nil)
	}
	known, _, _, err := s.Facts(ctx)
	check(t, err, nil)
	if len(known.Later) != facts.MaxLater {
		t.Errorf("it keeps %d", len(known.Later))
	}
	for _, text := range known.Later {
		if len(text) > facts.MaxLaterSize {
			t.Errorf("one has %d bytes", len(text))
		}
	}
}

// Another line key forgets what it didn't sign, also of a version that can't be read here, and keeps what it did.
func TestAnotherLineKeyForgetsLaterLines(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "test.db"), t.Context()
	s := openAt(t, path)
	key, _ := hybrid.GenerateKey()
	old, kept := testkit.Later(t, testkit.LineKey(), "old"), testkit.Later(t, key, "new")
	keptToo, strange := testkit.Later(t, key, "new too"), "symbolon-line-v4.strange"
	check(t, s.Keep(ctx, []string{old, kept}), nil)
	meddle(t, s, "INSERT INTO signed (id, text) VALUES ('1', '"+testkit.Later(t, testkit.LineKey(), "old too")+"'), ('2', '"+keptToo+"'), ('3', '"+strange+"')")
	other := must[*Store](t)(Open(ctx, path))
	defer other.Close() //nolint:errcheck // a test
	check(t, other.Trust(ctx, key.Public(), testkit.RPID), nil)
	known, _, wait, err := other.Facts(ctx)
	check(t, err, nil)
	if len(known.Later) != 2 || !slices.Contains(known.Later, kept) || !slices.Contains(known.Later, keptToo) || wait == "" {
		t.Errorf("kept %q, wait %q", known.Later, wait)
	}
	check(t, s.Keep(ctx, []string{old}), ErrOtherKey)
}
