package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/testkit"
)

const browser, hour = "browser", time.Hour

func open(t *testing.T) *Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "test.db"))
}

// signed returns a line signed now.
func signed(id string) Line { return Line{id, now()} }

// seed saves testkit's accounts.
func seed(t *testing.T, s *Store) {
	t.Helper()
	testkit.Seed(t, func(a accounts.Account, line string) error { return s.SetAccount(t.Context(), a, signed(line)) })
}

// openSeeded returns a store with testkit's accounts.
func openSeeded(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	seed(t, s)
	return s
}

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func check(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func addPasskeys(t *testing.T, s *Store, person string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		check(t, s.AddPasskey(t.Context(), Passkey{ID: []byte(id), Person: person, Credential: "{}"}, Permit{Line: signed("line for " + id)}), nil)
	}
}

// signIn returns a session, the grant it got for an app, and the app's code.
func signIn(t *testing.T, s *Store, person, passkey string) (session, code string) {
	t.Helper()
	ctx := t.Context()
	id := must[string](t)(s.CreateSession(ctx, browser, person, []byte(passkey), "agent", false, "", hour))
	request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
	live := Session{ID: id, Person: person, Created: now()}
	check(t, s.Continue(ctx, browser, request, "", live, "notes", []string{"openid"}, hour), nil)
	check(t, s.SaveCode(ctx, request, "code-"+id), nil)
	return id, "code-" + id
}

func TestLastTwoPasskeysStay(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a", "b", "c")
	addPasskeys(t, s, "2", "d")
	check(t, s.RemovePasskey(t.Context(), "1", []byte("d")), ErrNotFound)
	check(t, s.RemovePasskey(t.Context(), "1", []byte("a")), nil)
	check(t, s.RemovePasskey(t.Context(), "1", []byte("b")), ErrTooFew)
}

func TestRecoveryLineWorksOnce(t *testing.T) {
	s := openSeeded(t)
	check(t, s.AddPasskey(t.Context(), Passkey{ID: []byte("a"), Person: "1"}, Permit{Line: signed("line")}), nil)
	check(t, s.AddPasskey(t.Context(), Passkey{ID: []byte("b"), Person: "1"}, Permit{Line: signed("line")}), ErrUsed)
	if got := must[[]Passkey](t)(s.Passkeys(t.Context(), "1")); len(got) != 1 {
		t.Errorf("got %d passkeys, want 1", len(got))
	}
}

func TestNewPasskeyNeedsItsSession(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a", "b", "stolen")
	addPasskeys(t, s, "2", "c")
	session := must[string](t)(s.CreateSession(ctx, browser, "1", []byte("stolen"), "", true, "", hour))
	add := func(id, person string) error {
		return s.AddPasskey(ctx, Passkey{ID: []byte(id), Person: person}, Permit{Session: session})
	}
	check(t, add("d", "2"), ErrNotFound)
	check(t, add("e", "1"), nil)
	check(t, s.RemovePasskey(ctx, "1", []byte("stolen")), nil)
	check(t, add("f", "1"), ErrNotFound)
}

func TestPasskeysAreLimited(t *testing.T) {
	s := openSeeded(t)
	for i := range MaxPasskeys {
		addPasskeys(t, s, "1", string(rune('a'+i)))
	}
	check(t, s.AddPasskey(t.Context(), Passkey{ID: []byte("z"), Person: "1"}, Permit{Line: signed("line")}), ErrTooMany)
}

func TestKnownPasskeyIsRefused(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a")
	again := func(person string, by Permit) error {
		return s.AddPasskey(t.Context(), Passkey{ID: []byte("a"), Person: person, Credential: "{}"}, by)
	}
	check(t, again("1", Permit{Line: signed("again")}), ErrKnown)
	check(t, again("2", Permit{Line: signed("someone else's")}), ErrKnown)
	// Starting over removes it first, so the same device may offer it.
	check(t, again("1", Permit{Line: signed("start over"), StartOver: true}), nil)
}

func TestBlockedPersonLeavesTheState(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	check(t, s.Block(ctx, "2"), nil)
	if got := must[State](t)(s.State(ctx)); len(got.Passkeys) != 1 || got.Passkeys[0].Person != "1" {
		t.Errorf("got %+v", got)
	}
}

func TestFloodOnlyPushesOutItsOwn(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	admin := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Person: "1"}))
	first := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{}))
	request := must[string](t)(s.CreateRequest(ctx, browser, "{}"))
	if _, err := s.db.ExecContext(ctx, `
		CREATE TEMP TABLE n AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?1) SELECT i, ?2 AS expires FROM n;
		INSERT INTO ceremonies (id, browser, purpose, person, data, expires) SELECT i, x'', '', '', '', expires FROM n;
		INSERT INTO requests (id, browser, data, expires) SELECT i, x'', '', expires FROM n`, maxPending-1, now()+1e7); err != nil {
		t.Fatal(err)
	}
	last := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{}))
	must[string](t)(s.CreateRequest(ctx, browser, "{}"))
	for _, id := range []string{admin, last} {
		must[Ceremony](t)(s.TakeCeremony(ctx, browser, id))
	}
	_, err := s.TakeCeremony(ctx, browser, first)
	check(t, err, ErrNotFound)
	_, _, err = s.Request(ctx, browser, request)
	check(t, err, ErrNotFound)

	long := strings.Repeat("x", maxPendingSize+1)
	_, err = s.CreateRequest(ctx, browser, long)
	check(t, err, ErrTooLong)
	_, err = s.CreateCeremony(ctx, browser, Ceremony{Purpose: long})
	check(t, err, ErrTooLong)
}

func TestOldestSessionsMakeRoom(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	other := must[string](t)(s.CreateSession(ctx, browser, "2", []byte("b"), "", false, "", hour))
	first := must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	for range maxSessions {
		must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	}
	var ids []string
	for _, session := range must[[]Session](t)(s.Sessions(ctx)) {
		ids = append(ids, session.ID)
	}
	if len(ids) != maxSessions+1 || !slices.Contains(ids, other) || slices.Contains(ids, first) {
		t.Errorf("kept %d", len(ids))
	}
}

func TestWhatEndsAccess(t *testing.T) {
	ends := map[string]func(ctx context.Context, s *Store, session string) error{
		"ending the session":      func(ctx context.Context, s *Store, id string) error { return s.EndSession(ctx, "1", id) },
		"removing its passkey":    func(ctx context.Context, s *Store, _ string) error { return s.RemovePasskey(ctx, "1", []byte("a")) },
		"blocking the person":     func(ctx context.Context, s *Store, _ string) error { return s.Block(ctx, "1") },
		"signing the browser out": func(ctx context.Context, s *Store, _ string) error { return s.EndBrowserSessions(ctx, browser, "1") },
		"ending everything": func(ctx context.Context, s *Store, _ string) error {
			if got, err := s.EndEverything(ctx); err != nil || got != 1 {
				return fmt.Errorf("ended %d: %w", got, err)
			}
			return nil
		},
		"a snapshot without it": func(ctx context.Context, s *Store, _ string) error {
			return s.Apply(ctx, State{}, now())
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			s, ctx := openSeeded(t), t.Context()
			addPasskeys(t, s, "1", "a", "b", "c")
			session, code := signIn(t, s, "1", "a")
			_, _, grant, err := s.Redeem(ctx, code)
			check(t, err, nil)
			refresh := must[string](t)(s.CreateRefresh(ctx, grant.ID, ""))
			token := must[string](t)(s.CreateToken(ctx, grant.ID, "", time.Now().Add(hour)))
			must[*Grant](t)(s.ByRefresh(ctx, refresh))
			must[*Access](t)(s.ByToken(ctx, token))

			check(t, end(ctx, s, session), nil)
			_, err = s.ByRefresh(ctx, refresh)
			check(t, err, ErrNotFound)
			_, err = s.ByToken(ctx, token)
			check(t, err, ErrNotFound)
		})
	}
}

// What a backup holds besides sessions mustn't work either. Accounts and passkeys stay.
func TestEndingEverything(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	machine := must[string](t)(s.CreateMachineToken(ctx, "3", testkit.Accounts()[2].Secrets[0].Hash, "notes", hour))
	_, _, err := s.MachineToken(ctx, machine, "notes")
	check(t, err, nil)
	request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
	prompt := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Person: "1"}))
	before := must[State](t)(s.State(ctx)).Hash()

	must[int64](t)(s.EndEverything(ctx))
	_, _, _, err = s.Redeem(ctx, code)
	check(t, err, ErrNotFound)
	_, _, err = s.MachineToken(ctx, machine, "notes")
	check(t, err, ErrNotFound)
	_, _, err = s.Request(ctx, browser, request)
	check(t, err, ErrNotFound)
	_, err = s.TakeCeremony(ctx, browser, prompt)
	check(t, err, ErrNotFound)
	if must[State](t)(s.State(ctx)).Hash() != before {
		t.Error("the accounts or passkeys changed")
	}
}

func TestBlockedPersonCantReturn(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	check(t, s.Block(ctx, "1"), nil)
	_, err := s.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour)
	check(t, err, ErrBlocked)
	check(t, s.AddPasskey(ctx, Passkey{ID: []byte("b"), Person: "1"}, Permit{Line: signed("line")}), ErrBlocked)
	check(t, s.Unblock(ctx, "1", signed("line")), nil)
	must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	check(t, s.Unblock(ctx, "1", signed("line")), ErrUsed)
}

func TestCodeReplayEndsTheGrant(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code)
	check(t, err, nil)
	refresh := must[string](t)(s.CreateRefresh(ctx, grant.ID, ""))
	_, _, _, err = s.Redeem(ctx, code)
	check(t, err, ErrUsed)
	_, err = s.ByRefresh(ctx, refresh)
	check(t, err, ErrNotFound)
}

// Version 0.4 knows nothing of keys, and looks for a refresh token's hash.
func TestOlderVersionFindsNoBoundRefreshToken(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code)
	check(t, err, nil)
	// Whatever 0.4 hashes has 32 bytes, so no other text finds the token either.
	older := func(token string, finds bool) {
		t.Helper()
		var length int
		check(t, s.read.QueryRowContext(ctx, "SELECT length(refresh) FROM grants").Scan(&length), nil)
		if _, err := s.grant(ctx, "refresh = ?", hash(token)); (err == nil) != finds || (length == 32) != finds {
			t.Errorf("found: %t, %d bytes", err == nil, length)
		}
	}
	older(must[string](t)(s.CreateRefresh(ctx, grant.ID, "")), true)
	bound := must[string](t)(s.CreateRefresh(ctx, grant.ID, "key"))
	older(bound, false)

	// It stays that way when it's replaced, and the used one still raises the alarm.
	_, next, err := s.Renew(ctx, bound, "key", time.Now().Add(hour), true)
	check(t, err, nil)
	older(next, false)
	must[*Grant](t)(s.ByRefresh(ctx, next))
	must[string](t)(s.EndReused(ctx, bound, grant.App))
	_, err = s.ByRefresh(ctx, next)
	check(t, err, ErrNotFound)
}

// The ID inside an access token is what a copy of the database would need.
func TestTokenIDIsHashed(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code)
	check(t, err, nil)
	id := must[string](t)(s.CreateToken(ctx, grant.ID, "", time.Now().Add(hour)))
	must[*Access](t)(s.ByToken(ctx, id))
	var stored string
	check(t, s.read.QueryRowContext(ctx, "SELECT id FROM tokens").Scan(&stored), nil)
	if stored == id {
		t.Error("stored as it is")
	}
	_, err = s.ByToken(ctx, stored)
	check(t, err, ErrNotFound)
}

// Only one of many uses at once gets a new token, whichever process it reaches.
func TestRefreshUsedOnceByTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "symbolon.db")
	first, second, ctx := openAt(t, path), openAt(t, path), t.Context()
	seed(t, first)
	addPasskeys(t, first, "2", "b")
	_, code := signIn(t, first, "2", "b")
	_, _, grant, err := first.Redeem(ctx, code)
	check(t, err, nil)
	token := must[string](t)(first.CreateRefresh(ctx, grant.ID, ""))
	var wait sync.WaitGroup
	var won atomic.Int32
	for i := range 20 {
		wait.Go(func() {
			if _, _, err := []*Store{first, second}[i%2].Renew(ctx, token, "", time.Now().Add(hour), true); err == nil {
				won.Add(1)
			} else if !errors.Is(err, ErrNotFound) {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if won.Load() != 1 {
		t.Errorf("%d got a new token", won.Load())
	}
}

func TestCodeRedeemedOnceByTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, other := openAt(t, path), openAt(t, path)
	seed(t, s)
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	var wait sync.WaitGroup
	results := make(chan error, 20)
	for i := range cap(results) {
		wait.Go(func() {
			_, _, _, err := []*Store{s, other}[i%2].Redeem(t.Context(), code)
			results <- err
		})
	}
	wait.Wait()
	close(results)
	redeemed := 0
	for err := range results {
		if err == nil {
			redeemed++
		} else if !errors.Is(err, ErrUsed) && !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
	}
	if redeemed > 1 {
		t.Errorf("redeemed %d times", redeemed)
	}
}

func TestRequestBelongsToItsBrowser(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	request := must[string](t)(s.CreateRequest(ctx, "attacker", "data"))
	_, _, err := s.Request(ctx, browser, request)
	check(t, err, ErrNotFound)
	id := must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	check(t, s.Continue(ctx, browser, request, "", Session{ID: id, Person: "1", Created: now()}, "notes", nil, hour), ErrNotFound)
}

func TestCeremony(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	id := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Purpose: "sign-in"}))
	_, err := s.TakeCeremony(ctx, "other", id)
	check(t, err, ErrNotFound)
	must[Ceremony](t)(s.TakeCeremony(ctx, browser, id))
	_, err = s.TakeCeremony(ctx, browser, id)
	check(t, err, ErrNotFound)
}

func TestPurgeKeepsWhatIsLive(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "old", false, "", -hour))
	must[string](t)(s.CreateSession(ctx, browser, "1", []byte("a"), "live", false, "", hour))
	check(t, s.Purge(ctx), nil)
	if got := must[[]Session](t)(s.Sessions(ctx)); len(got) != 1 || got[0].Agent != "live" {
		t.Errorf("got %+v", got)
	}
}

// While another process writes, during a swap, people must still be able to open pages.
func TestReadsDontWaitForWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, other, ctx := openAt(t, path), openAt(t, path), t.Context()
	seed(t, s)
	addPasskeys(t, s, "1", "a")
	waiting := make(chan error, 1)
	check(t, other.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys"); err != nil {
			return err
		}
		go func() { waiting <- s.Block(ctx, "2") }() // now this process's writer waits too
		time.Sleep(50 * time.Millisecond)
		soon, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if got, err := s.Passkeys(soon, "1"); err != nil || len(got) != 1 {
			t.Errorf("got %v, %v", got, err)
		}
		if _, err := s.StateNow(soon); err != nil {
			t.Errorf("the state: %v", err)
		}
		sooner, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if _, err := s.State(sooner); err == nil {
			t.Error("a copy didn't wait for the change under way")
		}
		return nil
	}), nil)
	check(t, <-waiting, nil)
}

// A block lifted before the replica hears of it must still end what the account had there, even if the replica never
// reported it.
func TestShortBlockReachesTheReplica(t *testing.T) {
	home, replica, ctx := openSeeded(t), openSeeded(t), t.Context()
	addPasskeys(t, home, "1", "a")
	addPasskeys(t, home, "2", "b")
	issued := now()
	check(t, replica.Apply(ctx, must[State](t)(home.State(ctx)), issued), nil)
	must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	kept := must[string](t)(replica.CreateSession(ctx, browser, "2", []byte("b"), "", false, "", hour))
	secret := testkit.Accounts()[2].Secrets[0].Hash
	token := must[string](t)(replica.CreateMachineToken(ctx, "3", secret, "notes", hour))
	// The replica's clock is ahead.
	_, err := replica.db.ExecContext(ctx, "UPDATE sessions SET created = created + 90000")
	check(t, err, nil)
	for _, id := range []string{"1", "3"} {
		check(t, home.Block(ctx, id), nil)
		check(t, home.Unblock(ctx, id, signed("unblock "+id)), nil)
	}
	time.Sleep(2 * time.Millisecond)
	state := must[State](t)(home.State(ctx))
	check(t, replica.Apply(ctx, state, issued+1), nil)
	if left := must[[]Session](t)(replica.Sessions(ctx)); len(left) != 1 || left[0].ID != kept {
		t.Errorf("got %+v, want only the other person's session", left)
	}
	if _, _, err := replica.MachineToken(ctx, token, "notes"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the machine's token: %v", err)
	}
	// What they start afterwards stays, also when the replica's clock is behind.
	must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	_, err = replica.db.ExecContext(ctx, "UPDATE sessions SET created = created - 90000")
	check(t, err, nil)
	check(t, replica.Apply(ctx, state, issued+2), nil)
	if left := must[[]Session](t)(replica.Sessions(ctx)); len(left) != 2 {
		t.Errorf("got %+v, want the new session too", left)
	}
	if got := must[State](t)(replica.State(ctx)); got.Hash() != state.Hash() {
		t.Error("the replica's hash differs after applying")
	}
}

// The same passkey, removed and added again between two copies, is a new one there too.
func TestPasskeyAddedAgain(t *testing.T) {
	home, replica, ctx := openSeeded(t), openSeeded(t), t.Context()
	addPasskeys(t, home, "1", "a")
	issued := now()
	check(t, replica.Apply(ctx, must[State](t)(home.State(ctx)), issued), nil)
	must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	_, err := home.db.ExecContext(ctx, "UPDATE passkeys SET created = created + 1")
	check(t, err, nil)
	state := must[State](t)(home.State(ctx))
	check(t, replica.Apply(ctx, state, issued+1), nil)
	if got := must[State](t)(replica.State(ctx)); got.Hash() != state.Hash() {
		t.Error("the replica never holds the same")
	}
	if left := must[[]Session](t)(replica.Sessions(ctx)); len(left) != 0 {
		t.Errorf("the removed passkey's session is still there: %+v", left)
	}
}

func TestReplication(t *testing.T) {
	home, replica, ctx := openSeeded(t), openSeeded(t), t.Context()
	addPasskeys(t, home, "1", "a", "b", "c")
	addPasskeys(t, home, "2", "d")
	issued := now()
	first := must[State](t)(home.State(ctx))
	check(t, replica.Apply(ctx, first, issued), nil)
	check(t, replica.Apply(ctx, first, issued), ErrStale)
	if got := must[State](t)(replica.State(ctx)); got.Hash() != first.Hash() {
		t.Error("the replica's hash differs after applying")
	}

	kept := must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	ended := must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("a"), "", false, "", hour))
	must[string](t)(replica.CreateSession(ctx, browser, "1", []byte("b"), "", false, "", hour))
	must[string](t)(replica.CreateSession(ctx, browser, "2", []byte("d"), "", false, "", hour))
	late := must[State](t)(home.State(ctx))
	check(t, home.Delivered(ctx, late, issued, late.Hash(), must[[]Session](t)(replica.Sessions(ctx))), nil)

	check(t, home.EndOnReplica(ctx, ended), nil)
	check(t, home.RemovePasskey(ctx, "1", []byte("b")), nil)
	check(t, home.Block(ctx, "2"), nil)
	if got := must[[]Session](t)(home.ReplicaSessions(ctx)); len(got) != 2 {
		t.Errorf("an ended session is still listed: %+v", got)
	}
	check(t, replica.Apply(ctx, must[State](t)(home.State(ctx)), issued+1), nil)
	check(t, replica.Apply(ctx, first, issued), ErrStale)
	left := must[[]Session](t)(replica.Sessions(ctx))
	if len(left) != 1 || left[0].ID != kept {
		t.Errorf("got %+v, want only the kept session", left)
	}
	// An answer to an older state, from another process, arrives now. It must not withdraw the request.
	check(t, home.Delivered(ctx, late, issued-1, late.Hash(), nil), nil)
	asked := must[State](t)(home.State(ctx))
	if len(asked.Ended) != 1 || len(must[[]Session](t)(home.ReplicaSessions(ctx))) == 0 {
		t.Errorf("a late answer changed what was asked: %+v", asked.Ended)
	}
	check(t, home.Delivered(ctx, asked, issued+1, asked.Hash(), left), nil)
	if got := must[State](t)(home.State(ctx)); len(got.Ended) != 0 {
		t.Errorf("still asking to end %v", got.Ended)
	}
}

// Whoever blocks someone must not be told that the replica knows when it doesn't.
func TestInStep(t *testing.T) {
	home, replica, ctx := openSeeded(t), openSeeded(t), t.Context()
	addPasskeys(t, home, "1", "a", "d")
	addPasskeys(t, home, "2", "b")
	issued := now() + 1
	send := func() State {
		t.Helper()
		state := must[State](t)(home.State(ctx))
		check(t, replica.Apply(ctx, state, issued), nil)
		check(t, home.Delivered(ctx, state, issued, must[State](t)(replica.State(ctx)).Hash(), nil), nil)
		issued++
		return state
	}
	if must[bool](t)(home.InStep(ctx)) {
		t.Error("in step before any copy")
	}
	time.Sleep(2 * time.Millisecond)
	before := send()
	if !must[bool](t)(home.InStep(ctx)) {
		t.Error("not in step after a copy")
	}
	time.Sleep(5 * time.Millisecond)
	addPasskeys(t, home, "1", "c")
	check(t, home.RemovePasskey(ctx, "1", []byte("c")), nil)
	if must[State](t)(home.State(ctx)).Hash() != before.Hash() || must[bool](t)(home.InStep(ctx)) {
		t.Error("in step though the replica may have the removed passkey")
	}
	issued = now() + 90_000 // this server's clock is ahead for one copy
	send()
	check(t, home.Block(ctx, "2"), nil)
	if must[bool](t)(home.InStep(ctx)) {
		t.Error("in step without the block")
	}
	send()
	if !must[bool](t)(home.InStep(ctx)) {
		t.Error("not in step with the block")
	}
	check(t, home.EndOnReplica(ctx, "one"), nil)
	if must[bool](t)(home.InStep(ctx)) {
		t.Error("in step before a session ended there")
	}

	// A portal restored from before the block has nothing to say of it.
	check(t, replica.Apply(ctx, before, issued), nil)
	if got := must[State](t)(replica.State(ctx)); got.Hash() != before.Hash() {
		t.Error("the replica never gets in step with a restored portal")
	}
}

// A replica that says one person's session began with another's passkey learns nothing, and shows nobody its name.
func TestPasskeyNamesStayWithTheirPerson(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	names := must[map[string]map[string]string](t)(s.PasskeyNames(ctx))
	if _, own := names["1"][PasskeyHash([]byte("a"))]; !own || len(names) != 1 {
		t.Errorf("got %v", names)
	}
}

// A flood of what anyone can send is turned away, and doesn't hold up what needs a session.
func TestFloodIsTurnedAway(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	prompt := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{}))
	for range maxWaiting {
		for _, waiting := range []turns{s.requests, s.prompts, s.machines} {
			waiting <- struct{}{}
		}
	}
	_, err := s.CreateRequest(ctx, browser, "data")
	check(t, err, ErrBusy)
	_, err = s.Push(ctx, "notes", "data")
	check(t, err, ErrBusy)
	_, err = s.CreateCeremony(ctx, browser, Ceremony{})
	check(t, err, ErrBusy)
	_, err = s.CreateMachineToken(ctx, "3", "hash", "notes", hour)
	check(t, err, ErrBusy)
	_, err = s.TakeCeremony(ctx, browser, prompt)
	check(t, err, ErrBusy)
	must[Ceremony](t)(s.TakeCeremony(ctx, browser, must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Person: "1"}))))
	check(t, s.Block(ctx, "1"), nil)
	<-s.requests
	must[string](t)(s.CreateRequest(ctx, browser, "data"))
	must[string](t)(s.CreateRequest(ctx, browser, "a turn is given back"))
}

// The signing machine's clock may be ahead by what a line's check allows. Order must hold then too.
func TestLinesFromAClockAheadKeepTheirOrder(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	older, newer := Line{"older", now() + 2000}, Line{"newer", now() + 4000}
	check(t, s.SetAccount(ctx, testkit.Accounts()[1], newer), nil)
	check(t, s.SetAccount(ctx, testkit.Accounts()[1], older), ErrUsed)
	check(t, s.CheckLine(ctx, "2", older), ErrUsed)
	check(t, s.CheckLine(ctx, "2", Line{"next", newer.Created + 1000}), nil)
}

func TestSessionsSayWhenTheyWereUsed(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	id, code := signIn(t, s, "1", "a")
	session := func() Session {
		t.Helper()
		all := must[[]Session](t)(s.Sessions(ctx))
		if len(all) != 1 {
			t.Fatalf("got %+v", all)
		}
		return all[0]
	}
	if got := session(); got.Passkey != PasskeyHash([]byte("a")) || got.Used < got.Created {
		t.Errorf("a new session: %+v", got)
	}
	// ago pretends that the session was last used that long ago.
	ago := func(past time.Duration) int64 {
		t.Helper()
		used := now() - past.Milliseconds()
		_, err := s.db.ExecContext(ctx, "UPDATE sessions SET created = ?1, used = ?1", used)
		check(t, err, nil)
		return used
	}
	_, _, grant, err := s.Redeem(ctx, code)
	check(t, err, nil)
	refresh := must[string](t)(s.CreateRefresh(ctx, grant.ID, ""))
	before := ago(hour)
	_, _, err = s.Renew(ctx, refresh, "", time.Now().Add(hour), true)
	check(t, err, nil)
	if session().Used <= before {
		t.Error("a renewal isn't noted")
	}
	before = ago(hour)
	request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
	check(t, s.Continue(ctx, browser, request, "", Session{ID: id, Person: "1", Created: now()}, "notes", nil, hour), nil)
	if session().Used <= before {
		t.Error("opening an app isn't noted")
	}
	before = ago(usedEvery / 2)
	check(t, s.Use(ctx, session()), nil)
	if session().Used != before {
		t.Error("each use is written down")
	}
	before = ago(usedEvery)
	check(t, s.Use(ctx, session()), nil)
	if session().Used <= before {
		t.Error("use isn't written down")
	}
	// The version before this one leaves the column out.
	_, err = s.db.ExecContext(ctx, "UPDATE sessions SET used = 0")
	check(t, err, nil)
	if got := session(); got.Used != got.Created {
		t.Errorf("an older version's session: %+v", got)
	}
}

func TestPushedRequestExpires(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	name := must[string](t)(s.Push(ctx, "notes", "scope=openid"))
	if _, data, err := s.Pushed(ctx, name, "notes"); err != nil || data != "scope=openid" {
		t.Errorf("got %q, %v", data, err)
	}
	if _, _, err := s.Pushed(ctx, name, "mail"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another app's: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE pushed SET opens = ?", now()-1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Pushed(ctx, name, "notes"); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired: %v", err)
	}
}

// A proof is forgotten once its age refuses it, and never before.
func TestProofsAreForgotten(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	check(t, s.UseProof(ctx, "live", time.Now().Add(time.Minute)), nil)
	check(t, s.UseProof(ctx, "old", time.Now().Add(-time.Second)), nil)
	check(t, s.UseProof(ctx, "old", time.Now()), ErrUsed)
	check(t, s.Purge(ctx), nil)
	check(t, s.UseProof(ctx, "live", time.Now().Add(time.Minute)), ErrUsed)
	check(t, s.UseProof(ctx, "old", time.Now()), nil)
	var plain int
	check(t, s.read.QueryRowContext(ctx, "SELECT count(*) FROM proofs WHERE id IN ('live', 'old')").Scan(&plain), nil)
	if plain != 0 {
		t.Error("stored as it is")
	}
}

// Codes, access tokens and refresh tokens end by themselves, and nobody can guess one.
func TestTokensExpire(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	var expires int64
	check(t, s.read.QueryRowContext(ctx, "SELECT code_expires FROM requests").Scan(&expires), nil)
	if left := time.Until(time.UnixMilli(expires)); left > time.Minute || left < 50*time.Second {
		t.Errorf("a code lasts %v", left)
	}
	_, _, grant, err := s.Redeem(ctx, code)
	check(t, err, nil)
	_, err = s.ByToken(ctx, must[string](t)(s.CreateToken(ctx, grant.ID, "", time.Now().Add(-time.Millisecond))))
	check(t, err, ErrNotFound)

	refresh := must[string](t)(s.CreateRefresh(ctx, grant.ID, ""))
	live := must[string](t)(s.CreateToken(ctx, grant.ID, "", time.Now().Add(hour)))
	must[*Grant](t)(s.ByRefresh(ctx, refresh))
	_, err = s.db.ExecContext(ctx, "UPDATE grants SET expires = ?", now()-1)
	check(t, err, nil)
	_, err = s.ByRefresh(ctx, refresh)
	check(t, err, ErrNotFound)
	_, err = s.ByToken(ctx, live)
	check(t, err, ErrNotFound)

	_, late := signIn(t, s, "1", "a")
	_, err = s.db.ExecContext(ctx, "UPDATE requests SET code_expires = ?", now()-1)
	check(t, err, nil)
	_, _, _, err = s.Redeem(ctx, late)
	check(t, err, ErrNotFound)

	seen := map[string]bool{}
	for range 1000 {
		token := NewToken()
		if len(token) != 52 || strings.Trim(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" || seen[token] { // 5 bits each
			t.Fatalf("got %q", token)
		}
		seen[token] = true
	}
}
