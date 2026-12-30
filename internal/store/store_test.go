package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/hybrid"
	"github.com/justin13888/symbolon/internal/testkit"
)

const browser, hour = "browser", time.Hour

func open(t *testing.T) *Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "test.db"))
}

// seed saves testkit's accounts.
func seed(t *testing.T, s *Store) {
	t.Helper()
	check(t, s.Learn(t.Context(), testkit.Seed(t), nil), nil)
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
	check(t, s.Trust(t.Context(), testkit.LineKey().Public(), testkit.RPID), nil)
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

// addPasskey is what gives someone a passkey.
func addPasskey(person, id string) facts.Line {
	p := testkit.FakePasskey(person, id)
	return facts.Line{Purpose: facts.AddPasskey, Who: person, Passkey: &p}
}

// enter signs a line and enters it.
func enter(t *testing.T, s *Store, l facts.Line) facts.Line {
	t.Helper()
	l = testkit.Sign(t, l)
	_, err := s.Enter(t.Context(), l)
	check(t, err, nil)
	return l
}

func addPasskeys(t *testing.T, s *Store, person string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		enter(t, s, addPasskey(person, id))
	}
}

// signIn returns a session, the grant it got for an app, and the app's code.
func signIn(t *testing.T, s *Store, person, passkey string) (session, code string) {
	t.Helper()
	ctx := t.Context()
	id := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: person, Passkey: []byte(passkey), Agent: "agent", Length: hour})).ID
	request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
	live := Session{ID: id, Person: person, Created: now()}
	check(t, s.Continue(ctx, browser, request, "", live, "notes", []string{"openid"}, hour), nil)
	check(t, s.SaveCode(ctx, request, "code-"+id), nil)
	return id, "code-" + id
}

// tables returns the hash of the accounts, passkeys and blocks.
func tables(t *testing.T, s *Store) string {
	t.Helper()
	held, err := loadTables(t.Context(), s.read)
	check(t, err, nil)
	return held.hash()
}

func TestLastTwoPasskeysStay(t *testing.T) {
	s := openSeeded(t)
	addPasskeys(t, s, "1", "a", "b", "c")
	addPasskeys(t, s, "2", "d")
	check(t, s.RemovePasskey(t.Context(), "1", []byte("d")), ErrNotFound)
	check(t, s.RemovePasskey(t.Context(), "1", []byte("a")), nil)
	check(t, s.RemovePasskey(t.Context(), "1", []byte("b")), ErrTooFew)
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
	other := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "2", Passkey: []byte("b"), Length: hour})).ID
	first := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})).ID
	for range maxSessions {
		must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour}))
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
		"starting over": func(_ context.Context, s *Store, _ string) error {
			l := addPasskey("1", "new")
			l.Purpose = facts.StartOver
			enter(t, s, l)
			return nil
		},
		"removing the account": func(_ context.Context, s *Store, _ string) error {
			enter(t, s, facts.Line{Purpose: facts.RemoveAccount, Who: "1"})
			return nil
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			s, ctx := openSeeded(t), t.Context()
			addPasskeys(t, s, "1", "a", "b", "c")
			session, code := signIn(t, s, "1", "a")
			_, _, grant, err := s.Redeem(ctx, code, "notes")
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
	machine := must[string](t)(s.CreateMachineToken(ctx, MachineAccess{Account: "3", Credential: testkit.Accounts()[2].Secrets[0].Hash, App: "notes"}, hour, 100))
	_, err := s.MachineToken(ctx, machine, "notes", "auth.example.com")
	check(t, err, nil)
	request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
	prompt := must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Person: "1"}))
	before := tables(t, s)

	must[int64](t)(s.EndEverything(ctx))
	_, _, _, err = s.Redeem(ctx, code, "notes")
	check(t, err, ErrNotFound)
	_, err = s.MachineToken(ctx, machine, "notes", "auth.example.com")
	check(t, err, ErrNotFound)
	_, _, err = s.Request(ctx, browser, request)
	check(t, err, ErrNotFound)
	_, err = s.TakeCeremony(ctx, browser, prompt)
	check(t, err, ErrNotFound)
	if tables(t, s) != before {
		t.Error("the accounts or passkeys changed")
	}
}

func TestCodeReplayEndsTheGrant(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code, "notes")
	check(t, err, nil)
	refresh := must[string](t)(s.CreateRefresh(ctx, grant.ID, ""))
	_, _, _, err = s.Redeem(ctx, code, "mail")
	check(t, err, ErrNotFound)
	must[*Grant](t)(s.ByRefresh(ctx, refresh))
	_, _, _, err = s.Redeem(ctx, code, "notes")
	check(t, err, ErrUsed)
	_, err = s.ByRefresh(ctx, refresh)
	check(t, err, ErrNotFound)
}

// 0.6 puts a byte in front of the hash of a refresh token that needs a key, during a swap too.
func TestRefreshTokenOf06(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code, "notes")
	check(t, err, nil)
	// as fails unless the token is stored in that many bytes, and found with its key.
	as := func(length int, token string) {
		t.Helper()
		var is int
		check(t, s.read.QueryRowContext(ctx, "SELECT length(refresh) FROM grants").Scan(&is), nil)
		if got := must[*Grant](t)(s.ByRefresh(ctx, token)); is != length || got.Key != "key" {
			t.Errorf("%d bytes, with the key %q", is, got.Key)
		}
	}
	token := must[string](t)(s.CreateRefresh(ctx, grant.ID, "key"))
	as(32, token)
	run(t, s.db, "UPDATE grants SET refresh = CAST(x'01' || refresh AS BLOB)")
	as(33, token)
	_, kept, err := s.Renew(ctx, token, "key", time.Now().Add(hour), false)
	check(t, err, nil)
	if as(33, token); kept != "" {
		t.Error("it was replaced")
	}

	// It's replaced by one in the present form, and the used one still raises the alarm.
	_, next, err := s.Renew(ctx, token, "key", time.Now().Add(hour), true)
	check(t, err, nil)
	as(32, next)
	_, err = s.ByRefresh(ctx, token)
	check(t, err, ErrNotFound)
	must[*Grant](t)(s.EndReused(ctx, token, grant.App))
	_, err = s.ByRefresh(ctx, next)
	check(t, err, ErrNotFound)
}

// The ID inside an access token is what a copy of the database would need.
func TestTokenIDIsHashed(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, code := signIn(t, s, "1", "a")
	_, _, grant, err := s.Redeem(ctx, code, "notes")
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
	_, _, grant, err := first.Redeem(ctx, code, "notes")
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
			_, _, _, err := []*Store{s, other}[i%2].Redeem(t.Context(), code, "notes")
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

// However often a session opens an app, only so many of its grants for that app stay. Those that the app has no token of never end one that it
// has, and nothing else gives way to either.
func TestOldestGrantMakesRoom(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, other := signIn(t, s, "1", "a")
	id, _ := signIn(t, s, "1", "a") // which opens the app for openid
	open := func(app, scope string) (code string) {
		t.Helper()
		request := must[string](t)(s.CreateRequest(ctx, browser, "data"))
		check(t, s.Continue(ctx, browser, request, "", Session{ID: id, Person: "1", Created: 1}, app, []string{scope}, 1<<62), nil) // all began at once
		check(t, s.SaveCode(ctx, request, request), nil)
		return request
	}
	exchange := func(scope string) (grant, access string) {
		t.Helper()
		_, _, g, err := s.Redeem(ctx, open("notes", scope), "notes")
		check(t, err, nil)
		return g.ID, must[string](t)(s.CreateToken(ctx, g.ID, "", time.Now().Add(hour)))
	}
	covers := func(want bool, scopes ...string) {
		t.Helper()
		if all, opened, err := s.Granted(ctx, id, "notes", scopes); err != nil || all != want || !opened {
			t.Errorf("%q: got %v, %v, %v", scopes, all, opened, err)
		}
	}
	phone := open("phone", "openid")
	used, _ := exchange("profile")
	refresh := must[string](t)(s.CreateRefresh(ctx, used, ""))
	_, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE "grant" = ?`, used) // as once it has expired
	check(t, err, nil)
	brief, access := exchange("groups") // has no refresh token

	waiting := open("notes", "email")
	for range maxGrants - 2 {
		open("notes", "offline_access")
	}
	covers(true, "openid", "email", "profile", "groups", "offline_access")
	covers(false, "offline") // which is only part of one
	covers(false, "email", "offline_access email")
	open("notes", "offline_access")
	covers(false, "openid")
	covers(true, "email")
	open("notes", "offline_access")
	covers(false, "email")
	_, _, _, err = s.Redeem(ctx, waiting, "notes")
	check(t, err, ErrNotFound)
	for range maxGrants {
		open("notes", "offline_access")
	}
	covers(true, "profile", "groups")
	must[*Access](t)(s.ByToken(ctx, access))
	must[*Grant](t)(s.ByRefresh(ctx, refresh))

	// Once its only token has expired, it's one of the others.
	_, err = s.db.ExecContext(ctx, `UPDATE tokens SET expires = ? WHERE "grant" = ?`, now(), brief)
	check(t, err, nil)
	open("notes", "offline_access")
	covers(false, "groups")

	for range maxGrants {
		must[*Grant](t)(s.ByRefresh(ctx, refresh))
		exchange("offline_access")
	}
	last := open("notes", "offline_access")
	covers(false, "profile")
	_, err = s.ByRefresh(ctx, refresh)
	check(t, err, ErrNotFound)

	for code, app := range map[string]string{phone: "phone", last: "notes", other: "notes"} {
		_, _, _, err := s.Redeem(ctx, code, app)
		check(t, err, nil)
	}
	var held int
	check(t, s.read.QueryRowContext(ctx, "SELECT count(*) FROM grants WHERE session = ? AND app = 'notes'", id).Scan(&held), nil)
	if held != 2*maxGrants {
		t.Errorf("%d grants", held)
	}
	_, err = s.db.ExecContext(ctx, "UPDATE grants SET expires = ?", now())
	check(t, err, nil)
	covers(false, "offline_access") // but it did open the app
	// Both apps still hear when the session ends.
	check(t, s.EndSession(ctx, "1", id), nil)
	for _, app := range []string{"notes", "phone"} {
		if l := must[*Logout](t)(s.DueLogout(ctx, app)); l == nil || l.Session != id {
			t.Errorf("%s is told %+v", app, l)
		}
	}
}

func TestRequestBelongsToItsBrowser(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	request := must[string](t)(s.CreateRequest(ctx, "attacker", "data"))
	_, _, err := s.Request(ctx, browser, request)
	check(t, err, ErrNotFound)
	id := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Length: hour})).ID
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

	id = must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Purpose: "sign-in"}))
	_, err = s.db.ExecContext(ctx, "UPDATE ceremonies SET expires = expires - ?", ceremonyLifetime.Milliseconds())
	check(t, err, nil)
	_, err = s.TakeCeremony(ctx, browser, id)
	check(t, err, ErrNotFound) // 5 minutes later
}

func TestPurgeKeepsWhatIsLive(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Agent: "old", Length: -hour}))
	must[Session](t)(s.CreateSession(ctx, SignIn{Browser: browser, Person: "1", Passkey: []byte("a"), Agent: "live", Length: hour}))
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
		if _, _, _, err := s.Facts(soon); err != nil {
			t.Errorf("the facts: %v", err)
		}
		return nil
	}), nil)
	check(t, <-waiting, nil)
}

// A server that says one person's session began with another's passkey learns nothing, and shows nobody its name.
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
	_, err = s.CreateMachineToken(ctx, MachineAccess{Account: "3", Credential: "hash", App: "notes"}, hour, 100)
	check(t, err, ErrBusy)
	_, err = s.TakeCeremony(ctx, browser, prompt)
	check(t, err, ErrBusy)
	must[Ceremony](t)(s.TakeCeremony(ctx, browser, must[string](t)(s.CreateCeremony(ctx, browser, Ceremony{Person: "1"}))))
	check(t, s.Block(ctx, "1"), nil)
	<-s.requests
	must[string](t)(s.CreateRequest(ctx, browser, "data"))
	must[string](t)(s.CreateRequest(ctx, browser, "a turn is given back"))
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
	_, _, grant, err := s.Redeem(ctx, code, "notes")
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
	// One that began before 0.4 may have none.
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

// What a machine signed counts for one token, also if two ask with it at once, and isn't used up by a request that gets none.
func TestMachineProofsCountOnce(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	first, second := errors.New("the first was used"), errors.New("the second was used")
	ask := func(most int, one, two string) error {
		_, err := s.CreateMachineToken(ctx, MachineAccess{Account: "3", Credential: "key", App: "notes", Key: "print", Proofs: []Proof{
			{one, time.Now().Add(hour), first}, {two, time.Now().Add(hour), second},
		}}, hour, most)
		return err
	}
	check(t, ask(0, "a", "b"), ErrTokens)
	given := make(chan error, 2)
	for range cap(given) {
		go func() { given <- ask(100, "a", "b") }()
	}
	if one, two := <-given, <-given; errors.Join(one, two) == nil || one != nil && two != nil || !errors.Is(errors.Join(one, two), first) {
		t.Errorf("got %v and %v", one, two)
	}
	check(t, ask(100, "c", "b"), second)
	check(t, ask(100, "c", "d"), nil)
	check(t, s.Block(ctx, "3"), nil)
	check(t, ask(100, "e", "f"), ErrBlocked)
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
	_, _, grant, err := s.Redeem(ctx, code, "notes")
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
	_, _, _, err = s.Redeem(ctx, late, "notes")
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

// released returns the first steps of a database as 0.6 and older versions made them. Those of 0.6 are all seven.
func released(t *testing.T, steps int) string {
	t.Helper()
	pinned := []string{
		"bcd63fa8949dd39806203fbfb2edb23f6615bc3339750f2e6e3cb399e3c0ac2a",
		"96cc1447ef201884757d85a7ee135332b349ec215395138fa99340a2bb80db58",
		"4d8c81b556bb17118937f432d045f591c580027f714e29b84ae57155e4352087",
		"12cdb41875e39ec5358119bb5262712b75bd60592372e3fdc8175a1b9fd9ae60",
		"2ebcaa087ad0bed2752c907eb4cde081cc0c9626819919361e9824455146da15",
		"768fdc471601489165ba658625b89f8a6bbedb79e13691d545021d7142f16c25",
		"766ccc6321b9071b0cf6e87f757aa7c04a8475a382cf64e597c9fb5da4cc5854",
	}
	files := must[[]string](t)(filepath.Glob("testdata/0.6/*.sql"))
	if len(files) != len(pinned) {
		t.Fatalf("there are %d released steps", len(files))
	}
	var all []string
	for i, file := range files[:steps] {
		text := string(must[[]byte](t)(os.ReadFile(file)))
		if hashed(text) != pinned[i] {
			t.Fatalf("%s isn't what was released", file)
		}
		all = append(all, text)
	}
	return strings.Join(append(all, fmt.Sprintf("PRAGMA user_version = %d", steps)), ";")
}

// hashed names a text, as sha256sum does.
func hashed(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Two databases with the same number must be the same. Add a line for a new step, and never change one.
func TestStepsAreUnchanged(t *testing.T) {
	pinned := []string{
		"86a545750097590b8febae03b68b830b1e6cb3558adde810a977c8ec06a84566",
		"091143e08a85e6614040d19a5bf25060df91a35e472a107033d852727f04a0ba",
		"92978e61ff648c98aafc9709451a287668c5b26262a2a9e11f8a3410cb700b96",
		"42ed64897078b1fabb48f40fd6174509666534327b71367be653b3ad24e6a1ad",
		"43ec3b45dd0199a0253137776ff3a010cd1bc8636e795424034b62feb5f4c332",
		"0f0ab1662fbe0ec719be142efcbdc19a44949b7d2720133393aabaa4546f4f40",
		"a28b06298885ef5675518eeb9ff20d08b4cf547c123d744d71e0812e26280a1b",
		"d495afe97fc1f515a578ce1ab914c4c9129f53f3dd2320dd814fc4410349e064",
		"f2c9409c802b1275958fcf1740c83ef7a81eced8a2d18aeeda1605cf0b638627",
		"8e60c08b1ed1fafbd54e8a46b7d3409037f5d56f2cd011b73cebd258efa127c4",
	}
	if len(pinned) != len(migrations) || releases[len(releases)-1].steps != latest {
		t.Fatalf("%d steps, of which %d are pinned, and %d are in releases", len(migrations), len(pinned), releases[len(releases)-1].steps)
	}
	for i, step := range migrations {
		if hashed(step) != pinned[i] {
			t.Errorf("step %d has changed", oldest+i)
		}
	}
}

// A new database is the one that the released steps make, down to the order of columns, so that 0.6 can use it too.
func TestNewDatabaseIsThatOf06(t *testing.T) {
	made := func(change string) []string {
		t.Helper()
		db := must[*sql.DB](t)(connect(filepath.Join(t.TempDir(), "test.db"), "rwc"))
		defer db.Close() //nolint:errcheck // a test
		run(t, db, change)
		all := must[[]string](t)(query(t.Context(), db, scanText, "SELECT type || ' ' || name || ' ' || tbl_name || ' ' || coalesce(sql, '') FROM sqlite_schema ORDER BY name"))
		for i := range all { // SQLite keeps each statement as it was written
			all[i] = strings.Join(strings.Fields(regexp.MustCompile("--.*").ReplaceAllString(all[i], "")), "")
		}
		for _, table := range must[[]string](t)(query(t.Context(), db, scanText, "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")) {
			var rows int
			check(t, db.QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&rows), nil)
			all = append(all, fmt.Sprint(table, rows))
		}
		return all
	}
	is, was := made(migrations[0]), made(released(t, oldest))
	if len(is) < 40 || !slices.Equal(is, was) {
		t.Errorf("a new database lacks %q, and has %q", without(was, is), without(is, was))
	}
}

// from06 makes a database as 0.6 leaves it, with ben in it, and returns the connection of a server that still runs.
func from06(t *testing.T, path string) *sql.DB {
	t.Helper()
	db := must[*sql.DB](t)(connect(path, "rwc", "journal_mode(WAL)", "wal_autocheckpoint(0)"))
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	run(t, db, released(t, oldest)+"; INSERT INTO passkeys (id, person, name, credential, created) VALUES (x'01', 'ben', '', '{}', 1)")
	return db
}

// run changes a database by hand.
func run(t *testing.T, db *sql.DB, change string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), change); err != nil {
		t.Fatal(err)
	}
}

// stepsOf returns how many steps a database has had. It fails unless that's sound, and ben is in it.
func stepsOf(t *testing.T, path string) (steps int) {
	t.Helper()
	db := must[*sql.DB](t)(connect(path, "ro"))
	defer db.Close() //nolint:errcheck // a test
	var state string
	var bens int
	check(t, db.QueryRowContext(t.Context(), "SELECT user_version, (SELECT group_concat(integrity_check) FROM pragma_integrity_check), (SELECT count(*) FROM passkeys WHERE person = 'ben') FROM pragma_user_version").Scan(&steps, &state, &bens), nil)
	if state != "ok" || bens != 1 {
		t.Fatalf("the database is %s, with ben %d times", state, bens)
	}
	return steps
}

func TestWrongDatabaseIsLeftAlone(t *testing.T) {
	all := strings.Join(migrations, ";")
	for name, c := range map[string]struct {
		make string
		want error
	}{
		"another program's":          {"CREATE TABLE notes (id); PRAGMA user_version = 99", ErrForeign},
		"another's without a number": {"CREATE TABLE notes (id)", ErrForeign},
		"nothing but a number":       {"PRAGMA user_version = 9", ErrForeign},
		"a negative number":          {all + "; PRAGMA user_version = -1", ErrForeign},
		"one with a column missing":  {all + "; ALTER TABLE peers DROP COLUMN reads; PRAGMA user_version = 9", ErrForeign},
		"one from 0.2":               {released(t, 1), ErrTooOld},
		"one from 0.3":               {released(t, 2), ErrTooOld},
		"one between 0.3 and 0.4":    {released(t, 3), ErrTooOld},
		"another between them":       {released(t, 4), ErrTooOld},
		"one from 0.4":               {released(t, 5), ErrTooOld},
		"one from 0.5":               {released(t, 6), ErrTooOld},
		"one from 0.5 in use":        {"PRAGMA journal_mode = WAL; " + released(t, 6), ErrTooOld},
		"another's with a 5":         {"CREATE TABLE notes (id); CREATE TABLE meta (key, value); PRAGMA user_version = 5", ErrForeign},
		"one marked by a later one":  {all + "; PRAGMA user_version = 99; INSERT INTO meta VALUES ('oldest', '17')", ErrTooNew},
		"one marked, a column gone":  {all + "; ALTER TABLE peers DROP COLUMN reads; PRAGMA user_version = 99; INSERT INTO meta VALUES ('oldest', '17')", ErrTooNew},
		"one marked, a table gone":   {all + "; DROP TABLE later; PRAGMA user_version = 99; INSERT INTO meta VALUES ('oldest', '17')", ErrTooNew},
		"another's with a meta":      {"CREATE TABLE meta (key, value); PRAGMA user_version = 99", ErrForeign},
		"another's with another":     {"CREATE TABLE meta (id); PRAGMA user_version = 99", ErrForeign},
		"a later one's":              {all + "; CREATE TABLE more (id); PRAGMA user_version = 99; INSERT INTO meta VALUES ('oldest', '9')", nil},
		"no database":                {"", ErrForeign},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.db")
			if c.make == "" {
				check(t, os.WriteFile(path, []byte(strings.Repeat("a letter to someone. ", 100)), 0o600), nil)
			} else {
				db := must[*sql.DB](t)(connect(path, "rwc"))
				run(t, db, c.make)
				check(t, db.Close(), nil)
			}
			before := must[[]byte](t)(os.ReadFile(path))
			_, err := Try(t.Context(), path, testkit.LineKey().Public(), testkit.RPID, nil)
			check(t, err, c.want)
			for _, open := range []func(context.Context, string) (*Store, error){Open, OpenAsIs} {
				if !bytes.Equal(must[[]byte](t)(os.ReadFile(path)), before) {
					t.Fatal("it was changed")
				}
				s, err := open(t.Context(), path)
				check(t, err, c.want)
				if err == nil {
					check(t, s.Close(), nil)
					return
				}
			}
			if !bytes.Equal(must[[]byte](t)(os.ReadFile(path)), before) {
				t.Error("it was changed")
			}
			for _, one := range must[[]os.DirEntry](t)(os.ReadDir(filepath.Dir(path))) {
				info := must[os.FileInfo](t)(one.Info())
				// SQLite makes these to read a database that a server used, with no change in them.
				if name := one.Name(); name != "test.db" && name != "test.db-shm" && (name != "test.db-wal" || info.Size() > 0) {
					t.Errorf("%s of %d bytes is beside it", name, info.Size())
				}
			}
		})
	}
}

func TestOnlyTheServerUpgrades(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	_, err := OpenAsIs(t.Context(), path)
	check(t, err, os.ErrNotExist)
	from06(t, path)
	_, err = OpenAsIs(t.Context(), path)
	check(t, err, ErrUnmigrated)
	if steps := stepsOf(t, path); steps != 7 {
		t.Errorf("it has had %d steps", steps)
	}
}

func TestSnapshotBeforeAnUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	old := from06(t, path)
	for _, stale := range []string{Snapshot(path), Snapshot(path) + ".new"} { // of an earlier upgrade, and one that was killed
		check(t, os.WriteFile(stale, []byte("stale"), 0o644), nil)
	}
	openAt(t, path)
	run(t, old, "INSERT INTO blocks (person, created) VALUES ('eve', 1)") // by the old server, which still runs
	openAt(t, path)
	if info := must[os.FileInfo](t)(os.Stat(Snapshot(path))); info.Mode() != 0o600 {
		t.Errorf("the snapshot is %s", info.Mode())
	}
	if was, is := stepsOf(t, Snapshot(path)), stepsOf(t, path); was != 7 || is != latest {
		t.Errorf("the snapshot has had %d steps, and the database %d", was, is)
	}
	if _, err := os.Stat(Snapshot(path) + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an unfinished snapshot is left: %v", err)
	}
}

// TestUpgradingProcess is no test, but what the next ones start: a server that upgrades, on a disk that takes files of so many bytes.
func TestUpgradingProcess(t *testing.T) {
	path := os.Getenv("UPGRADE")
	if path == "" {
		t.Skip("it's for other tests")
	}
	if size, err := strconv.ParseUint(os.Getenv("ROOM"), 10, 64); err == nil {
		check(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: size, Max: size}), nil)
	}
	fmt.Println("STARTS")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("UPGRADED")
	_ = s.Close()
}

// upgrading returns that process, which isn't started yet.
func upgrading(t *testing.T, path, room string) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run", "^TestUpgradingProcess$")
	command.Env = append(os.Environ(), "UPGRADE="+path, "ROOM="+room, "GORACE=atexit_sleep_ms=0") // or the race detector waits for a second
	return command
}

// A disk may be full for the snapshot, or for the change itself: the old server goes on either way.
func TestFullDiskChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	old := from06(t, path)
	for i := range 20 { // makes the log longer than a snapshot, so that some disks have room for only that
		run(t, old, fmt.Sprintf("INSERT OR REPLACE INTO meta VALUES ('filler', zeroblob(%d))", 40_000+i))
	}
	without, with := 0, 0
	for room := 4 << 10; ; room += 48 << 10 {
		out, err := upgrading(t, path, strconv.Itoa(room)).CombinedOutput()
		if err == nil {
			break
		}
		if room > 4<<20 {
			t.Fatalf("it never finds room: %s", out)
		}
		if _, err := os.Stat(Snapshot(path)); err == nil {
			with++
		} else {
			without++
		}
		if _, err := os.Stat(Snapshot(path) + ".new"); err == nil {
			t.Error("half a snapshot is left")
		}
		if steps := stepsOf(t, path); steps != 7 {
			t.Fatalf("with room for %d bytes, it has had %d steps", room, steps)
		}
		run(t, old, fmt.Sprintf("INSERT INTO blocks (person, created) VALUES ('%d', 1)", room))
	}
	if without == 0 || with == 0 {
		t.Errorf("it failed %d times before the snapshot, and %d times after", without, with)
	}
	if was, is := stepsOf(t, Snapshot(path)), stepsOf(t, path); was != 7 || is != latest {
		t.Errorf("the snapshot has had %d steps, and the database %d", was, is)
	}
}

func TestKilledUpgradeChangesAllOrNothing(t *testing.T) {
	const rounds = 24
	seen := map[int]int{}
	var whole time.Duration
	for i := range rounds + 1 { // the first shows how long it takes
		path := filepath.Join(t.TempDir(), "test.db")
		old := from06(t, path)
		process := upgrading(t, path, "")
		out := bufio.NewReader(must[io.ReadCloser](t)(process.StdoutPipe()))
		check(t, process.Start(), nil)
		must[string](t)(out.ReadString('\n'))
		if i == 0 {
			began := time.Now()
			must[string](t)(out.ReadString('\n'))
			whole = time.Since(began)
		} else {
			time.Sleep(whole * time.Duration(i) / rounds)
		}
		_ = process.Process.Kill()
		_ = process.Wait()
		steps := stepsOf(t, path)
		if seen[steps]++; steps != 7 && steps != latest {
			t.Fatalf("it has had %d steps", steps)
		}
		if _, err := os.Stat(Snapshot(path)); err == nil && stepsOf(t, Snapshot(path)) != 7 || err != nil && steps != 7 {
			t.Fatalf("after %d steps, the snapshot is no good: %v", steps, err)
		}
		run(t, old, "INSERT INTO blocks (person, created) VALUES ('eve', 1)")
		openAt(t, path)
	}
	t.Logf("killed in %s, by steps: %v", whole, seen)
}

func TestTwoUpgradeAtOnce(t *testing.T) {
	for range 10 {
		path := filepath.Join(t.TempDir(), "test.db")
		old := from06(t, path)
		var both sync.WaitGroup
		for range 2 {
			both.Go(func() {
				if out, err := upgrading(t, path, "").CombinedOutput(); err != nil {
					t.Errorf("%v: %s", err, out)
				}
			})
		}
		for i := range 50 {
			run(t, old, fmt.Sprintf("INSERT INTO blocks (person, created) VALUES ('%d', 1)", i))
		}
		both.Wait()
		if was, is := stepsOf(t, Snapshot(path)), stepsOf(t, path); was != 7 || is != latest {
			t.Fatalf("the snapshot has had %d steps, and the database %d", was, is)
		}
	}
}

func TestTryChangesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	try := func(key facts.Key) *Trial {
		t.Helper()
		trial := must[*Trial](t)(Try(t.Context(), path, key, testkit.RPID, []string{"auth2.example.com"}))
		for _, one := range must[[]os.DirEntry](t)(os.ReadDir(dir)) {
			if !strings.HasPrefix(one.Name(), "test.db") {
				t.Errorf("%s is left", one.Name())
			}
		}
		return trial
	}
	key := testkit.LineKey().Public()
	if got := try(key); got.From != "" || got.Waits || len(got.Gains) > 0 {
		t.Errorf("a new one: %+v", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("it made a database: %v", err)
	}
	old := from06(t, path)
	before := must[[]byte](t)(os.ReadFile(path + "-wal"))
	got := try(key)
	if got.From != "0.6" || got.Back != "0.6" || got.Lost != "" || !got.Waits || !slices.Equal(got.Gains, []string{"cookies.browser", "cookies.shared", "copies.hash", "copies.id", "copies.number", "copies.peer", "copies.text", "copies.time", "devices.created", "devices.expires", "devices.id", "devices.name", "devices.person", "devices.shared", "disputed.id", "disputed.now", "disputed.peer", "disputed.time", "disputed.was", "followed.alarmed", "followed.copied", "followed.heard", "followed.newest", "followed.peer", "followed.place", "followed.said", "followed.size", "joins.device", "joins.mark", "joins.portal", "joins.server", "joins.signed_in", "later.text", "logouts.app", "logouts.expires", "logouts.next", "logouts.person", "logouts.session", "logouts.tries", "machine_tokens.key", "marks.number", "marks.peer", "marks.time", "noted.more", "noted.number", "noted.text", "peers.reads", "peers.version", "secret_uses.account", "secret_uses.secret", "secret_uses.used", "sessions.address", "sessions.device", "trail.number", "trail.text", "trail.time", "visits.app", "visits.person", "visits.session"}) {
		t.Errorf("one from 0.6, with a passkey that nobody signed: %+v", got)
	}
	if steps := stepsOf(t, path); steps != 7 || !bytes.Equal(must[[]byte](t)(os.ReadFile(path+"-wal")), before) {
		t.Errorf("it was changed, and has had %d steps", steps)
	}
	run(t, old, "DELETE FROM passkeys")
	if try(key).Waits {
		t.Error("it would wait for a baseline without a reason")
	}

	s := openAt(t, path)
	check(t, s.Heard(t.Context(), Peer{Name: "auth2.example.com", Holds: "x", Says: facts.Says{Version: "v0.7.0"}}, nil), nil)
	if got := try(key); got.From != "0.7" || got.Back != "0.6" || got.Lost != "" || got.Waits || len(got.Gains) > 0 || got.Peers[0].Version != "v0.7.0" {
		t.Errorf("one of its own: %+v", got)
	}
	other := must[*hybrid.PrivateKey](t)(hybrid.GenerateKey())
	if !try(other.Public()).Waits {
		t.Error("it doesn't say that another line key makes it wait")
	}
	machine := testkit.Accounts()[2]
	machine.From = []string{"192.0.2.0/24"}
	check(t, s.Learn(t.Context(), []facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &machine})}, nil), nil)
	if got := try(key); got.Back != "0.7.0-rc.2" || got.Lost != "0.6" || got.Waits {
		t.Errorf("0.6 would let a machine in from anywhere, and it says: %+v", got)
	}
	machine = accounts.Account{ID: "3", Username: "backup", Name: "Backup", Machine: true, Keys: []accounts.Key{accounts.NewKey(testkit.AppKey.Public().(ed25519.PublicKey))}}
	check(t, s.Learn(t.Context(), []facts.Line{testkit.Sign(t, facts.Line{Purpose: facts.SetAccount, Account: &machine})}, nil), nil)
	if got := try(key); got.Back != "0.7.0-rc.2" || got.Lost != "0.6" || got.Waits {
		t.Errorf("0.6 would lose a machine's key, and it says: %+v", got)
	}
	run(t, old, "DELETE FROM signed; DELETE FROM accounts")
	run(t, old, "INSERT INTO meta VALUES ('oldest', '8')")
	if got := try(key); got.Back != "0.7.0-rc.2" || got.Lost != "0.6" {
		t.Errorf("marked for 0.6, it says: %+v", got)
	}
	run(t, old, "UPDATE meta SET value = '15' WHERE key = 'oldest'")
	if got := try(key); got.Back != "" || got.Lost != "0.7.0-rc.2" {
		t.Errorf("marked for 0.7.0-rc.2, it says: %+v", got)
	}
	run(t, old, "DELETE FROM meta WHERE key = 'oldest'; INSERT INTO signed VALUES ('x', '"+testkit.Later(t, testkit.LineKey(), "x")+"')")
	if got := try(key); got.Lost != "0.6" {
		t.Errorf("with a later line, it says that %s can use it", got.Back)
	}
}

// waiting returns what the app "notes" must still be told, sorted: a person, and a session if it's only one.
func waiting(t *testing.T, s *Store) []string {
	t.Helper()
	return must[[]string](t)(query(t.Context(), s.read, scanText, "SELECT trim(person || ' ' || session) FROM logouts WHERE app = 'notes' ORDER BY 1"))
}

// Whatever ends a sign-in is told to its apps, and nothing else is.
func TestWhatAppsAreTold(t *testing.T) {
	ctx := t.Context()
	end := func(do func(*Store, string) error) func(*testing.T, *Store, string) {
		return func(t *testing.T, s *Store, session string) { check(t, do(s, session), nil) }
	}
	for name, tt := range map[string]struct {
		do  func(t *testing.T, s *Store, session string)
		all bool // of the person's
		one bool
	}{
		"ended by an admin":         {end(func(s *Store, id string) error { return s.EndSession(ctx, "1", id) }), false, true},
		"signed out":                {end(func(s *Store, _ string) error { return s.EndBrowserSessions(ctx, browser, "1") }), false, true},
		"ended from another server": {end(func(s *Store, id string) error { _, err := s.EndSessions(ctx, []string{id}); return err }), false, true},
		"every session ended":       {end(func(s *Store, _ string) error { _, err := s.EndEverything(ctx); return err }), false, true},
		"the passkey removed": {end(func(s *Store, _ string) error {
			return s.RemovePasskey(ctx, "1", []byte("a"))
		}), false, true},
		"blocked": {end(func(s *Store, _ string) error { return s.Block(ctx, "1") }), true, true},
		"the account removed": {func(t *testing.T, s *Store, _ string) {
			enter(t, s, facts.Line{Purpose: facts.RemoveAccount, Who: "1"})
		}, true, true},
		"another person blocked": {end(func(s *Store, _ string) error { return s.Block(ctx, "2") }), false, false},
		"the account changed": {func(t *testing.T, s *Store, _ string) {
			a := testkit.Accounts()[0]
			a.Name = "x"
			enter(t, s, facts.Line{Purpose: facts.SetAccount, Account: &a})
		}, false, false},
		"given up by the app": {end(func(s *Store, _ string) error { return s.EndGrant(ctx, grantOf(t, s)) }), false, false},
		"expired":             {end(func(s *Store, _ string) error { run(t, s.db, "UPDATE sessions SET expires = 1"); return s.Purge(ctx) }), false, false},
		"expired just now": {end(func(s *Store, _ string) error {
			run(t, s.db, fmt.Sprintf("UPDATE sessions SET expires = %d", now()-1))
			return s.Purge(ctx)
		}), false, false},
		"given up, then signed out": {end(func(s *Store, id string) error {
			return errors.Join(s.EndGrant(ctx, grantOf(t, s)), s.EndSession(ctx, "1", id))
		}), false, true},
		"expired, then blocked": {end(func(s *Store, _ string) error {
			run(t, s.db, "UPDATE sessions SET expires = 1")
			return errors.Join(s.Purge(ctx), s.Block(ctx, "1"))
		}), true, false},
		"blocked, and unblocked elsewhere": {end(func(s *Store, _ string) error {
			block := facts.Refusal{Kind: facts.Block, Account: "1", ID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
			lift := testkit.Sign(t, facts.Line{Purpose: facts.Unblock, Who: "1", Lifts: []string{block.ID}})
			return s.Learn(ctx, []facts.Line{lift}, []facts.Refusal{block})
		}), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := openSeeded(t)
			addPasskeys(t, s, "1", "a", "b", "c")
			session, _ := signIn(t, s, "1", "a")
			tt.do(t, s, session)
			var want []string
			if tt.all {
				want = append(want, "1")
			}
			if tt.one {
				want = append(want, "1 "+session)
			}
			if got := waiting(t, s); !slices.Equal(got, want) {
				t.Errorf("the app must be told %q, not %q", got, want)
			}
		})
	}
}

// grantOf returns the only grant's ID.
func grantOf(t *testing.T, s *Store) string {
	t.Helper()
	return must[[]string](t)(query(t.Context(), s.read, scanText, "SELECT id FROM grants"))[0]
}

// Two processes share what apps must be told, and each thing is one's at a time. A new reason to tell the same isn't lost while the old
// one is on its way.
func TestLogoutIsTakenByOne(t *testing.T) {
	ctx, path := t.Context(), filepath.Join(t.TempDir(), "test.db")
	s, beside := openAt(t, path), openAt(t, path)
	seed(t, s)
	addPasskeys(t, s, "1", "a")
	signIn(t, s, "1", "a")
	check(t, s.Block(ctx, "1"), nil)
	for range 2 { // the block, and the session that it ended
		if l := must[*Logout](t)(s.DueLogout(ctx, "notes")); l == nil || l.Tries != 1 || l.next < now()+9_000 || l.next > now()+10_000 {
			t.Fatalf("got %+v", l)
		}
	}
	for _, app := range []string{"notes", "mail"} {
		if l := must[*Logout](t)(beside.DueLogout(ctx, app)); l != nil {
			t.Errorf("another process gets it too, for %s: %+v", app, l)
		}
	}
	run(t, s.db, "DELETE FROM logouts WHERE session <> ''; UPDATE logouts SET next = 0, tries = 20")
	l := must[*Logout](t)(beside.DueLogout(ctx, "notes"))
	if l == nil || l.Session != "" || l.next > now()+300_000 || l.next < now()+299_000 {
		t.Fatalf("an app that's back waits for longer than 5 minutes: %+v", l)
	}
	check(t, s.Learn(ctx, nil, []facts.Refusal{{Kind: facts.Block, Account: "1", ID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}}), nil)
	check(t, beside.EndLogout(ctx, l), nil)
	again := must[*Logout](t)(s.DueLogout(ctx, "notes"))
	if again == nil || again.Tries != 1 {
		t.Fatalf("the second block is lost: %+v", again)
	}
	check(t, s.EndLogout(ctx, again), nil)
	if got := waiting(t, s); len(got) > 0 {
		t.Errorf("still there: %q", got)
	}
}

// Sign-ins from before this step count too, and an older version that goes on with the database leaves nothing that grows.
func TestSignInsFromBeforeCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	old := from06(t, path)
	run(t, old, `INSERT INTO sessions (id, browser, portal, person, passkey, agent, created, reusable, expires) VALUES ('s', x'', 0, 'ben', x'01', '', 1, 1, 9e15), ('t', x'', 0, 'ben', x'01', '', 1, 1, 9e15);
		INSERT INTO grants (id, session, person, app, scopes, created, expires) VALUES ('g', 's', 'ben', 'notes', '', 1, 9e15), ('h', 's', 'ben', 'notes', '', 1, 9e15)`)
	s := must[*Store](t)(Open(t.Context(), path))
	defer s.Close() //nolint:errcheck // a test
	run(t, old, `INSERT INTO grants (id, session, person, app, scopes, created, expires) VALUES ('i', 't', 'ben', 'notes', '', 1, 9e15);
		INSERT INTO logouts (person, app, session, expires) VALUES ('ben', 'gone', 'x', 1)`)
	run(t, old, "PRAGMA foreign_keys = 1; DELETE FROM passkeys")
	if got := waiting(t, s); !slices.Equal(got, []string{"ben s", "ben t"}) {
		t.Errorf("the app must be told %q", got)
	}
	for table, want := range map[string]int{"visits": 1, "logouts": 2} { // one for each app that someone ever used, and none that's too old
		var rows int
		check(t, s.read.QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&rows), nil)
		if rows != want {
			t.Errorf("%d rows in %s", rows, table)
		}
	}
}

// arrives signs someone in as the page does: the browser gets a new cookie. It returns that and the session.
func arrives(t *testing.T, s *Store, cookie, person, passkey string) (string, Session) {
	t.Helper()
	shared := must[string](t)(s.Shared(t.Context(), cookie))
	renewed := must[string](t)(s.RenewBrowser(t.Context(), cookie))
	return renewed, must[Session](t)(s.CreateSession(t.Context(), SignIn{Browser: renewed, Shared: shared, Person: person, Passkey: []byte(passkey), Length: hour}))
}

func TestDeviceIsNeverGuessed(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	second, first := arrives(t, s, "first", "1", "a")
	third, again := arrives(t, s, second, "1", "a")
	if first.Device == "" || again.Device != first.Device || first.Since != first.Created || again.Since != first.Since || !first.New || again.New {
		t.Errorf("one browser: %+v and %+v", first, again)
	}
	seen := map[string]string{first.Device: "itself"}
	other := func(what string, one Session) {
		t.Helper()
		if was, known := seen[one.Device]; known || one.Device == "" || one.Since != one.Created || !one.New {
			t.Errorf("%s has the device of %q: %+v", what, was, one)
		}
		seen[one.Device] = what
	}
	_, before := arrives(t, s, "first", "1", "a")
	other("a copy of the cookie from before the first sign-in", before)
	_, stale := arrives(t, s, second, "1", "a")
	other("a copy from before the last one", stale)
	_, ben := arrives(t, s, third, "2", "b")
	other("someone else in the same browser", ben)
	_, stranger := arrives(t, s, "another", "1", "a")
	other("another browser", stranger)

	// An older version makes sessions without a device, and renews the cookie alone.
	fourth, _ := arrives(t, s, "swapped", "1", "a")
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET browser = ? WHERE browser = ?", hash("renewed by it"), hash(fourth))
	check(t, err, nil)
	_, err = s.db.ExecContext(ctx, `INSERT INTO sessions (id, browser, portal, person, passkey, agent, created, used, reusable, expires, request)
		VALUES ('old', ?, 0, '1', CAST('a' AS BLOB), 'agent', 1, 1, ?2, ?2, '')`, hash("renewed by it"), now()+1e6)
	check(t, err, nil)
	_, after := arrives(t, s, "renewed by it", "1", "a")
	if after.Since != after.Created {
		t.Errorf("a cookie that an older version made is joined to a device: %+v", after)
	}
	for _, one := range must[[]Session](t)(s.Sessions(ctx)) {
		if one.ID == "old" && (one.Device != "" || one.Since != 0) {
			t.Errorf("an older version's session: %+v", one)
		}
	}
	check(t, s.EndDevice(ctx, "1", ""), ErrNotFound) // or it would end all of those
}

// A quick browser signs in twice within a millisecond. The device is new only once, and the later sign-in still comes first.
func TestSignInsOfOneMillisecond(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	first, second := Session{Created: 1}, Session{Created: 1}
	for _, made := range []*Session{&first, &second} {
		check(t, s.tx(ctx, func(tx *sql.Tx) error {
			return useDevice(ctx, tx, SignIn{Browser: "b", Shared: "shared", Person: "1"}, made)
		}), nil)
	}
	if second.Device != first.Device || !first.New || second.New {
		t.Errorf("got %+v and %+v", first, second)
	}

	var ids []string
	for range 3 {
		ids = append([]string{must[Session](t)(s.CreateSession(ctx, SignIn{Browser: "b", Shared: "shared", Person: "1", Passkey: []byte("a"), Length: hour})).ID}, ids...)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET created = 1")
	check(t, err, nil)
	for name, got := range map[string][]Session{"all": must[[]Session](t)(s.Sessions(ctx)), "the browser's": must[[]Session](t)(s.BrowserSessions(ctx, "b", false))} {
		if !slices.EqualFunc(got, ids, func(one Session, id string) bool { return one.ID == id }) {
			t.Errorf("%s: got %+v, not in the order %v", name, got, ids)
		}
	}
}

// Both tabs' answers were checked before either renewed the cookie. The browser keeps whichever cookie came last.
func TestTwoTabsAreOneDevice(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	for _, cookie := range []string{"new", "known"} {
		if cookie == "known" {
			cookie, _ = arrives(t, s, cookie, "1", "a")
		}
		shared := [2]string{must[string](t)(s.Shared(ctx, cookie)), must[string](t)(s.Shared(ctx, cookie))}
		seen := map[string]bool{}
		for _, one := range shared {
			renewed := must[string](t)(s.RenewBrowser(ctx, cookie))
			made := must[Session](t)(s.CreateSession(ctx, SignIn{Browser: renewed, Shared: one, Person: "1", Passkey: []byte("a"), Length: hour}))
			_, next := arrives(t, s, renewed, "1", "a")
			seen[made.Device], seen[next.Device] = true, true
		}
		if len(seen) != 1 {
			t.Errorf("%d devices", len(seen))
		}
	}
}

func TestEndingADevice(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	cookie, ada := arrives(t, s, "shared", "1", "a")
	cookie, second := arrives(t, s, cookie, "1", "a")
	cookie, ben := arrives(t, s, cookie, "2", "b")
	_, elsewhere := arrives(t, s, "elsewhere", "1", "a")
	check(t, s.RenameDevice(ctx, "2", ada.Device, "Mine"), ErrNotFound)
	check(t, s.EndDevice(ctx, "2", ada.Device), ErrNotFound)
	request := must[string](t)(s.CreateRequest(ctx, cookie, "data"))
	check(t, s.Continue(ctx, cookie, request, "", second, "notes", nil, hour), nil)
	check(t, s.SaveCode(ctx, request, "code"), nil)
	check(t, s.RenameDevice(ctx, "1", ada.Device, "Desk"), nil)
	check(t, s.EndDevice(ctx, "1", ada.Device), nil)
	_, _, _, err := s.Redeem(ctx, "code", "notes")
	check(t, err, ErrNotFound)
	left := must[[]Session](t)(s.Sessions(ctx))
	kept := func(id string) bool { return slices.ContainsFunc(left, func(one Session) bool { return one.ID == id }) } // two may be from one millisecond
	if len(left) != 2 || !kept(elsewhere.ID) || !kept(ben.ID) {
		t.Errorf("left: %+v", left)
	}
	_, back := arrives(t, s, cookie, "1", "a")
	if back.Device != ada.Device {
		t.Error("the device is forgotten")
	}
	for _, one := range must[[]Session](t)(s.Sessions(ctx)) {
		if one.ID == back.ID && one.Name != "Desk" {
			t.Errorf("its name is %q", one.Name)
		}
	}
}

func TestDevicesAreForgotten(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	held := func() (devices, cookies int) {
		t.Helper()
		check(t, s.Purge(ctx), nil)
		check(t, s.read.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM cookies)").Scan(&devices, &cookies), nil)
		return devices, cookies
	}
	cookie, first := arrives(t, s, "shared", "1", "a")
	arrives(t, s, cookie, "2", "b")
	// Long after every session has ended, but not after the cookie has.
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET expires = 0; UPDATE devices SET expires = expires - ?", (CookieLifetime - hour).Milliseconds())
	check(t, err, nil)
	if devices, cookies := held(); devices != 2 || cookies != 1 {
		t.Errorf("%d devices and %d cookies are kept", devices, cookies)
	}
	enter(t, s, facts.Line{Purpose: facts.RemoveAccount, Who: "2"})
	if devices, cookies := held(); devices != 1 || cookies != 1 {
		t.Errorf("without one of its people, %d devices and %d cookies are kept", devices, cookies)
	}
	_, err = s.db.ExecContext(ctx, "UPDATE devices SET expires = ?", now())
	check(t, err, nil)
	if devices, cookies := held(); devices != 0 || cookies != 0 {
		t.Errorf("%d devices and %d cookies are left", devices, cookies)
	}
	for i := range maxDevices + 1 {
		arrives(t, s, fmt.Sprint(i), "1", "a")
	}
	if devices, cookies := held(); devices != maxDevices || cookies != maxDevices {
		t.Errorf("%d devices and %d cookies", devices, cookies)
	}
	if _, back := arrives(t, s, cookie, "1", "a"); back.Device == first.Device {
		t.Error("it came back")
	}
}
