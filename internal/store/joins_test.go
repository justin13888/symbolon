package store

import (
	"slices"
	"testing"
)

// ends returns what's joined, as the device and the server at the other end.
func ends(t *testing.T, s *Store) (all []string) {
	t.Helper()
	for _, j := range must[[]Join](t)(s.Joins(t.Context(), true, true)) {
		all = append(all, j.Device+" "+j.Server)
	}
	slices.Sort(all)
	return all
}

// A join works once, within a minute, and only for the browser and the person that began it. Both ends then have the same mark, and with
// anything else about it changed they don't.
func TestJoinWorksOnce(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	desk, portal := arrives(t, s, "portal", "1", "a")
	phone, page := arrives(t, s, "page", "1", "a")
	_, ben := arrives(t, s, desk, "2", "b") // in the same browser, whose cookie is another one then
	desk = must[string](t)(s.RenewBrowser(ctx, desk))
	const here, there = "auth.example.com", "auth2.example.com"
	begin := func() string {
		t.Helper()
		return must[string](t)(s.StartJoin(ctx, desk, portal.ID, "1", there))
	}
	end := func(browser, session, person, value, answer string) error {
		_, err := s.EndJoin(ctx, browser, session, person, here, value, answer)
		return err
	}
	check(t, end(desk, portal.ID, "1", "never begun", "x"), ErrNotFound)
	prompt := must[string](t)(s.CreateCeremony(ctx, desk, Ceremony{Purpose: "end-session x", Person: "1"}))
	check(t, end(desk, portal.ID, "1", prompt, "x"), ErrNotFound)

	value := begin()
	answer := must[string](t)(s.AnswerJoin(ctx, page.ID, "1", here, there, value))
	check(t, end(phone, page.ID, "1", value, answer), ErrNotFound)
	if server, err := s.EndJoin(ctx, desk, portal.ID, "1", here, value, answer); err != nil || server != there {
		t.Fatalf("got %q, %v", server, err)
	}
	check(t, end(desk, portal.ID, "1", value, answer), ErrNotFound)
	// marks returns that of each end, the portal's first.
	marks := func() (portals, pages string) {
		t.Helper()
		all := must[[]Join](t)(s.Joins(ctx, true, false))
		if len(all) != 2 {
			t.Fatalf("got %+v", all)
		}
		for _, j := range all {
			if j.Portal {
				portals = j.Mark
			} else {
				pages = j.Mark
			}
		}
		return portals, pages
	}
	if one, other := marks(); one != other || one == "" {
		t.Error("the ends don't match")
	}

	value = begin()
	check(t, end(desk, ben.ID, "2", value, "x"), ErrNotFound)
	value = begin()
	_, err := s.db.ExecContext(ctx, "UPDATE ceremonies SET data = data - 60000 WHERE id = ?", value)
	check(t, err, nil)
	check(t, end(desk, portal.ID, "1", value, "x"), ErrNotFound)

	for _, tt := range []struct {
		what  string
		wrong func(value string) (string, error)
	}{
		{"an earlier start", func(string) (string, error) { return s.AnswerJoin(ctx, page.ID, "1", here, there, begin()) }},
		{"another portal", func(value string) (string, error) {
			return s.AnswerJoin(ctx, page.ID, "1", "auth3.example.com", there, value)
		}},
		{"another page", func(value string) (string, error) {
			return s.AnswerJoin(ctx, page.ID, "1", here, "auth3.example.com", value)
		}},
		{"another person", func(value string) (string, error) { return s.AnswerJoin(ctx, ben.ID, "2", here, there, value) }},
		{"a made-up answer", func(value string) (string, error) {
			_, err := s.AnswerJoin(ctx, page.ID, "1", here, there, value)
			return "made up", err
		}},
	} {
		_, err := s.db.ExecContext(ctx, "DELETE FROM joins")
		check(t, err, nil)
		value := begin()
		check(t, end(desk, portal.ID, "1", value, must[string](t)(tt.wrong(value))), nil)
		if one, other := marks(); one == other {
			t.Errorf("%s: the ends match", tt.what)
		}
	}

	// It goes with either device, and never grows: each device has one with each server.
	_, err = s.db.ExecContext(ctx, "DELETE FROM joins")
	check(t, err, nil)
	for range 3 {
		value := begin()
		check(t, end(desk, portal.ID, "1", value, must[string](t)(s.AnswerJoin(ctx, page.ID, "1", here, there, value))), nil)
	}
	if got := ends(t, s); len(got) != 2 {
		t.Errorf("kept %q", got)
	}
	_, err = s.db.ExecContext(ctx, "UPDATE devices SET expires = 0 WHERE id = ?", page.Device)
	check(t, err, nil)
	check(t, s.Purge(ctx), nil)
	var left int
	check(t, s.db.QueryRowContext(ctx, "SELECT count(*) FROM joins").Scan(&left), nil)
	if got := ends(t, s); left != 1 || !slices.Equal(got, []string{portal.Device + " " + there}) {
		t.Errorf("kept %d, %q", left, got)
	}

	// A session that an older version made has no device to join.
	_, err = s.db.ExecContext(ctx, "UPDATE sessions SET device = '' WHERE id = ?", portal.ID)
	check(t, err, nil)
	_, err = s.StartJoin(ctx, desk, portal.ID, "1", there)
	check(t, err, ErrNotFound)
}

// A device has the certificate that it showed last, or none. Each is read only as far as it's on.
func TestCertificateIsTheLastOne(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	_, one := arrives(t, s, "one", "1", "a")
	for _, mark := range []string{"first", "second", ""} {
		check(t, s.SaveJoin(ctx, one.ID, Join{Mark: mark}), nil)
		all := must[[]Join](t)(s.Joins(ctx, false, true))
		if mark == "" && len(all) != 0 || mark != "" && (len(all) != 1 || all[0] != Join{Device: one.Device, Person: "1", Mark: mark}) {
			t.Errorf("after %q: %+v", mark, all)
		}
		if all := must[[]Join](t)(s.Joins(ctx, true, false)); len(all) != 0 {
			t.Errorf("as a join: %+v", all)
		}
	}
}

// A certificate that couldn't be saved leaves none, not the one from the sign-in before, and neither does one that's saved too late.
func TestCertificateIsFromTheLastSignIn(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	cookie, one := arrives(t, s, "one", "1", "a")
	check(t, s.SaveJoin(ctx, one.ID, Join{Mark: "first"}), nil)
	check(t, s.SaveJoin(ctx, one.ID, Join{Server: "auth2.example.com", Mark: "join"}), nil)
	counts := func(want ...string) {
		t.Helper()
		var got []string
		for _, j := range must[[]Join](t)(s.Joins(ctx, true, true)) {
			got = append(got, j.Mark)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("got %q, not %q", got, want)
		}
	}
	counts("first", "join")

	for now() == one.Created { // times are in milliseconds
	}
	_, two := arrives(t, s, cookie, "1", "a")
	if two.Device != one.Device {
		t.Fatal("another device")
	}
	_, err := s.db.ExecContext(ctx, `CREATE TRIGGER a BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'no'); END;
		CREATE TRIGGER b BEFORE DELETE ON joins BEGIN SELECT RAISE(ABORT, 'no'); END`)
	check(t, err, nil)
	if s.SaveJoin(ctx, two.ID, Join{Mark: "second"}) == nil {
		t.Fatal("the database took it")
	}
	counts("join")
	_, err = s.db.ExecContext(ctx, "DROP TRIGGER a; DROP TRIGGER b")
	check(t, err, nil)
	check(t, s.SaveJoin(ctx, one.ID, Join{Mark: "late"}), nil)
	counts("join")
	check(t, s.SaveJoin(ctx, two.ID, Join{Mark: "second"}), nil)
	counts("join", "second")
}
