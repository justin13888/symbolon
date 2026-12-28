package store

import (
	"slices"
	"testing"
)

// ends returns what's joined, as the device and the server at the other end.
func ends(t *testing.T, s *Store) (all []string) {
	t.Helper()
	for _, j := range must[[]Join](t)(s.Joins(t.Context())) {
		all = append(all, j.Device+" "+j.Server)
	}
	slices.Sort(all)
	return all
}

// A join works once, within a minute, and only for the session that began it. Both ends then have the same mark, and with anything else about
// it changed they don't.
func TestJoinWorksOnce(t *testing.T) {
	s, ctx := openSeeded(t), t.Context()
	addPasskeys(t, s, "1", "a")
	addPasskeys(t, s, "2", "b")
	_, portal := arrives(t, s, "portal", "1", "a")
	_, page := arrives(t, s, "page", "1", "a")
	_, ben := arrives(t, s, "ben's", "2", "b")
	const here, there = "auth.example.com", "auth2.example.com"
	begin := func() string {
		t.Helper()
		return must[string](t)(s.StartJoin(ctx, portal.ID, there))
	}
	end := func(session, answer string) error {
		_, err := s.EndJoin(ctx, session, here, answer)
		return err
	}
	check(t, end(portal.ID, "never begun"), ErrNotFound)

	value := begin()
	answer := must[string](t)(s.AnswerJoin(ctx, page.Device, "1", here, there, value))
	check(t, end(page.ID, answer), ErrNotFound)
	check(t, end(ben.ID, answer), ErrNotFound)
	if server, err := s.EndJoin(ctx, portal.ID, here, answer); err != nil || server != there {
		t.Fatalf("got %q, %v", server, err)
	}
	check(t, end(portal.ID, answer), ErrNotFound)
	// mark returns that of an end.
	mark := func(device string) string {
		t.Helper()
		for _, j := range must[[]Join](t)(s.Joins(ctx)) {
			if j.Device == device {
				if j.Portal != (device == portal.Device) || j.Person == "" {
					t.Errorf("got %+v", j)
				}
				return j.Mark
			}
		}
		t.Fatal("no such end")
		return ""
	}
	if mark(portal.Device) != mark(page.Device) {
		t.Error("the ends don't match")
	}

	late := begin()
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET joining_until = joining_until - 60000 WHERE id = ?", portal.ID)
	check(t, err, nil)
	check(t, end(portal.ID, must[string](t)(s.AnswerJoin(ctx, page.Device, "1", here, there, late))), ErrNotFound)

	for what, wrong := range map[string]func(earlier, value string) (string, error){
		"an earlier start": func(earlier, _ string) (string, error) {
			return s.AnswerJoin(ctx, page.Device, "1", here, there, earlier)
		},
		"another portal": func(_, value string) (string, error) {
			return s.AnswerJoin(ctx, page.Device, "1", "auth3.example.com", there, value)
		},
		"another page": func(_, value string) (string, error) {
			return s.AnswerJoin(ctx, page.Device, "1", here, "auth3.example.com", value)
		},
		"another person": func(_, value string) (string, error) { return s.AnswerJoin(ctx, ben.Device, "2", here, there, value) },
		"a made-up answer": func(_, value string) (string, error) {
			_, err := s.AnswerJoin(ctx, page.Device, "1", here, there, value)
			return "made up", err
		},
	} {
		_, err := s.db.ExecContext(ctx, "DELETE FROM joins")
		check(t, err, nil)
		said := must[string](t)(wrong(begin(), begin()))
		check(t, end(portal.ID, said), nil)
		all := must[[]Join](t)(s.Joins(ctx))
		if len(all) != 2 || all[0].Mark == all[1].Mark {
			t.Errorf("%s: %+v", what, all)
		}
	}

	// It goes with either device, and never grows: each device has one with each server.
	for range 3 {
		must[string](t)(s.AnswerJoin(ctx, page.Device, "1", here, there, begin()))
	}
	if got := ends(t, s); len(got) != 2 {
		t.Errorf("kept %q", got)
	}
	_, err = s.db.ExecContext(ctx, "UPDATE devices SET expires = 0 WHERE id = ?", page.Device)
	check(t, err, nil)
	check(t, s.Purge(ctx), nil)
	if got := ends(t, s); !slices.Equal(got, []string{portal.Device + " " + there}) {
		t.Errorf("kept %q", got)
	}

	// A session that an older version made has no device to join.
	_, err = s.db.ExecContext(ctx, "UPDATE sessions SET device = '' WHERE id = ?", portal.ID)
	check(t, err, nil)
	_, err = s.StartJoin(ctx, portal.ID, there)
	check(t, err, ErrNotFound)
}
