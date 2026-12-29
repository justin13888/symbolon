package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/facts"
)

// The values of its own that the store keeps in meta.
const (
	// metaKey is the line key that every stored line was checked with.
	metaKey = "line_key"
	// metaWritten is the hash of the accounts, passkeys and blocks as this version last wrote them.
	metaWritten = "written"
	// metaWait is the ID of the wait for a baseline, or empty.
	metaWait = "wait"
)

// get reads one of the store's own values, or nothing.
func get(ctx context.Context, db queryer, key string) (string, error) {
	found, err := query(ctx, db, func(rows *sql.Rows, value *string) error { return rows.Scan(value) }, "SELECT value FROM meta WHERE key = ?", key)
	if err != nil || len(found) == 0 {
		return "", err
	}
	return found[0], nil
}

// set writes one of the store's own values. It replaces the row, since an update of metaWritten is how audit.sql tells an older version.
func set(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, "REPLACE INTO meta (key, value) VALUES (?, ?)", key, value)
	return err
}

// scanText reads a row that's one text.
func scanText(rows *sql.Rows, text *string) error { return rows.Scan(text) }

// loadFacts returns every fact. A line of a later version may be in either table: that version puts it in signed, before a rollback.
func loadFacts(ctx context.Context, db queryer) (known facts.Set, err error) {
	if known.Later, err = query(ctx, db, scanText, "SELECT text FROM later"); err != nil {
		return known, err
	}
	signed, err := query(ctx, db, scanText, "SELECT text FROM signed")
	if err != nil {
		return known, err
	}
	for _, text := range signed {
		l, err := facts.Read(text)
		switch {
		case errors.Is(err, facts.ErrLater):
			known.Later = append(known.Later, text)
		case err != nil:
			return known, err
		default:
			known.Lines = append(known.Lines, *l)
		}
	}
	slices.Sort(known.Later)
	known.Later = slices.Compact(known.Later)
	known.Refusals, err = query(ctx, db, func(rows *sql.Rows, r *facts.Refusal) error {
		return rows.Scan(&r.Kind, &r.Account, &r.ID, &r.Rest)
	}, "SELECT kind, account, id, rest FROM refusals")
	return known, err
}

// table is what the tables hold: the accounts and passkeys that count now, and who is blocked.
type table struct {
	facts.State
	// stored has each account as its row does, with fields that this version doesn't know.
	stored  []json.RawMessage
	blocked []string
}

// loadTables reads the tables.
func loadTables(ctx context.Context, db queryer) (held table, err error) {
	held.stored, err = query(ctx, db, func(rows *sql.Rows, raw *json.RawMessage) error { return rows.Scan((*[]byte)(raw)) }, selectAccounts+"ORDER BY id")
	if err != nil {
		return held, err
	}
	for _, raw := range held.stored {
		var a accounts.Account
		if err := json.Unmarshal(raw, &a); err != nil {
			return held, err
		}
		held.Accounts = append(held.Accounts, a)
	}
	held.Passkeys, err = query(ctx, db, func(rows *sql.Rows, p *facts.Passkey) error {
		return rows.Scan(&p.ID, &p.Person, &p.Name, &p.Credential, &p.Created)
	}, "SELECT id, person, name, credential, created FROM passkeys ORDER BY id")
	if err != nil {
		return held, err
	}
	held.blocked, err = blocked(ctx, db)
	return held, err
}

// hash names what the tables hold, but for the names of passkeys, which a server may change alone. It takes accounts as they're
// stored, so that two versions agree on one that has a field only the newer knows. 0.6 gets the same for an account without.
func (t table) hash() string {
	passkeys := slices.Clone(t.Passkeys)
	for i := range passkeys {
		passkeys[i].Name = ""
	}
	if len(t.stored)+len(passkeys)+len(t.blocked) == 0 {
		return "" // as in a new database
	}
	raw, _ := json.Marshal([]any{t.stored, passkeys, t.blocked}) // what was parsed always marshals
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Trust has the store take lines by key only, from now on. Those of an earlier key are forgotten, and the server then waits
// for a baseline. It goes by the signature, so it needs to understand none of them. It must be called before anything changes.
func (s *Store) Trust(ctx context.Context, key facts.Key, audience string) error {
	sum := sha256.Sum256([]byte(key.String()))
	s.key = hex.EncodeToString(sum[:])
	err := s.tx(ctx, func(tx *sql.Tx) error {
		before, err := get(ctx, tx, metaKey)
		if err != nil || before == s.key {
			return err
		}
		for _, table := range []string{"signed", "later"} {
			texts, err := query(ctx, tx, scanText, "SELECT text FROM "+table)
			if err != nil {
				return err
			}
			for _, text := range texts {
				_, err := facts.Verify(key, audience, text)
				if err == nil || errors.Is(err, facts.ErrLater) && !errors.Is(err, facts.ErrLaterUnsigned) {
					continue
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE text = ?", text); err != nil { //nolint:gosec // fixed names
					return err
				}
			}
		}
		if before != "" {
			if err := set(ctx, tx, metaWait, rand.Text()); err != nil {
				return err
			}
		}
		return set(ctx, tx, metaKey, s.key)
	})
	if err != nil {
		return err
	}
	return s.Learn(ctx, nil, nil) // notices what something else wrote
}

// Learn is Take for a caller that needn't know what was new.
func (s *Store) Learn(ctx context.Context, lines []facts.Line, refusals []facts.Refusal) error {
	_, err := s.Take(ctx, lines, refusals)
	return err
}

// Take adds what another server knows, and returns what was new here and counts. The caller has checked the lines.
func (s *Store) Take(ctx context.Context, lines []facts.Line, refusals []facts.Refusal) (fresh facts.Set, err error) {
	err = s.change(ctx, func(_ *sql.Tx, set *facts.Set, held facts.State) ([]facts.Refusal, error) {
		had := map[string]bool{}
		for _, l := range set.Lines {
			had[l.ID] = true
		}
		fresh.Refusals = set.Learn(lines, refusals, held)
		for _, l := range set.Lines { // which has none that a later one replaced
			if !had[l.ID] {
				fresh.Lines = append(fresh.Lines, l)
			}
		}
		return fresh.Refusals, nil
	})
	return fresh, err
}

// Keep stores lines of later versions that another server knows, as far as there's room. The caller has checked their signatures.
func (s *Store) Keep(ctx context.Context, later []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.sameKey(ctx, tx); err != nil {
			return err
		}
		known, err := loadFacts(ctx, tx)
		if err != nil {
			return err
		}
		for _, text := range later {
			if len(known.Later) >= facts.MaxLater || len(text) > facts.MaxLaterSize || slices.Contains(known.Later, text) {
				continue
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO later (text) VALUES (?)", text); err != nil {
				return err
			}
			known.Later = append(known.Later, text)
		}
		return nil
	})
}

// sameKey fails if a process with another line key runs beside this one.
func (s *Store) sameKey(ctx context.Context, tx *sql.Tx) error {
	key, err := get(ctx, tx, metaKey)
	if err == nil && key != s.key {
		err = ErrOtherKey
	}
	return err
}

// Enter adds a line that a person brought, and returns whether this server still waits, so that it has no effect here yet.
// A line that wouldn't be the newest about its account would change nothing, so it's refused, as is one that gives two
// accounts one name.
func (s *Store) Enter(ctx context.Context, l facts.Line) (waiting bool, err error) {
	err = s.change(ctx, func(_ *sql.Tx, set *facts.Set, held facts.State) ([]facts.Refusal, error) {
		if slices.ContainsFunc(set.Lines, func(known facts.Line) bool { return known.ID == l.ID }) {
			return nil, nil // from another server, just now
		}
		for i := range set.Lines {
			known := &set.Lines[i]
			about := known.About() == l.About() || known.Purpose == facts.Baseline || l.Purpose == facts.Baseline
			if about && known.Time >= l.Time {
				return nil, ErrOlder
			}
		}
		before := set.State()
		fresh := set.Learn([]facts.Line{l}, nil, held)
		if set.State().Clashing(before) {
			return nil, ErrTaken
		}
		return fresh, nil
	})
	if err != nil {
		return false, err
	}
	wait, err := s.Wait(ctx)
	return wait != "", err
}

// Wait returns the ID of the wait for a baseline, or nothing if there's none.
func (s *Store) Wait(ctx context.Context) (string, error) { return get(ctx, s.read, metaWait) }

// Facts returns every fact as of one moment, what counts now, and the wait's ID or nothing.
func (s *Store) Facts(ctx context.Context) (known facts.Set, held facts.State, wait string, err error) {
	err = s.view(ctx, func(tx *sql.Tx) error {
		if known, err = loadFacts(ctx, tx); err != nil {
			return err
		}
		tables, err := loadTables(ctx, tx)
		if err != nil {
			return err
		}
		held = tables.State
		wait, err = get(ctx, tx, metaWait)
		return err
	})
	return known, held, wait, err
}

// Version changes whenever the accounts, passkeys, blocks or pending changes do. It also returns the wait's ID or nothing.
func (s *Store) Version(ctx context.Context) (version, wait string, err error) {
	written, err := get(ctx, s.read, metaWritten)
	if err != nil {
		return "", "", err
	}
	if wait, err = s.Wait(ctx); err != nil {
		return "", "", err
	}
	pending, err := s.Pending(ctx)
	for _, p := range pending {
		written += p.ID
	}
	return PasskeyHash([]byte(written + wait)), wait, err
}

// Learned returns when this server learned of each block that isn't lifted, by account.
func (s *Store) Learned(ctx context.Context) (map[string][]Learned, error) {
	known, err := loadFacts(ctx, s.read)
	if err != nil {
		return nil, err
	}
	times := map[string]int64{}
	if _, err := query(ctx, s.read, func(rows *sql.Rows, _ *struct{}) error {
		var name string
		var at int64
		err := rows.Scan(&name, &at)
		times[name] = at
		return err
	}, "SELECT account || ' ' || id, learned FROM refusals WHERE kind = ?", facts.Block); err != nil {
		return nil, err
	}
	all := map[string][]Learned{}
	for _, b := range known.Blocks() {
		all[b.Account] = append(all[b.Account], Learned{b, times[b.Account+" "+b.ID]})
	}
	return all, nil
}

// Learned is a block, and when this server learned of it.
type Learned struct {
	facts.Refusal
	At int64 `json:"at"`
}

// change is the only way to change facts. do adds to them, and returns the refusals that are new. The tables then hold what
// the facts come to, or while the server waits, what they held before, without what's refused.
func (s *Store) change(ctx context.Context, do func(tx *sql.Tx, set *facts.Set, held facts.State) ([]facts.Refusal, error)) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.sameKey(ctx, tx); err != nil {
			return err
		}
		known, err := loadFacts(ctx, tx)
		if err != nil {
			return err
		}
		before := facts.Set{Lines: slices.Clone(known.Lines), Refusals: slices.Clone(known.Refusals)}
		tables, err := loadTables(ctx, tx)
		if err != nil {
			return err
		}
		written, err := get(ctx, tx, metaWritten)
		if err != nil {
			return err
		}
		held := tables.State
		var fresh []facts.Refusal
		if tables.hash() != written {
			// Something else wrote these. Whom it blocked becomes a fact.
			if err := set(ctx, tx, metaWait, rand.Text()); err != nil {
				return err
			}
			open := known.Blocks()
			for _, person := range tables.blocked {
				if !slices.ContainsFunc(open, func(b facts.Refusal) bool { return b.Account == person }) {
					fresh = append(fresh, known.Learn(nil, []facts.Refusal{{Kind: facts.Block, Account: person, ID: rand.Text()}}, held)...)
				}
			}
		}
		more, err := do(tx, &known, facts.State{Accounts: held.Accounts, Passkeys: slices.Clone(held.Passkeys)})
		if err != nil {
			return err
		}
		if err := saveFacts(ctx, tx, before, known); err != nil {
			return err
		}
		if err := endRefused(ctx, tx, append(fresh, more...)); err != nil {
			return err
		}

		wait, err := get(ctx, tx, metaWait)
		if err != nil {
			return err
		}
		if wait != "" && slices.Contains(known.Baseline(), wait) {
			wait = ""
			if err := set(ctx, tx, metaWait, ""); err != nil {
				return err
			}
		}
		state := known.State()
		if wait != "" {
			state = facts.State{Accounts: held.Accounts, Passkeys: slices.DeleteFunc(slices.Clone(held.Passkeys), known.Removed), Blocks: state.Blocks}
		}
		return writeTables(ctx, tx, held, state, len(known.Later) > 0)
	})
}

// saveFacts stores what was added to the facts, and deletes what was forgotten.
func saveFacts(ctx context.Context, tx *sql.Tx, before, after facts.Set) error {
	for _, l := range before.Lines {
		if !slices.ContainsFunc(after.Lines, func(kept facts.Line) bool { return kept.ID == l.ID }) {
			if _, err := tx.ExecContext(ctx, "DELETE FROM signed WHERE id = ?", l.ID); err != nil {
				return err
			}
		}
	}
	for _, l := range after.Lines {
		if slices.ContainsFunc(before.Lines, func(old facts.Line) bool { return old.ID == l.ID }) {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO signed (id, text) VALUES (?, ?)", l.ID, l.Text); err != nil {
			return err
		}
		waiting, err := query(ctx, tx, scanPending, selectPending+"WHERE account = ?", l.About())
		if err != nil {
			return err
		}
		for _, one := range waiting {
			if !one.Line.Partial && !l.Partial && one.Line.Content() == l.Content() { // it's approved
				if _, err := tx.ExecContext(ctx, "DELETE FROM pending WHERE id = ?", one.ID); err != nil {
					return err
				}
			}
		}
	}
	for _, r := range after.Refusals[len(before.Refusals):] {
		if _, err := tx.ExecContext(ctx, "INSERT INTO refusals (kind, account, id, rest, learned) VALUES (?, ?, ?, ?, ?)", r.Kind, r.Account, r.ID, r.Rest, now()); err != nil {
			return err
		}
	}
	return nil
}

// endRefused ends what a new refusal keeps out, also if a line has lifted it by now (rule 6). A removed passkey's sessions
// go with it.
func endRefused(ctx context.Context, tx *sql.Tx, fresh []facts.Refusal) error {
	for _, r := range fresh {
		ends := []string{"DELETE FROM ceremonies WHERE person = ?"} // it may have allowed a passkey that isn't made yet
		if r.Kind == facts.Block {
			ends = append(ends, "DELETE FROM sessions WHERE person = ?", "DELETE FROM machine_tokens WHERE account = ?",
				"DELETE FROM invites WHERE account = ?", "DELETE FROM pending WHERE account = ?1 AND line ->> 'passkey' IS NOT NULL OR \"by\" = ?1")
		}
		for _, end := range ends {
			if _, err := tx.ExecContext(ctx, end, r.Account); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeTables brings the tables from one state to another, and remembers what they hold. later means that a line of a later version
// is held, which may be what signed a field that this version doesn't know.
func writeTables(ctx context.Context, tx *sql.Tx, from, to facts.State, later bool) error {
	// All that change go first, since two accounts may have swapped names. Each ID is there once on each side, and other servers decide
	// how many there are.
	same := func(a, old accounts.Account) bool {
		x, _ := json.Marshal(a) // plain fields always marshal
		y, _ := json.Marshal(old)
		return string(x) == string(y) && (a.Partial || !old.Partial || later) // or a row would keep what a newer version signed away
	}
	after, kept := map[string]accounts.Account{}, map[string]bool{}
	for _, a := range to.Accounts {
		after[a.ID] = a
	}
	for _, old := range from.Accounts {
		if a, found := after[old.ID]; found && same(a, old) {
			kept[old.ID] = true
		} else if _, err := tx.ExecContext(ctx, "DELETE FROM accounts WHERE id = ?", old.ID); err != nil {
			return err
		}
	}
	for _, a := range to.Accounts {
		if !kept[a.ID] {
			if err := putAccount(ctx, tx, a); err != nil {
				return err
			}
		}
	}
	keys := map[string]facts.Passkey{}
	for _, p := range to.Passkeys {
		keys[string(p.ID)] = p
	}
	for _, old := range from.Passkeys {
		p, found := keys[string(old.ID)]
		if !found || p.Person != old.Person || p.Credential != old.Credential || p.Created != old.Created {
			if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ?", old.ID); err != nil { // and its sessions
				return err
			}
		}
	}
	for _, p := range to.Passkeys {
		if _, err := tx.ExecContext(ctx, "INSERT INTO passkeys (id, person, name, credential, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
			p.ID, p.Person, p.Name, p.Credential, p.Created); err != nil {
			return err
		}
	}
	out := []string{}
	for _, b := range to.Blocks {
		out = append(out, b.Account)
	}
	blocks, _ := json.Marshal(out)
	for _, change := range []string{
		"DELETE FROM blocks WHERE person NOT IN (SELECT value FROM json_each(?1))",
		"INSERT INTO blocks (person, created) SELECT DISTINCT value, unixepoch() * 1000 FROM json_each(?1) WHERE true ON CONFLICT DO NOTHING",
	} {
		if _, err := tx.ExecContext(ctx, change, string(blocks)); err != nil {
			return err
		}
	}
	for _, gone := range []string{
		"DELETE FROM machine_tokens WHERE account NOT IN (SELECT id FROM accounts) OR account IN (SELECT person FROM blocks)",
		"DELETE FROM secret_uses WHERE (account, secret) NOT IN (SELECT a.id, s.value ->> 'hash' FROM accounts a, json_each(a.data, '$.secrets') s UNION ALL SELECT a.id, k.value FROM accounts a, json_each(a.data, '$.keys') k)",
		"DELETE FROM visits WHERE person NOT IN (SELECT id FROM accounts)", // which tells the apps
	} {
		if _, err := tx.ExecContext(ctx, gone); err != nil {
			return err
		}
	}
	tables, err := loadTables(ctx, tx)
	if err != nil {
		return err
	}
	return set(ctx, tx, metaWritten, tables.hash())
}
