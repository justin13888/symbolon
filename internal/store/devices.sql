-- One browser as one person uses it. Its ID is random and theirs alone, so nothing shows who else uses the same browser. It outlives their
-- sessions there, for as long as the cookie may.
CREATE TABLE devices (
  id      TEXT PRIMARY KEY,
  person  TEXT NOT NULL,
  -- What all who use this browser share. It never leaves this table and the next.
  shared  TEXT NOT NULL,
  -- What the person calls it, or empty.
  name    TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  UNIQUE (shared, person)
) STRICT;
CREATE INDEX devices_person ON devices (person, expires);

-- Which cookie a browser has now, as in sessions. A version without this table renews a cookie and leaves this as it is, so its browser is a
-- new device the next time. Two tabs that signed in at once left two.
CREATE TABLE cookies (
  browser BLOB PRIMARY KEY,
  shared  TEXT NOT NULL
) STRICT;
CREATE INDEX cookies_shared ON cookies (shared);

-- Empty if an older version made the session: nobody guesses which device that was.
ALTER TABLE sessions ADD COLUMN device TEXT NOT NULL DEFAULT '';
-- Where the sign-in came from, or empty if unknown. No other server hears of it.
ALTER TABLE sessions ADD COLUMN address TEXT NOT NULL DEFAULT '';
CREATE INDEX sessions_device ON sessions (device);
