-- Times are Unix milliseconds. Two versions of the server share this database during a swap, so a later version
-- may only add to it.

CREATE TABLE passkeys (
  id         BLOB PRIMARY KEY,
  person     TEXT NOT NULL,
  name       TEXT NOT NULL,
  credential TEXT NOT NULL,
  created    INTEGER NOT NULL,
  used       INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX passkeys_person ON passkeys (person);

CREATE TABLE blocks (
  person  TEXT PRIMARY KEY,
  created INTEGER NOT NULL
) STRICT;

-- One use of a passkey in one browser. Removing the passkey ends it.
CREATE TABLE sessions (
  id       TEXT PRIMARY KEY,
  browser  BLOB NOT NULL,
  portal   INTEGER NOT NULL,
  person   TEXT NOT NULL,
  passkey  BLOB NOT NULL REFERENCES passkeys ON DELETE CASCADE,
  agent    TEXT NOT NULL,
  created  INTEGER NOT NULL,
  -- Until when the browser may sign in to more apps, and until when anything it signed in to may last.
  reusable INTEGER NOT NULL,
  expires  INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_browser ON sessions (browser);
CREATE INDEX sessions_person ON sessions (person);
CREATE INDEX sessions_passkey ON sessions (passkey);

-- One app a session signed in to. Ending the session ends it.
CREATE TABLE grants (
  id      TEXT PRIMARY KEY,
  session TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
  person  TEXT NOT NULL,
  app     TEXT NOT NULL,
  scopes  TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  refresh BLOB UNIQUE
) STRICT;
CREATE INDEX grants_session ON grants (session);

CREATE TABLE tokens (
  id      TEXT PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  expires INTEGER NOT NULL
) STRICT;
CREATE INDEX tokens_grant ON tokens ("grant");

-- An app's sign-in request, usable only by the browser that brought it.
CREATE TABLE requests (
  id           TEXT PRIMARY KEY,
  browser      BLOB NOT NULL,
  data         TEXT NOT NULL,
  expires      INTEGER NOT NULL,
  "grant"      TEXT REFERENCES grants ON DELETE CASCADE,
  code         BLOB UNIQUE,
  code_expires INTEGER NOT NULL DEFAULT 0,
  redeemed     INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX requests_grant ON requests ("grant", expires);

-- A passkey prompt waiting for its answer.
CREATE TABLE ceremonies (
  id      TEXT PRIMARY KEY,
  browser BLOB NOT NULL,
  purpose TEXT NOT NULL,
  person  TEXT NOT NULL,
  data    TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE INDEX ceremonies_person ON ceremonies (person, expires);

-- Recovery lines already used, kept until they would have expired.
CREATE TABLE lines (
  id      TEXT PRIMARY KEY,
  expires INTEGER NOT NULL
) STRICT;

-- The replica's sessions that the portal has been asked to end.
CREATE TABLE ended (
  session TEXT PRIMARY KEY
) STRICT;

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT;
