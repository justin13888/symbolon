-- Times are Unix milliseconds. Two versions of the server share this database during a swap, so a later version may only add to it.
-- This is what the seven steps up to 0.6 made, so that 0.6 can use a new database too. That's why nothing uses lines, ended or cutoffs.

-- Accounts come from signed lines only. data is the whole account as JSON; email is in lowercase.
CREATE TABLE accounts (
  id       TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email    TEXT UNIQUE,
  data     TEXT NOT NULL
) STRICT;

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

-- What servers share: docs/peers.md. The tables accounts, passkeys and blocks hold what it comes to.
CREATE TABLE signed (
  id   TEXT PRIMARY KEY,
  text TEXT NOT NULL
) STRICT;

CREATE TABLE refusals (
  kind    TEXT NOT NULL,
  account TEXT NOT NULL,
  id      TEXT NOT NULL,
  rest    INTEGER NOT NULL,
  learned INTEGER NOT NULL,
  PRIMARY KEY (kind, account, id)
) STRICT;

-- A change that waits for approval, on this server only. Removing the passkey that allowed it, if any, ends it.
CREATE TABLE pending (
  id      TEXT PRIMARY KEY,
  account TEXT NOT NULL UNIQUE,
  line    TEXT NOT NULL,
  "by"    TEXT NOT NULL,
  allowed BLOB REFERENCES passkeys ON DELETE CASCADE,
  expires INTEGER NOT NULL
) STRICT;
CREATE INDEX pending_allowed ON pending (allowed);

-- A link that lets someone make one passkey, which then waits for approval. passkey is the one that was made.
CREATE TABLE invites (
  id      BLOB PRIMARY KEY,
  account TEXT NOT NULL,
  replace INTEGER NOT NULL,
  passkey BLOB,
  expires INTEGER NOT NULL
) STRICT;

-- What each other server said last.
CREATE TABLE peers (
  name     TEXT PRIMARY KEY,
  holds    TEXT NOT NULL,
  sessions TEXT NOT NULL,
  wait     TEXT NOT NULL
) STRICT;

-- Another server's sessions that it has been asked to end.
CREATE TABLE endings (
  peer    TEXT NOT NULL,
  session TEXT NOT NULL,
  PRIMARY KEY (peer, session)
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
  expires  INTEGER NOT NULL,
  -- When it was last used, at most a minute behind.
  used     INTEGER NOT NULL DEFAULT 0,
  -- The app's request whose own prompt the passkey answered, or empty if it was another prompt.
  request  TEXT NOT NULL DEFAULT ''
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
  refresh BLOB UNIQUE,
  -- The thumbprint of the app's key without which the refresh token is worth nothing, or empty.
  key     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX grants_session ON grants (session);

-- Refresh tokens that have been used, kept as long as their grant. Using one again ends it.
CREATE TABLE used_refreshes (
  token   BLOB PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE
) STRICT;
CREATE INDEX used_refreshes_grant ON used_refreshes ("grant");

CREATE TABLE tokens (
  id      TEXT PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  expires INTEGER NOT NULL,
  -- As a grant's.
  key     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX tokens_grant ON tokens ("grant");

-- A machine's access to one app. It counts only while the account, its secret and its app access do.
CREATE TABLE machine_tokens (
  id      BLOB PRIMARY KEY,
  account TEXT NOT NULL,
  secret  TEXT NOT NULL,
  app     TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;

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

-- Sign-in requests that an app sent ahead (RFC 9126). A browser may open one until opens, and one person may answer it until
-- it expires. Answering deletes it.
CREATE TABLE pushed (
  id      TEXT PRIMARY KEY,
  app     TEXT NOT NULL,
  data    TEXT NOT NULL,
  opens   INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE INDEX pushed_expires ON pushed (expires);

-- What apps signed to prove themselves, kept until it would have expired, so that each works once.
CREATE TABLE proofs (
  id      TEXT PRIMARY KEY,
  expires INTEGER NOT NULL
) STRICT;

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

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT;

CREATE TABLE lines (
  id      TEXT PRIMARY KEY,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE ended (
  session TEXT PRIMARY KEY
) STRICT;

CREATE TABLE cutoffs (
  account TEXT PRIMARY KEY,
  line    INTEGER NOT NULL DEFAULT 0,
  access  INTEGER NOT NULL DEFAULT 0
) STRICT;
