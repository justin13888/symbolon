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
  waits    INTEGER NOT NULL
) STRICT;

-- Another server's sessions that it has been asked to end.
CREATE TABLE endings (
  peer    TEXT NOT NULL,
  session TEXT NOT NULL,
  PRIMARY KEY (peer, session)
) STRICT;
