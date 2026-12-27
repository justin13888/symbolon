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

-- The thumbprint of the app's key without which a token is worth nothing, or empty. A grant's is for its refresh token.
ALTER TABLE grants ADD COLUMN key TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN key TEXT NOT NULL DEFAULT '';
