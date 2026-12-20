-- Accounts come from signed lines only. data is the whole account as JSON; email is in lowercase.
CREATE TABLE accounts (
  id       TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email    TEXT UNIQUE,
  data     TEXT NOT NULL
) STRICT;

-- A machine's access to one app. It counts only while the account, its secret and its app access do.
CREATE TABLE machine_tokens (
  id      BLOB PRIMARY KEY,
  account TEXT NOT NULL,
  secret  TEXT NOT NULL,
  app     TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;

-- Where an account's past ends, kept even once it's removed, so that nothing old can bring it back.
CREATE TABLE cutoffs (
  account TEXT PRIMARY KEY,
  -- A line signed before this is refused.
  line    INTEGER NOT NULL DEFAULT 0,
  -- When all access last ended. A change of it ends access on the replica too.
  access  INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Accounts used to be in a file, so these belong to nobody yet. A new account starts with nothing.
DELETE FROM passkeys;
DELETE FROM blocks;
