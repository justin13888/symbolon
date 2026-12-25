PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE passkeys (
  id         BLOB PRIMARY KEY,
  person     TEXT NOT NULL,
  name       TEXT NOT NULL,
  credential TEXT NOT NULL,
  created    INTEGER NOT NULL,
  used       INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO passkeys VALUES(X'd7a481881fc9c2979b392877f89214730e9aee45f91909a12ec8ba7d534d2d2d','1','','{"id":"16SBiB/JwpebOSh3+JIUcw6a7kX5GQmhLsi6fVNNLS0=","publicKey":"pQECAyYgASFYIJmhJ6t2nMj3/hrOCy5i0zP/dZYoVHOreurfyIJ8t8WUIlgggrVofsVcOIc+Fri7pB+4WFr2KXPMXHhWDRCdXP8dQmI=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"i6+Woyrbf/bIp45bkehbzA=="},"attestation":{}}',1798183925533,0);
INSERT INTO passkeys VALUES(X'7790713e1a6a54704c5885916e8903be83143cadbcbdc517570999d457f0ea15','2','','{"id":"d5BxPhpqVHBMWIWRbokDvoMUPK28vcUXVwmZ1Ffw6hU=","publicKey":"pQECAyYgASFYIIM2w9NgzBuuNlhX+lDSIrAiUsq4g+KrWSdvR9/QjjlRIlggkrCN6DN0fzCAG5ZwRyFzecmOwdjscp8K3N/SK3auBrk=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"JxG2VgLhrFqrpDRjSNDi6g=="},"attestation":{}}',1798183925595,1798183925922);
INSERT INTO passkeys VALUES(X'024d87a9e47cd64f8addbae181bea8491509f8f8cb777f874b3bbc1cb2c46c92','4','','{"id":"Ak2HqeR81k+K3brhgb6oSRUJ+PjLd3+HSzu8HLLEbJI=","publicKey":"pQECAyYgASFYILxt6JH/Tn9Uk8tf7dxAiUSCWBk9WoEt3IQ/sCBzrBFhIlggcD3alkLCUC9+cyBmlQx0XHySbX3L5+FQKAZVjUQQ97A=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"FDT6FnA71MfVU/BMlKtYvA=="},"attestation":{}}',1798183925718,0);
CREATE TABLE blocks (
  person  TEXT PRIMARY KEY,
  created INTEGER NOT NULL
) STRICT;
INSERT INTO blocks VALUES('3',1798183925802);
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
, used INTEGER NOT NULL DEFAULT 0, request TEXT NOT NULL DEFAULT '') STRICT;
INSERT INTO sessions VALUES('IWTW5AGG7CQ3TBGTITMCXUPYTC',X'c074ad70d3bf81bac5ac65e890923ebdb75de99b70ec424e145f983e7b6a0409',0,'2',X'7790713e1a6a54704c5885916e8903be83143cadbcbdc517570999d457f0ea15','Unknown browser',1798183925922,1798227125922,1798227125922,1798183925922,'');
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
CREATE TABLE tokens (
  id      TEXT PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  expires INTEGER NOT NULL
) STRICT;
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
CREATE TABLE ceremonies (
  id      TEXT PRIMARY KEY,
  browser BLOB NOT NULL,
  purpose TEXT NOT NULL,
  person  TEXT NOT NULL,
  data    TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE lines (
  id      TEXT PRIMARY KEY,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE ended (
  session TEXT PRIMARY KEY
) STRICT;
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT;
INSERT INTO meta VALUES('applied',1798183925802);
CREATE TABLE accounts (
  id       TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email    TEXT UNIQUE,
  data     TEXT NOT NULL
) STRICT;
INSERT INTO accounts VALUES('1','ada','ada@example.com','{"id":"1","username":"ada","name":"ada","email":"ada@example.com","admin":true}');
INSERT INTO accounts VALUES('2','ben','ben@example.com','{"id":"2","username":"ben","name":"ben","email":"ben@example.com","attributes":{"team":"engines"}}');
INSERT INTO accounts VALUES('3','cyd','cyd@example.com','{"id":"3","username":"cyd","name":"cyd","email":"cyd@example.com"}');
INSERT INTO accounts VALUES('4','dee','dee@example.com','{"id":"4","username":"dee","name":"dee","email":"dee@example.com"}');
CREATE TABLE machine_tokens (
  id      BLOB PRIMARY KEY,
  account TEXT NOT NULL,
  secret  TEXT NOT NULL,
  app     TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE cutoffs (
  account TEXT PRIMARY KEY,
  -- A line signed before this is refused.
  line    INTEGER NOT NULL DEFAULT 0,
  -- When all access last ended. A change of it ends access on the replica too.
  access  INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO cutoffs VALUES('3',0,1798183925792);
CREATE TABLE used_refreshes (
  token   BLOB PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE
) STRICT;
CREATE INDEX passkeys_person ON passkeys (person);
CREATE INDEX sessions_browser ON sessions (browser);
CREATE INDEX sessions_person ON sessions (person);
CREATE INDEX sessions_passkey ON sessions (passkey);
CREATE INDEX grants_session ON grants (session);
CREATE INDEX tokens_grant ON tokens ("grant");
CREATE INDEX requests_grant ON requests ("grant", expires);
CREATE INDEX ceremonies_person ON ceremonies (person, expires);
CREATE INDEX used_refreshes_grant ON used_refreshes ("grant");
COMMIT;
PRAGMA user_version = 5;
