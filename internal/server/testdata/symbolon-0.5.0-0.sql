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
INSERT INTO passkeys VALUES(X'f19e8d8e2720ef1065591e9a62eba8e6324479456df95596af90a9161312109b','1','New passkey','{"id":"8Z6Njicg7xBlWR6aYuuo5jJEeUVt+VWWr5CpFhMSEJs=","publicKey":"pQECAyYgASFYIKE2Clx+kn5enF1qUTg6doi5IlYenKMHJcslXlgNoyuKIlggVnYJeW/msAP5QAVwSu5xE0ddlqLF434IPjPcveXcGuY=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"RfzfuJTkCVlflFGknXim0A=="},"attestation":{}}',1798183928329,1798183928677);
INSERT INTO passkeys VALUES(X'dc819a26856a795e0d87e375d61f20071f67d417dd09b3f1f02f3b7870d43d1b','2','New passkey','{"id":"3IGaJoVqeV4Nh+N11h8gBx9n1BfdCbPx8C87eHDUPRs=","publicKey":"pQECAyYgASFYILVhcB+Nen6JCyjGccWgpkVqZxtJIObywAgHivXKdIEgIlgg36a0SicrElQv1zWKy2aIIap9J+k2FFdepiW42XPASpg=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"HvL/e56hAceQUMzcV4QiJQ=="},"attestation":{}}',1798183928389,0);
INSERT INTO passkeys VALUES(X'79591a3744c2836fb772b2639b913e0007760aae0bb4a9936829cca284ba835f','3','New passkey','{"id":"eVkaN0TCg2+3crJjm5E+AAd2Cq4LtKmTaCnMooS6g18=","publicKey":"pQECAyYgASFYIEvxUm2WJMc5Ss68dL6VpyO3rmVYo9VWUfCn+QVHNcw9Ilgg3E82QrRsO+OpGWH9uXEIZckuedUfZXJAaM/cppt9gNo=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"r30D+qrtaeekde79hFZxUg=="},"attestation":{}}',1798183928451,0);
INSERT INTO passkeys VALUES(X'4f6a414b5331a4d065a5534d4219226111a0f1ae5aed125ed784cf9eceaf1f43','4','New passkey','{"id":"T2pBS1MxpNBlpVNNQhkiYRGg8a5a7RJe14TPns6vH0M=","publicKey":"pQECAyYgASFYIKpK32NtWwOI1zUpOG0ZzwNlrI2xpkX9Y3mUSJiX0I8LIlggdCmM8EsdZu19c0NeEUNtZrgPiTn4GvFmieqYwRDHDQs=","transport":["internal"],"flags":{"userPresent":true,"userVerified":true,"backupEligible":false,"backupState":false},"authenticator":{"AAGUID":"U9kqiHkYzT0qICM8zfMfbA=="},"attestation":{}}',1798183928511,0);
CREATE TABLE blocks (
  person  TEXT PRIMARY KEY,
  created INTEGER NOT NULL
) STRICT;
INSERT INTO blocks VALUES('3',1798183928590);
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
INSERT INTO sessions VALUES('EGITM7HV45TXLOLJAPTT5SNJM5',X'475a317f688dda8141a184d80e677f738f0b2e3bb7d1da13215d3fb81a128c30',0,'1',X'f19e8d8e2720ef1065591e9a62eba8e6324479456df95596af90a9161312109b','Unknown browser',1798183928637,1798227128637,1798227128637,1798183928637,'');
INSERT INTO sessions VALUES('C6DKXT2SS5E53TD6Z4LX64NFRA',X'c9cdefb513e7f48f31358a0cee2266424f40c9efa071de0c2007a1a2b4999ae3',1,'1',X'f19e8d8e2720ef1065591e9a62eba8e6324479456df95596af90a9161312109b','Unknown browser',1798183928677,1798227128677,1798227128677,1798183928677,'');
CREATE TABLE grants (
  id      TEXT PRIMARY KEY,
  session TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
  person  TEXT NOT NULL,
  app     TEXT NOT NULL,
  scopes  TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  refresh BLOB UNIQUE
, key TEXT NOT NULL DEFAULT '') STRICT;
CREATE TABLE tokens (
  id      TEXT PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  expires INTEGER NOT NULL
, key TEXT NOT NULL DEFAULT '') STRICT;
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
INSERT INTO lines VALUES('7KML2VU4DQH5ISAEXYNXYHZC6J',1798270328181);
INSERT INTO lines VALUES('7BAV6YNSEBPJPDZEWE4JRQ47PC',1798270328210);
INSERT INTO lines VALUES('GUTS37UFTSS4R5XMMJ6NE3KCND',1798270328237);
INSERT INTO lines VALUES('Z2CMUXHSTB2KQSLIQPA3VKWFVB',1798270328265);
INSERT INTO lines VALUES('ZNNUBJZ6FWH2UTAHCPFMMT2QEJ',1798270328329);
INSERT INTO lines VALUES('6JJ67SYY2CWGS62K2BINNWDZ56',1798270328388);
INSERT INTO lines VALUES('RMP57IRORFGLV6IAMM6BZBYGAZ',1798270328451);
INSERT INTO lines VALUES('VHTIZY3SBEHTAMOPUPUCDAUYRK',1798270328511);
CREATE TABLE ended (
  session TEXT PRIMARY KEY
) STRICT;
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT;
INSERT INTO meta VALUES('changed',1798183928590);
INSERT INTO meta VALUES('delivered',1798183928599);
INSERT INTO meta VALUES('replica_holds','31fe1d934ff49119');
INSERT INTO meta VALUES('replica_sessions','null');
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
INSERT INTO cutoffs VALUES('1',1798183928000,0);
INSERT INTO cutoffs VALUES('2',1798183928000,0);
INSERT INTO cutoffs VALUES('3',1798183928590,1798183928590);
INSERT INTO cutoffs VALUES('4',1798183928000,0);
CREATE TABLE used_refreshes (
  token   BLOB PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE
) STRICT;
CREATE TABLE pushed (
  id      TEXT PRIMARY KEY,
  app     TEXT NOT NULL,
  data    TEXT NOT NULL,
  opens   INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE proofs (
  id      TEXT PRIMARY KEY,
  expires INTEGER NOT NULL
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
CREATE INDEX pushed_expires ON pushed (expires);
COMMIT;
PRAGMA user_version = 6;
