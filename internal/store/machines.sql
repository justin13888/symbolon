-- When each secret of a machine was last used here, by its hash. This server alone knows, and no other hears of it.
CREATE TABLE secret_uses (
  account TEXT NOT NULL,
  secret  TEXT NOT NULL,
  used    INTEGER NOT NULL,
  PRIMARY KEY (account, secret)
) STRICT;
