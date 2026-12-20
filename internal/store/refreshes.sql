-- Refresh tokens that have been used, kept as long as their grant. Using one again ends it.
CREATE TABLE used_refreshes (
  token   BLOB PRIMARY KEY,
  "grant" TEXT NOT NULL REFERENCES grants ON DELETE CASCADE
) STRICT;
CREATE INDEX used_refreshes_grant ON used_refreshes ("grant");
