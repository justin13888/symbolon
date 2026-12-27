-- Lines of a later version, as another server sent them. Only their signature was checked, so a version that can read one must still
-- verify it. They aren't in signed, where 0.6 would refuse to start on one.
CREATE TABLE later (
  text TEXT PRIMARY KEY
) STRICT;
