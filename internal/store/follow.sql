-- What the other servers say of their audit trails. This server's own is in another table, so nothing that one of them sends can touch it.
--
-- `place` is the trail.End of what this server has of a peer's, `said` the newest message without entries, and `heard` when that came. `copied`
-- is 1 while the peer sends its entries too. `alarmed` is 1 after an alarm, until an entry comes that isn't the same as its copy. `newest` is
-- when the last entry that it sent since it was at the start had happened, and `size` what the copies take.
CREATE TABLE followed (
  peer    TEXT PRIMARY KEY,
  place   TEXT NOT NULL,
  said    TEXT NOT NULL,
  heard   INTEGER NOT NULL,
  copied  INTEGER NOT NULL,
  alarmed INTEGER NOT NULL,
  newest  INTEGER NOT NULL DEFAULT 0,
  size    INTEGER NOT NULL DEFAULT 0
) STRICT;

-- A peer had written no entry with this number or a later one before this time. So nobody can say too early that those have expired.
CREATE TABLE marks (
  peer   TEXT NOT NULL,
  number INTEGER NOT NULL,
  time   INTEGER NOT NULL,
  PRIMARY KEY (peer, number)
) STRICT, WITHOUT ROWID;

-- What a peer signed before and after each time that its trail wasn't the same any more, as in `said`. The two contradict each other.
CREATE TABLE disputed (
  id   INTEGER PRIMARY KEY,
  peer TEXT NOT NULL,
  time INTEGER NOT NULL,
  was  TEXT NOT NULL,
  now  TEXT NOT NULL
) STRICT;

-- The entries, as they came. If a peer writes one again, both stay.
CREATE TABLE copies (
  id     INTEGER PRIMARY KEY,
  peer   TEXT NOT NULL,
  number INTEGER NOT NULL,
  hash   BLOB NOT NULL,
  time   INTEGER NOT NULL,
  text   TEXT NOT NULL,
  UNIQUE (peer, number, hash)
) STRICT;
CREATE INDEX copies_time ON copies (time);
CREATE TRIGGER copies_stay BEFORE UPDATE ON copies BEGIN
  SELECT raise(ABORT, 'copies are only added');
END;
-- 200 is about what a row takes beside its text.
CREATE TRIGGER copies_grow AFTER INSERT ON copies BEGIN
  UPDATE followed SET size = size + length(NEW.text) + 200 WHERE peer = NEW.peer;
END;
CREATE TRIGGER copies_shrink AFTER DELETE ON copies BEGIN
  UPDATE followed SET size = size - length(OLD.text) - 200 WHERE peer = OLD.peer;
END;
