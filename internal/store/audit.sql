-- The audit trail. Each text is an entry of internal/trail as JSON, which has the hash of the text before. `trail` in meta is where it ends, so
-- that the next entry follows what was there even if someone deletes the last.
CREATE TABLE trail (
  number INTEGER PRIMARY KEY,
  time   INTEGER NOT NULL,
  text   TEXT NOT NULL
) STRICT;
CREATE INDEX trail_person ON trail (text ->> 'person');
CREATE INDEX trail_by ON trail (text ->> 'by') WHERE text ->> 'by' IS NOT NULL;
CREATE TRIGGER trail_stays BEFORE UPDATE ON trail BEGIN
  SELECT raise(ABORT, 'the trail only grows');
END;

-- What the triggers below saw, until a server puts it in the trail. A version that knows nothing of it can't, so there's a bound for
-- each person. `more` counts what's beyond, in the last of theirs.
CREATE TABLE noted (
  number INTEGER PRIMARY KEY,
  text   TEXT NOT NULL,
  more   INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX noted_person ON noted (text ->> 'person');
CREATE TRIGGER noted_bound BEFORE INSERT ON noted WHEN (SELECT count(*) FROM noted WHERE text ->> 'person' IS NEW.text ->> 'person') >= 1000 BEGIN
  UPDATE noted SET more = more + 1 WHERE number = (SELECT max(number) FROM noted WHERE text ->> 'person' IS NEW.text ->> 'person');
  SELECT raise(IGNORE);
END;

-- Whatever ended the session before its time.
CREATE TRIGGER sessions_note_end BEFORE DELETE ON sessions WHEN OLD.expires / 1000.0 > unixepoch('subsec') BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'session_closed', 'time', strftime('%Y-%m-%dT%H:%M:%fZ'),
    'person', OLD.person, 'session', OLD.id, 'device', OLD.device, 'passkey', hex(OLD.passkey)));
END;

-- A version without a trail shows as a gap. It updates its hash of the accounts when it starts and with every change of one, while this version
-- replaces that row instead, which is no update. If one has had this database before now, it may still run.
CREATE TRIGGER meta_note_older AFTER UPDATE ON meta WHEN NEW.key = 'written' BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'older_version', 'time', strftime('%Y-%m-%dT%H:%M:%fZ')));
END;
UPDATE meta SET value = value WHERE key = 'written';
