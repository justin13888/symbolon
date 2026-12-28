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

-- What the triggers below saw, until a server puts it in the trail. A version that knows nothing of it can't, so there's a bound.
CREATE TABLE noted (
  number INTEGER PRIMARY KEY,
  text   TEXT NOT NULL
) STRICT;
CREATE TRIGGER noted_bound BEFORE INSERT ON noted WHEN (SELECT max(number) FROM noted) - (SELECT min(number) FROM noted) >= 9999 BEGIN
  SELECT raise(IGNORE);
END;

-- Whatever ended the session before its time.
CREATE TRIGGER sessions_note_end BEFORE DELETE ON sessions WHEN OLD.expires / 1000.0 > unixepoch('subsec') BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'session_closed', 'time', strftime('%Y-%m-%dT%H:%M:%fZ'),
    'person', OLD.person, 'session', OLD.id, 'device', OLD.device, 'passkey', hex(OLD.passkey)));
END;

-- The rest is what a version without a trail does. It names no device, doesn't say that it recorded an app, and updates its hash of the accounts
-- when it starts and with every change of one. This version replaces that row instead, which is no update.
CREATE TRIGGER sessions_note_older AFTER INSERT ON sessions WHEN NEW.device = '' BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'signed_in', 'time', strftime('%Y-%m-%dT%H:%M:%fZ'), 'older', json('true'),
    'person', NEW.person, 'session', NEW.id, 'passkey', hex(NEW.passkey), 'portal', json(CASE WHEN NEW.portal THEN 'true' ELSE 'false' END)));
END;
ALTER TABLE grants ADD COLUMN recorded INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER grants_note_older AFTER INSERT ON grants WHEN NOT NEW.recorded BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'app_opened', 'time', strftime('%Y-%m-%dT%H:%M:%fZ'), 'older', json('true'),
    'person', NEW.person, 'session', NEW.session, 'app', NEW.app));
END;
CREATE TRIGGER meta_note_older AFTER UPDATE ON meta WHEN NEW.key = 'written' BEGIN
  INSERT INTO noted (text) VALUES (json_object('event', 'older_version', 'time', strftime('%Y-%m-%dT%H:%M:%fZ'), 'older', json('true')));
END;
