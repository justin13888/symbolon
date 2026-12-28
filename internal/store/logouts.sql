-- Which apps each person signed in to, and with which session. The row with an empty session stays after all of theirs have ended, since the
-- app may still have one of its own.
CREATE TABLE visits (
  person  TEXT NOT NULL,
  app     TEXT NOT NULL,
  session TEXT NOT NULL,
  PRIMARY KEY (person, app, session)
) STRICT;
CREATE INDEX visits_session ON visits (session);

-- Whom an app must still be told about: that a session ended, or if that's empty, that all of the person's did.
CREATE TABLE logouts (
  person  TEXT NOT NULL,
  app     TEXT NOT NULL,
  session TEXT NOT NULL,
  expires INTEGER NOT NULL,
  -- How often a server has tried, and when one may again.
  tries   INTEGER NOT NULL DEFAULT 0,
  next    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (person, app, session)
) STRICT;

INSERT INTO visits SELECT person, app, session FROM grants UNION SELECT person, app, '' FROM grants;

-- These fill both tables, whatever ends a session, also in a version that knows nothing of them. An app has three days to be back.
CREATE TRIGGER grants_visit AFTER INSERT ON grants BEGIN
  INSERT INTO visits VALUES (NEW.person, NEW.app, NEW.session), (NEW.person, NEW.app, '') ON CONFLICT DO NOTHING;
END;

-- One that expired by itself was as long as the app was meant to have it.
CREATE TRIGGER sessions_end BEFORE DELETE ON sessions BEGIN
  INSERT INTO logouts (person, app, session, expires)
    SELECT person, app, session, (unixepoch() + 3 * 86400) * 1000 FROM visits WHERE session = OLD.id AND OLD.expires / 1000.0 > unixepoch('subsec')
    ON CONFLICT DO NOTHING;
  DELETE FROM visits WHERE session = OLD.id;
  -- Those of apps that can't be told. A server deletes the others, and says so.
  DELETE FROM logouts WHERE expires < (unixepoch() - 86400) * 1000;
END;

-- Also a block that was lifted before this server heard of it.
CREATE TRIGGER refusals_end AFTER INSERT ON refusals WHEN NEW.kind = 'block' BEGIN
  INSERT INTO logouts (person, app, session, expires)
    SELECT person, app, '', (unixepoch() + 3 * 86400) * 1000 FROM visits WHERE person = NEW.account AND session = ''
    ON CONFLICT DO UPDATE SET expires = excluded.expires, tries = 0, next = 0;
END;

-- An account that's gone.
CREATE TRIGGER visits_end AFTER DELETE ON visits WHEN OLD.session = '' BEGIN
  INSERT INTO logouts (person, app, session, expires) VALUES (OLD.person, OLD.app, '', (unixepoch() + 3 * 86400) * 1000)
    ON CONFLICT DO UPDATE SET expires = excluded.expires, tries = 0, next = 0;
END;
