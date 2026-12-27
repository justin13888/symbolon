-- What each other server said last of its version, and of what it can read, as JSON. One that says nothing, as 0.6, can read nothing new.
ALTER TABLE peers ADD COLUMN version TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN reads TEXT NOT NULL DEFAULT '[]';
