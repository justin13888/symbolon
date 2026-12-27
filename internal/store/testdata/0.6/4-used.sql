-- When a session was last used, at most a minute behind, or 0 if an older version made it.
ALTER TABLE sessions ADD COLUMN used INTEGER NOT NULL DEFAULT 0;
