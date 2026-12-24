-- The app's request whose own prompt the passkey answered, or empty if it was another prompt or an older version.
ALTER TABLE sessions ADD COLUMN request TEXT NOT NULL DEFAULT '';
