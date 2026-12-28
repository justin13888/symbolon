-- Beta: which devices at several sites are one browser. It's only ever shown, and nobody gets in or stays out by it.

-- Names the client certificate that the browser showed at the last sign-in, to this person alone, or empty.
ALTER TABLE devices ADD COLUMN certificate TEXT NOT NULL DEFAULT '';

-- What a portal session has begun to join: the server's name, a space and a value that's good for one use until then.
ALTER TABLE sessions ADD COLUMN joining TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN joining_until INTEGER NOT NULL DEFAULT 0;

-- One end of each join. Both have the same mark, and only the portal's knows that they belong together.
CREATE TABLE joins (
  device TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  -- The name of the server at the other end.
  server TEXT NOT NULL,
  portal INTEGER NOT NULL,
  mark   TEXT NOT NULL,
  PRIMARY KEY (device, server)
) STRICT;
