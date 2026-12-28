-- Beta: what tells that devices at several sites are one browser. It's only ever shown, and nobody gets in or stays out by it. So nothing else
-- refers to this table, nor it to anything: whatever is wrong with it ends or stops nothing.
CREATE TABLE joins (
  device TEXT NOT NULL,
  -- The name of the server at the other end of a join, or empty for the client certificate that the browser showed at the last sign-in.
  server TEXT NOT NULL,
  -- Whether this is the portal's end. Only that one knows which two belong together.
  portal INTEGER NOT NULL,
  -- When the sign-in was that recorded this. A certificate counts only from the device's last one.
  signed_in INTEGER NOT NULL,
  -- The same at both ends, or for the same certificate and person. Empty for none.
  mark   TEXT NOT NULL,
  PRIMARY KEY (device, server)
) STRICT;
