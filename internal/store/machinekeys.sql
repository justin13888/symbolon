-- The key that a machine's token works only with, as in tokens. For such a token, `secret` holds the key that the machine proved itself with, as
-- its account has it. A version without this column takes that for a secret that's gone, and so the token for nothing, not for one that works
-- without its key.
ALTER TABLE machine_tokens ADD COLUMN key TEXT NOT NULL DEFAULT '';
