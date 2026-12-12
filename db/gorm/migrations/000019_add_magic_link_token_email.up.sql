-- Tokens minted before this column existed keep the empty default and can never
-- match an account address, so they fail closed instead of verifying any inbox.
ALTER TABLE magic_link_tokens ADD COLUMN email TEXT NOT NULL DEFAULT '';
