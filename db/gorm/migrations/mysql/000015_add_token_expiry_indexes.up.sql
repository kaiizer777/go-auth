-- MySQL DDL is non-transactional; if a statement fails mid-migration,
-- drop any partially created indexes below before re-running.
CREATE INDEX idx_verification_tokens_expires_at ON verification_tokens (expires_at);
CREATE INDEX idx_password_reset_tokens_expires_at ON password_reset_tokens (expires_at);
CREATE INDEX idx_two_factor_tokens_expires_at ON two_factor_tokens (expires_at);
