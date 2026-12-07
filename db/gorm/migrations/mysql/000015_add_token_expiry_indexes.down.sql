-- MySQL DDL is non-transactional; if a statement fails mid-rollback,
-- drop any remaining indexes manually before re-running.
DROP INDEX idx_two_factor_tokens_expires_at ON two_factor_tokens;
DROP INDEX idx_password_reset_tokens_expires_at ON password_reset_tokens;
DROP INDEX idx_verification_tokens_expires_at ON verification_tokens;
