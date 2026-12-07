---
"go-auth": minor
---

Add `DeleteExpired` / `DeleteExpiredTwoFactorTokens` methods to `VerificationTokenStore`, `PasswordResetTokenStore`, and `TOTPChallengeStore` across all store adapters, along with `expires_at` purge indexes for `verification_tokens`, `password_reset_tokens`, and `two_factor_tokens` in PostgreSQL and MySQL migrations.
