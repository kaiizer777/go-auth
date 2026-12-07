---
"go-auth": minor
---

Add `DeleteExpired` / `DeleteExpiredTwoFactorTokens` methods to `VerificationTokenStore`, `PasswordResetTokenStore`, and `TOTPChallengeStore` across all store adapters, along with `expires_at` purge indexes for `verification_tokens` and `password_reset_tokens` in PostgreSQL and MySQL migrations.
