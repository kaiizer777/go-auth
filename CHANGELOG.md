# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.5.0] - 2026-12-11

### Breaking Changes

- Argon2id memory is now capped at 262144 KiB and time at 10 in config validation, matching the limits hashing enforces, so larger values are rejected at startup instead of failing on the first password hash.

- Argon2id parallelism is now capped at 16 in config validation, matching the limit hashing enforces, so larger values are rejected at startup instead of failing on the first password hash.

- Argon2id salt length is now capped at 64 bytes and key length at 128 bytes in hashing and config validation, so larger values are rejected instead of producing unverifiable hashes or unbounded allocations.

- Signup, password reset, and resend verification no longer return `EMAIL_DISPATCH_FAILED` when the email cannot be queued. A dispatch failure now returns the same generic success as an unknown or already-registered address, so the response cannot reveal the account state. Account and token creation are unchanged, and dispatch failures remain in the dispatcher logs.

- `email.Dispatcher` and `auth.EmailDispatcher` dispatch methods now return an `error`: queue overflow, saturation timeout, and send failures surface to the caller instead of a silent drop. Dispatch on a closed dispatcher reports `INTERNAL_ERROR` and dispatch with no hook configured reports `EMAIL_HOOK_NIL`. Under saturation, async dispatch waits up to `EmailDispatchTimeout` for a slot instead of dropping in the background.

- Client-IP extraction no longer returns an attacker-controlled forwarding-header hop when every hop in the chain is trusted; it falls back to the unspoofable socket peer instead. `Config.Validate` now rejects `0.0.0.0/0` and `::/0` in `TrustedProxies`, which previously marked every socket peer trusted and made forwarding headers globally spoofable.

- Removed the deprecated MongoDB compatibility layer: `config.MongoConfig`, the `Config.Mongo` field, the `DatabaseTypeMongo` constant, the `"mongo"` database-type string, and the `c.Mongo` fallback block in validation. Removed the deprecated `Config.SendVerificationEmail` and `Config.SendPasswordResetEmail` fields; configure `Config.EmailHooks` instead. Set `MongoDB`, `DatabaseTypeMongoDB`, and `EmailHooks` only.

- Password login for an unverified address now fails with the same generic `401 INVALID_CREDENTIALS` as a wrong password or an unknown account, instead of `403 EMAIL_NOT_VERIFIED`. Callers can no longer distinguish a correct-but-unverified password from a wrong one by status, code, or message.

- `crypto.SecretSealer.Open`, and therefore `totp.Crypto.Decrypt`, no longer accept pre-envelope `nonce||ciphertext||tag` TOTP secrets: a blob that is not a well-formed envelope now fails authentication for every owner, even when it was sealed with a key still present in the ring. Stored TOTP secrets must be envelopes; non-envelope rows no longer verify codes, confirm enrolment, or rewrap, and affected users must re-enrol. `totp.RewrapSecrets` remains for rotating envelopes between ring keys and aborts on any row it cannot open.

- `totp.NewServiceWithStore` no longer accepts a nil rate limiter as unlimited attempts: a nil limiter now falls back to a limiter built from the configured attempt window and maximum attempts (`AttemptWindow` / `MaxAttemptsPerWindow`, with their existing defaults). Embedders that passed a nil limiter expecting no throttling will now be rate-limited. `DisableTOTP` is now also throttled per user before any password or code check, and a rate-limited disable attempt no longer reaches credential verification or deletes the TOTP secret.

### Added

- Adds a self-service resend-verification endpoint for still-unverified addresses, recovering accounts stranded when signup mail fails to dispatch. `POST /auth/verify/resend` (plus alias `POST /api/auth/verify-email/resend`) rotates the verification token and re-sends the email; verified, nonexistent, and unverified addresses return the same generic 200 response. The endpoint carries dedicated account- and IP-tier rate limiters sized from the reset window so resend traffic cannot exhaust reset quota or vice versa.

### Fixed

- MongoDB duplicate-key errors are now classified by the collection and index named in the structured driver message, so a duplicate value containing `totp_secrets` or `provider_user_id` no longer selects the wrong sentinel error.

- Duplicate database errors are now classified by structured driver codes and the violated constraint name, so a duplicate value containing a foreign-key code no longer maps to the wrong sentinel error.

- OAuth unique-violation checks now classify by structured driver codes and anchored driver-code text, so a quoted user value containing `1062` or `23505` in an unrelated error no longer converges as a lost unique race.

- TOTP replay checks now classify by domain sentinels, structured driver codes, and anchored driver-code text, so a quoted user value containing `1062`, `11000`, or `23505` in an unrelated error is no longer masked as a replayed code.

- OAuth state replay protection no longer evicts consumed tokens under flood: once the consumed-state map is full of unexpired entries, new logins are rejected until entries expire instead of silently re-admitting a consumed token.

- Successful login now resets both the account and IP rate-limit buckets, so a burned shared-NAT IP budget no longer locks legitimate users out after their own successful authentication.

- Trusted proxy entries that normalize to a catch-all, such as ::ffff:0.0.0.0/96, are now rejected at startup instead of trusting every IPv4 peer and letting clients rotate rate-limit keys via forwarding headers.

- The end-to-end and integration test harnesses now redact a `password` query parameter, in addition to userinfo passwords, from database URLs printed in failure and skip logs, so a query-carried credential no longer leaks into CI output.

- The end-to-end test harness now refuses a configured database URL whose database name does not end in `_test`, so running the suite with a generic application database URL exported can no longer migrate and truncate that database.

- The release command now refuses a changeset entry that begins with YAML frontmatter instead of copying it into `CHANGELOG.md`; remove the frontmatter block so the entry is description only.

- OAuth unique-violation checks now reject driver codes embedded at the end of a longer identifier, such as `xerror 1062:` or `xsqlstate 23505:`, so unrelated errors carrying those values no longer converge as a lost unique race.

- Exclusive TOTP secret reads inside a MongoDB transaction now fence on the secret document, so concurrent transactions from different instances serialize instead of both reading the same snapshot.

## [v0.4.0] - 2026-12-08

### Breaking Changes

- Remove raw verification and password reset token return values from `auth.Service.Signup` and `auth.Service.RequestPasswordReset`; tokens are delivered exclusively through the configured email dispatcher.

- Verification and password-reset emails now put the token in the URL fragment, and the bundled page script completes the exchange, so JavaScript is required. Links issued before the upgrade are no longer read; their tokens expire within the token lifetime (default 30 minutes).

- `DefaultConfig()` now requires email verification for password login: an account
  must verify its address before a correct password can create a session. The
  previous behaviour is preserved by setting `RequireEmailVerification` to `false`;
  that value is honored, and validation logs a warning because the zero value also
  means `false`.

- Replaced `UserStore.GetByIDForUpdate` and `TOTPSecretStore.GetSecretByUserIDForUpdate` with backend-agnostic `GetByIDExclusive` and `GetSecretByUserIDExclusive` methods, removed MongoDB read-path `updated_at` mutations, and rejected `AllowNonTransactionalMongo=true` with `ErrInvalidConfig` in `db/mongo`.

- Microsoft OAuth must now name a tenant. An enabled Microsoft provider with an
  empty tenant fails validation instead of silently defaulting to `common`; set
  `common`, `organizations`, `consumers`, a tenant GUID, or a tenant domain to keep
  the provider. Note that naming `common` or `organizations` with an empty
  `TrustedTenants` trusts every tenant that authority admits, including personal
  accounts for `common`.

- `oauthmock`: renamed `XIdP` and `NewXIdP` to `XIDP` and `NewXIDP`, matching the other IDP doubles.

- Preserve `appErr.code` on 500 responses in `autherr.WriteJSON` while masking `message` to `"internal server error"`, and emit constant HTTP status text for non-500 responses.

- Split persistence models into `db/gorm` and request/response DTOs into `auth` and `handler`, leaving `db` with pure domain types.

- Remove unused MFA exports (`CodeMFARequired`, `CodeMFAInvalidCode`, `ErrMFARequired`, `ErrMFAInvalidCode`).

- Replace `*db.User` with `*db.UserView` on `auth.Service` (`Signup`, `Login`, `VerifyEmail`, `ResetPassword`) and `totp.Service` (`ConsumeChallengeToken`) so `PasswordHash` is never exposed on service return surfaces.

- `SessionCookieSecure=false` remains supported for plain-HTTP local development.
  It removes `Secure` from the session cookie (issue, rotation, logout), the CSRF
  cookie (issue, rotation, clearing), and the OAuth state cookie on GET-redirect
  flows; a state cookie that resolves to `SameSite=None` (Apple `form_post`) keeps
  `Secure`. That is unsafe anywhere except localhost.

- Signup against an already-registered address is a silent no-op: it returns the same generic response as a new registration and never modifies the existing account.

- Change `CredentialVersion` from `int` to `uint32` on `db.User`, `db.UserView`, `db.Session`, `session.Session`, `session.Service.CreateSession`, and `handler.AuthSessionService.CreateSession` across domain, session, and storage adapters.

### Added

- Add proxy-aware `IPResolver` in `ratelimit` and wire `TrustedProxies` into HTTP handlers for client IP extraction.

- Add `DeleteExpired` / `DeleteExpiredTwoFactorTokens` methods to `VerificationTokenStore`, `PasswordResetTokenStore`, and `TOTPChallengeStore` across all store adapters, along with `expires_at` purge indexes for `verification_tokens` and `password_reset_tokens` in PostgreSQL and MySQL migrations.

- Add `TrustedProxies` configuration option with IP address and CIDR range validation.

- Add `ratelimit.RateLimiter` interface, `goauth` custom limiter options (`WithRateLimiters`, `WithIPRateLimiters`, `WithOAuthIPLimiter`, `WithTOTPLimiter`), and `ratelimit.RateLimiter` support across `handler` options (`WithRateLimiters`, `WithIPRateLimiters`, `WithOAuthIPLimiters`, `WithTOTPLimiter`, `WithAuthLimiters`, `WithAuthIPLimiters`) plus `handler.WithIPResolver` and `handler.WithAuthIPResolver` (`Auth.Close` closes only library-owned default limiters).

- Add `TrustedProxyHeader` configuration option (`""`, `"X-Forwarded-For"`, or `"Forwarded"`) with `ratelimit.ProxyHeader` constants (`ProxyHeaderAuto`, `ProxyHeaderXForwardedFor`, `ProxyHeaderForwarded`) and `ratelimit.NewIPResolverWithHeader`.

- Mount token-free email link landing and script endpoints (`GET /auth/verify/email`, `GET /auth/password/reset`, `GET /auth/email-link.js`) and expose `Handler.ServeEmailVerificationLanding`, `Handler.ServePasswordResetLanding`, and `Handler.ServeEmailLinkScript`.

- Export `session.HashID`, `oauth.SafeRedirect`, and `(*oauth.AppleProvider).VerifyIDToken` (implementing `oauth.OIDCProvider`).

### Fixed

- Pin `golangci/golangci-lint-action` by commit SHA, pin `golangci-lint` (`v2.11.4`) and `govulncheck` (`v1.1.4`), and pass explicit root `.golangci.yml` paths for submodule lint runs in `.github/workflows/ci.yml`.

- Unify the CSRF bearer/cookie transport exemption contract across `csrf` and `handler`, require `X-Auth-Type: bearer` header (not query parameter) for bearer session creation in `Login` and TOTP flows, and enforce `Authorization`-first transport binding in `AuthHandler.Logout`.

- Map `CodeDatabaseUnsupported` to HTTP 500 (`http.StatusInternalServerError`).

- Add executable JavaScript proof for `/auth/email-link.js` using `goja` in `handler/handler_test.go`, covering fragment stripping, verification click, password-reset rejection, and missing-token handling.

- Set minimum Go toolchain directive to `go 1.26.0` across `go.mod`, `db/gorm/go.mod`, `db/mongo/go.mod`, and `tests/go.mod`, while `.github/workflows/ci.yml` runs Go `1.26.11`.

- Return `autherr.CodeInvalidConfig` from `gormstore.Connect` when `cfg.DatabaseType` is `config.DatabaseTypeMongo` or any unsupported value instead of falling through to PostgreSQL.

- Remove `CREATE EXTENSION IF NOT EXISTS "uuid-ossp"` and replace `DEFAULT uuid_generate_v4()` with `DEFAULT gen_random_uuid()` across `db/gorm/migrations/000001_create_users.up.sql`, `000002_create_sessions.up.sql`, `000007_create_oauth_accounts.up.sql`, and `000008_create_totp.up.sql` so managed PostgreSQL deployments without `CREATE EXTENSION` privileges can boot cleanly.

- Move MongoDB driver error details in `MongoStore.Transaction` 501 `CodeTransactionUnsupported` responses from `Error.message` to `Error.cause`.

- Harden OAuth redirect sanitization, Apple OIDC nonce verification, and state replay bounds.

- Cap the built-in rate limiter at `maxEntries` tracked keys and reject new keys when bounded probes find no expired entry.

- Equalize `RequestPasswordReset` unknown-email branch transaction work (row lock, token delete, token generation, and index lookup) with the known-email branch to reduce account-enumeration timing differences.

- Add a 100 ms minimum response-time floor in `Signup` (unless context cancellation ends the wait) across existing-user, claimed-email, concurrent-signup, and new-user paths to mitigate response-timing differences, and remove redundant `HashPassword` calls on post-hash failure paths (`ErrEmailClaimed` and concurrent signup).

- Add `secret_kid` to `TOTPSecret` / `totp_secrets` for TOTP key-ID tracking and fix GORM `AutoMigrate` dialect-specific column types and unique index creation across MySQL, PostgreSQL, and SQLite.

- Reuse `session.HashID` in `authService.Logout`.

- Documented `UserStore.Update` as a full replacement of mutable user fields (`Email`, `PasswordHash`, `CredentialVersion`, `EmailVerified`, `UpdatedAt`) where callers set `UpdatedAt` and implementations persist it as provided, leaving `ID` and `CreatedAt` unchanged across all storage adapters. Updated `db/mongo` `UserStore.Update` to preserve caller-supplied `UpdatedAt` without mutating the input struct and to return `CodeUserNotFound` (`ErrNotFound`) when `MatchedCount == 0`.
