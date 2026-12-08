# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
