# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.7.0] - 2026-12-20

### Breaking Changes

- goauth.Auth no longer exposes mutable service fields; services are reached through AuthService(), SessionService(), UserService(), AuditService(), PasskeyService(), MagicLinkService(), Handler(), and SessionHandler(). Unconfigured accessors return non-nil fail-closed stubs carrying CodeInvalidConfig instead of nil, and PurgeExpiredSessions returns an error when the session service is unconfigured. passkey.Service is now an interface with an unexported implementation, and totp.Service declares RetryAfter.

- `config.Config` now groups its settings under the nested `Password`, `Session`, `CSRF` and `RateLimit` fields instead of flat top-level fields. OAuth provider settings now use per-provider shapes: `ProviderConfig.Apple`, `ProviderConfig.Entra` and `ProviderConfig.Facebook` replace the flat provider fields. The dead `MongoDBConfig.AllowNonTransactionalMongo` flag is removed.

- The zero value of `config.Config` is now secure: `RequireEmailVerification`, `SessionCookieSecure`, `SecurityHeaders.EnableHSTS` and `SecurityHeaders.HSTSIncludeSubdomains` are replaced by the `Disable*` opt-outs `DisableEmailVerification`, `DisableSessionCookieSecure`, `DisableHSTS` and `DisableHSTSIncludeSubdomains`. `ProviderConfig.ClientSecret` and `ProviderConfig.PrivateKey` are now excluded from JSON marshaling.

- The 54 rate-limiter options on the root Auth facade and the handler package are replaced by one ratelimit.RateLimiters struct passed to WithRateLimiters at each layer, and the magic-link email and IP limiters are now customizable through it.

- `handler.RawSessionIDFromContext` is removed; the raw session token is no longer exposed through request context, so callers holding request context use `handler.SessionIDFromContext` for the session identifier.

- `db.Store` is now a composition of capability interfaces (`CoreStore`, `OAuthStore`, `TwoFactorStore`, `AccountStore`, `MagicLinkBackingStore`, `PasskeyStore`, `AuditStore`). `goauth.NewWithStore` and `Auth.Store` take and return `db.CoreStore`, `handler.WithStore` takes a `Pinger`, and the `auth`, `session`, `user`, `audit`, `oauth`, `totp`, `passkey`, and `magiclink` service constructors require only the bundle they use. Optional features fail closed at boot with `CodeDatabaseError` when the store lacks their bundle.

- Removes the duplicate `autherr` alias sentinels (`ErrInvalidCookieName`, `ErrInvalidCookiePath`, `ErrInvalidCookieDomain`, `ErrInvalidSession`) and the `autherr.WriteHTTP` forwarder in favour of the canonical sentinels and `autherr.WriteJSON`. `SessionStore.Delete`, `SessionStore.DeleteByUserID`, `SessionStore.DeleteExpiredByUserID`, `VerificationTokenStore.DeleteByUserID` and `PasswordResetTokenStore.DeleteByUserID` now return `(int64, error)`. Constructing a service with a nil store now fails with `CodeInvalidConfig` instead of `CodeDatabaseError`.

### Added

- Document that `github.com/google/uuid` (`uuid.UUID`) is intentionally retained as the public identifier type for v1.

### Fixed

- Corrected the Auth struct field comments to name the current fields and their public accessors (Handler() and MagicLinkService()) instead of removed exported fields.

- The SessionHandler fail-closed test no longer asserts a GetCurrentSession 401 that came from the missing-context guard and never reached the session stub; the nil-service Logout and ListSessions assertions remain.

- Passing a nil error to autherr.WriteJSON and calling HTTPStatus() on a nil *autherr.Error now produce a 500 internal-error response instead of 200 with an empty body.

- The quickstart API README now shows app.Handler() as a method call, matching the exported accessor.

- The INVALID_CONFIG error for rate limit windows now says they cannot be negative, matching the validator: negative values are rejected, while zero still selects the secure defaults (15m windows, 5m cleanup tick).

- Logging out through SessionHandler() on an unconfigured Auth now fails closed with an INVALID_CONFIG error instead of reporting a successful logout. A configured handler still clears the session and CSRF cookies and returns 200 when the request carries no session.

## [v0.6.0] - 2026-12-17

### Breaking Changes

- `SessionCookiePath` and `OAuth.StateCookiePath` values of `/auth` are now accepted, in addition to `/`. Paths that do not cover `/auth` are still rejected.

- `SessionCookiePath` and `OAuth.StateCookiePath` must now cover the mounted route family (`/auth`), which in practice means `/` (the default) or `/auth`; narrower paths such as `/auth/oauth` are now rejected at validation instead of silently dropping the cookie on the other routes. Deployments that previously set a narrower `SessionCookiePath` must expire the existing session cookie at its previous `Path` (and `Domain`, if set) or change `SessionCookieName` (forcing re-login); otherwise the stale more-specific cookie shadows the new cookie on that route family until it expires.

- User and audit handler error responses now use the canonical `{"code","message"}` envelope via `autherr.WriteJSON`, replacing ad-hoc `{"error"}` bodies. HTTP statuses are preserved through the existing code mapping, and messages are the canonical status texts.

- Removed the 36 `/api/auth/*` routes. Requests to those paths now return a `404` `NOT_FOUND` response. The `/auth/*` routes are unchanged.

- Removed the `GET /sessions/me`, `DELETE /sessions/me`, `GET /sessions`, `DELETE /sessions`, and `POST /sessions/rotate` routes. Requests to these paths now return a `404` `NOT_FOUND` response; session routes remain available under `/auth`.

- Removed the exported `totp.HashBackupCodes` and `totp.VerifyAndConsumeBackupCode` functions. Backup-code hashing and verification are now handled by the TOTP service constructed with `totp.NewServiceWithStore`.

- `NewUserHandler` and `NewAuditHandler` no longer accept a `config.Config` parameter, which was never used.

- `totp.NewServiceWithStore` now requires `crypto.HashParams` as its third parameter, between `config.TOTPConfig` and `Limiter`, and validates them at construction, returning `CodeInvalidConfig` for invalid parameters. Backup-code hashing and dummy-hash verification use those per-service parameters, so separate `Auth` instances no longer share process-wide Argon2 state.

- `user.Service` `UpdateProfile` and `DeleteAccount` now take client IP and user-agent parameters, and `NewUserHandler` now takes an IP resolver. Callers must pass the resolved client IP and the request user agent so audit entries record who performed the operation.

### Added

- Account deletion gains dedicated per-user and per-IP rate limiters (defaults sized like the existing endpoint families, no new config surface), with root and handler options to supply custom limiters; blocked requests return 429 before any store work.

- Audit log listing accepts an `offset` query parameter for paging beyond the first page.

- Add Passkeys / WebAuthn passwordless authentication support, including registration and login ceremonies, credential management endpoints, GORM/MongoDB/SQL storage adapters, and security audit/hook integration.

- Add typed lifecycle hooks (`hooks.Hooks`, `WithHooks`, `WithHookMode`) with blocking and bounded non-blocking dispatchers across auth, OAuth, TOTP, session, and HTTP login failure flows, drained on `Auth.Close()`.

- Add passwordless magic link authentication with anti-enumeration initiation, single-use token verification, TOTP 2FA handoff, rate limiting, and fragment-based landing shell. Mailbox proof rechecks the token address and prior completion inside the transaction. Dispatch failures log only a safe code and error type. Terminal TOTP challenge errors ask for a new magic link.

- Added `openapi.yaml` at the repository root describing the `/auth/*` route family and `GET /health`, with the canonical `{"code","message"}` error schema; a handler test freezes the specification's operations against the registered route surface.

- Profile updates gain dedicated per-user and per-IP rate limiters (defaults sized like signup, no new config surface), with root and handler options to supply custom limiters; blocked requests return 429 before any store work.

- Add a runnable `examples/quickstart-api` example: a single-file API wired against Postgres via the GORM store, with docker compose setup, documented CSRF/cookie flows, and a CI build-and-vet check for the example module.

- `config.Config` gains a `RequestTimeout` setting (default 30s, validated range 1s–60s) bounding request execution in the default handler chain, with expired requests receiving a 503 timeout response (#203).

- Session endpoints gain dedicated per-user and per-IP rate limiters (defaults sized like signup, no new config surface), with root and handler options to supply custom limiters; blocked requests return 429 with Retry-After before any store work, and throttled logout or invalidate-all do not clear cookies.

- Add self-service user management and security audit log APIs, stores, and HTTP endpoints behind session authentication and CSRF protection.

### Fixed

- Successful account deletion now clears the session and CSRF cookies, matching logout; `UserHandler` gains a config option (defaulted) so the correct cookie names are expired.

- Audit log stores now return a validation error when creating a nil entry instead of silently succeeding or panicking.

- Audit recording now rejects entries with a nil user ID or with an event type, IP address, or user agent longer than 128, 64, or 512 bytes, before any store call, consistently on every backend instead of failing only where the column enforces the limit.

- Audit log listing returns an empty JSON array instead of `null` when there are no results.

- Audit log stores now reject a list filter with no user ID instead of returning every user's rows, matching the service contract.

- Listing audit logs now sends a Cache-Control no-store header so audit rows are never cached.

- Audit log listing now rejects offsets above the maximum bound and clamps them in the service layer so stores never receive an unbounded offset.

- Listing audit logs is now rate limited per user and per IP so authenticated polling cannot run unbounded.

- Remove the default value from the audit log `metadata` TEXT column in the GORM model, so AutoMigrate no longer fails on MySQL, which rejects defaults on TEXT columns.

- Cookie login responses now send Cache-Control no-store on every outcome so responses carrying a CSRF token are never cached.

- Cookie writers and handler construction now fall back to Path "/" for invalid or non-covering session and OAuth state cookie paths, so directly constructed handlers no longer emit cookies browsers withhold from the auth routes.

- Protected routes now authenticate before CSRF validation, so unauthenticated requests return the authentication failure instead of a CSRF error.

- Unsafe requests now reject a present Origin, or Referer-derived origin when Origin is absent, that matches neither AllowedOrigins nor the request host.

- The default handler chain now recovers panics from handlers and returns the generic internal-error response instead of dropping the connection (#202).

- A successful email change now deletes all outstanding email-verification and password-reset tokens for the account in the same transaction, so tokens mailed to the old address can no longer be used.

- A successful email change now revokes every existing session for the account and bumps the credential version in the same transaction, so sessions minted before the change (including any minted concurrently) stop working.

- GORM user deletion now sweeps every user-owned child row (OAuth accounts, TOTP secrets and used codes, verification and reset tokens, two-factor tokens, sessions, claims) in the delete transaction, matching Mongo and memstore on schemas without foreign-key cascades.

- The shared `decodeJSON` request decoder now rejects JSON bodies carrying undeclared fields with a validation error instead of silently ignoring them, so every handler using it (auth, magic link, TOTP) applies the same strict field checking.

- Fallback logout responses now send Cache-Control no-store so logout results are never cached.

- The fallback logout route is now rate limited per IP and per user so unauthenticated bearer spam cannot reach session lookups unbounded.

- The in-memory audit log store now rejects an entry whose ID already exists, like the database-backed stores.

- Passkey `BeginLogin` now decodes non-empty request bodies through the shared `decodeJSON` decoder instead of its own inline decoder, gaining unknown-field and trailing-data rejection; its body bound is now the shared decoder's 1 MiB limit instead of 4096 bytes, while an empty body still reaches the service with a zero-value email for discoverable-credential login.

- Listing passkey credentials now sends a Cache-Control no-store header so credential lists are never cached.

- Passkey credential list and delete endpoints are now rate limited per IP address and per user with a Retry-After response when the limit is exceeded, and delete responses send Cache-Control: no-store.

- Passkey registration endpoints are now rate limited per IP address and per user with a Retry-After response when the limit is exceeded.

- Profile handler responses now carry `Cache-Control: no-store`, including unauthenticated, validation, service-error, and rate-limit responses, so profile data is never stored by shared caches.

- Profile updates now reject request bodies carrying trailing data or no body at all with a 400 `VALIDATION_ERROR` response in the canonical error envelope, instead of ignoring trailing data or panicking on a nil body.

- Profile updates now carry the same 100ms minimum-response-time floor as signup on every outcome, so claimed-address probing through profile updates cannot run at database speed.

- Profile updates now validate the new address with the shared claimable-email rule before the old claim is released; addresses with surrounding whitespace are now rejected, matching signup.

- The quickstart API example's `/protected` handler fallback now writes the canonical `{"code","message"}` error envelope (`autherr.WriteJSON` with `autherr.ErrUnauthenticated`) instead of an ad-hoc `{"error":...}` body when a request reaches the handler without a user ID; ordinary unauthenticated requests are rejected by `RequireAuth` before the handler runs.

- The quickstart API server now sets `WriteTimeout` (90s) and `IdleTimeout` (120s) alongside its existing read deadlines, bounding response writes and idle keep-alive connections.

- Session rotate now logs CSRF cookie issuance failures instead of silently discarding them, while the response status and body remain unchanged.

- Add a route-surface enumeration test covering all 77 registrations, wiring variants, and middleware-class signatures.

- User and audit handlers no longer return internal error text; server failures return a generic message and known auth errors (including claimed-email and user-not-found) return their canonical HTTP status.

- Session cookie writers and reader now tolerate a nil or partial config by falling back to the default cookie name and a safe path instead of panicking or emitting unusable cookies.

- Session handler responses now carry `Cache-Control: no-store`, including guard/service errors and rate-limit responses, so session metadata and rotated bearer tokens are never stored by shared caches.

- TOTP status responses now carry `Cache-Control: no-store`, including unauthenticated, nil-service, and service-error responses, so second-factor state is never stored by shared caches.

- Passkey login, magic-link, and OAuth two-step flows now use separate per-step rate-limit keys, so completing one step no longer consumes the next step's quota.

- Profile-update and account-deletion audit entries are now validated and written inside the main transaction, so a failed audit write aborts the operation and rolls back the mutation instead of being silently dropped after commit. The duplicate per-event log line is removed; recording through a caller-supplied transactional store now succeeds without logging, and the single success log is emitted only after commit.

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

- Adds a self-service resend-verification endpoint for still-unverified addresses, recovering accounts stranded when signup mail fails to dispatch. `POST /auth/verify/resend` rotates the verification token and re-sends the email; verified, nonexistent, and unverified addresses return the same generic 200 response. The endpoint carries dedicated account- and IP-tier rate limiters sized from the reset window so resend traffic cannot exhaust reset quota or vice versa.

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
