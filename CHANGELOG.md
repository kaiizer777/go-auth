# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed `CREATE EXTENSION IF NOT EXISTS "uuid-ossp"` and
  `DEFAULT uuid_generate_v4()` from `db/gorm/migrations/000001_create_users.up.sql`
  since Go always supplies `users.id`. Safe for new deployments on managed
  PostgreSQL (RDS, Cloud SQL, Neon) where the application role lacks
  `CREATE EXTENSION` privileges; no-op for existing deployments that already ran
  `000001_create_users.up.sql`.
- `gormstore.Connect` now fails loudly with `autherr.CodeInvalidConfig` when
  given `config.DatabaseTypeMongo` or any unsupported `config.DatabaseType`
  instead of falling through to PostgreSQL.

### Changed

- Aligned the Go toolchain directive to `go 1.26.0` across `go.mod`,
  `db/gorm/go.mod`, `db/mongo/go.mod`, `tests/go.mod`, and CI.
- Pinned `golangci/golangci-lint-action` by commit SHA, pinned `golangci-lint`
  (`v2.1.6`) and `govulncheck` (`v1.1.4`), and passed explicit root
  `.golangci.yml` paths for submodule lint runs in `.github/workflows/ci.yml`.

## [0.3.0] - 2026-12-04

### Breaking Changes

- Removed deprecated `UPPER_SNAKE_CASE` error code constants, `CodeTotp*` /
  `ErrTotp*` casing aliases, and duplicate `ErrTOTPBackupCodeInvalid` from
  `autherr`. Use canonical `CodeTOTP*`, `ErrTOTP*`, and `ErrBackupCodeInvalid`.
- Unified exported `Totp` identifiers to `TOTP` across `db`, `handler`, and
  `goauth` (`TOTPSecret`, `TOTPUsedCode`, `TOTPSecretRewrap`, `TOTPStore`,
  `TOTPSecretStore`, `TOTPBackupCodeStore`, `TOTPRewrapStore`,
  `TOTPReplayStore`, `TOTPChallengeStore`, `IsTOTPEnabled`, `Store.TOTP()`,
  `HandleTOTPEnroll`, `HandleTOTPConfirm`, `HandleTOTPVerify`,
  `HandleTOTPBackup`, `HandleTOTPDisable`, `HandleTOTPStatus`,
  `WithTOTPService`, `WithTOTPLimiter`, `WithAuthTOTPService`, and
  `Auth.TOTPService()`).
- Removed duplicate `handler.Recover` and `handler.RawIDFromContext` (use
  `handler.Recovery(nil)` and `handler.RawSessionIDFromContext`).
- Removed `totp.FastTestHashParams`, `totp.SetBackupHashParamsForTesting`,
  `totp.GenerateSecret`, and `totp.CodeHashString` from the `totp` public API.
  Use `totp.GenerateKey` and `totp.CodeHash` for the secret and code helpers.
  The two hash-parameter helpers have no public replacement: they now live as
  unexported functions in `totp`'s own test binary, so a consumer test suite
  that lowered the Argon2id cost must supply its own test-only override.
- Removed `totp.TotpService` and `totp.NewTotpServiceWithStore` (use `totp.Service`
  and `totp.NewServiceWithStore`), and updated `totp.Service` user-scoped
  methods (`Enroll`, `ConfirmEnrollment`, `CreateChallengeToken`, `VerifyCode`,
  `VerifyBackupCode`, `DisableTOTP`, `Status`) to take `userID uuid.UUID`
  instead of `string`.
- `auth.NewWithStore(cfg config.Config, store db.Store, dispatcher EmailDispatcher)`
  now takes `auth.EmailDispatcher` instead of `email.Hooks`. The hook contract
  changed from `func(ctx, recipient, token string) error` to
  `DispatchVerification(ctx, email.VerificationEmailPayload)` and
  `DispatchPasswordReset(ctx, email.PasswordResetEmailPayload)`. Pass
  `email.NewAsyncDispatcher(...)` or a custom `auth.EmailDispatcher` (or `nil`
  to disable email dispatch). `auth` no longer owns the async dispatch, the
  concurrency bounds or `config.EmailDispatchTimeout` — the dispatcher does.
- Shipped in `v0.2.0`: database adapters were extracted into standalone Go
  submodules (`github.com/kaiizer777/go-auth/db/gorm` and
  `github.com/kaiizer777/go-auth/db/mongo`) so the root module
  `github.com/kaiizer777/go-auth` no longer pulls in GORM, SQL drivers,
  `golang-migrate`, or the MongoDB driver.
- Shipped in `v0.2.0`: `goauth.New`, `goauth.NewWithDB`, `db.Connect`,
  `db.MigrationsFS`, and all `*gorm.DB`-accepting service/handler constructors
  (`auth.New`, `session.NewService`, `oauth.NewService`, `totp.NewService`,
  `totp.NewTotpService`) were removed, as was the `*gorm.DB` parameter of
  `handler.New`. Callers construct a `db.Store` via
  `gormstore.Connect` + `gormstore.New` (or `mongostore.Connect`, or
  `mongo.Connect` + `mongostore.New`) and pass it to `goauth.NewWithStore` or the
  corresponding `*WithStore` constructors.
- `db.Store` implementations now return `autherr.ErrNotFound` and
  `autherr.ErrDuplicateKey` from `github.com/kaiizer777/go-auth/autherr` instead
  of leaking backend-specific errors (`gorm.ErrRecordNotFound`,
  `mongo.ErrNoDocuments`).
- Renamed package `github.com/kaiizer777/go-auth/errors` to
  `github.com/kaiizer777/go-auth/autherr` and removed the exported `Is`,
  `As`, and `Unwrap` helper wrappers. Update imports to `autherr` and use
  stdlib `errors.Is`, `errors.As`, and `errors.Unwrap` instead.
- Shipped in `v0.2.0`: `db.BackfillClaimedEmails` moved to
  `gormstore.BackfillClaimedEmails` in `github.com/kaiizer777/go-auth/db/gorm`.
- Shipped in `v0.2.0`: `OAuthAccountStore.GetByProvider` took the identity's
  tenant: `GetByProvider(ctx context.Context, providerID, providerTenantID,
  providerUserID string)`. `oauth_accounts` is uniquely keyed on
  `(provider_id, provider_tenant_id, provider_user_id)`; the old
  `(provider_id, provider_user_id)` constraint and its Mongo index are removed.
- Shipped in `v0.2.0`: `OAuthAccountStore.UpdateProviderUserID(ctx context.Context,
  id uuid.UUID, providerUserID string) error` was added to the
  `OAuthAccountStore` interface, so that external or custom implementations can
  support provider user ID updates (such as migrating legacy Microsoft OIDs to
  pairwise subjects).
- Shipped in `v0.2.0`: Facebook `graph_version` must be a `v`-prefixed
  `<major>.<minor>` with no leading zeros and a major of at least 19. `19.0`,
  `v19`, non-numeric forms such as `v0x13`, and leading-zero forms such as
  `v019.0` are rejected during config validation and at provider construction:
  `NewFacebookProviderChecked` returns the error, `NewProvider` propagates it,
  and `NewFacebookProvider` panics on an invalid version.
- Shipped in `v0.2.0`: `db.TotpStore` gained
  `ListSecretsForRewrap(ctx, afterID, limit)` and
  `UpdateSecretForRewrap(ctx, id, expectedCiphertext, newCiphertext, newKid)`
  for the TOTP rewrap sweep. In `v0.3.0` the pair moves into the new
  `db.TOTPRewrapStore` sub-port; the required method set is unchanged.
- Shipped in `v0.2.0`: `totp.NewCrypto` took `config.TOTPConfig` (so it can
  build the keyring from both key surfaces), `Crypto.Encrypt`/`Crypto.Decrypt`
  took the owning `uuid.UUID`, and `totp.NewCryptoFromBytes` was removed. The
  stored format is the shared envelope; the legacy `nonce||ciphertext||tag`
  layout is still read.
- `session.NewServiceWithStore`, `totp.NewServiceWithStore`, and
  `oauth.NewServiceWithRegistry` now return `(Service, error)` with fail-fast
  validation on nil stores or invalid configuration. `oauth.NewServiceWithStore`
  was removed, and `oauth.NewRegistry()` now returns `*oauth.ProviderRegistry`.
- `handler.New` now returns `*handler.Handler` instead of `http.Handler` and,
  together with `handler.NewAuthHandler`, acts as a pure assembler: it no
  longer auto-constructs `session.Service`, `SessionHandler` or `totp.Service`
  from `WithStore` (which now only wires the health-check `Pinger`), and it no
  longer creates rate limiters at all. `handler.Handler` and
  `handler.AuthHandler` never exposed a `Close()` method and still do not, so
  there is nothing for a caller to close. Pass pre-constructed services via
  `WithSessionService` / `WithSessionHandler` / `WithTOTPService` and limiters
  via `With*Limiter*` options, or use `goauth.NewWithStore`; misconfiguration
  surfaces from those explicit service constructors or `goauth.NewWithStore`
  rather than `handler.New`.
- `goauth.Auth.OAuth` and `goauth.Auth.TOTP` are no longer exported fields. Read
  the services through `Auth.OAuthService()` and `Auth.TOTPService()`.
- Removed `goauth.Auth.Totp()`. Use `goauth.Auth.TOTPService()`.
- Removed the `oauth.TokenResponse` alias; use `oauth.OAuthToken`. The type
  itself is unchanged.
- Removed the `oauth.UserInfo` alias; use `oauth.OAuthUser`. The type itself is
  unchanged.
- Removed the `totp.Service` helper methods `IsTotpEnabled`, `EnrollTotp`,
  `VerifyTotp`, `GenerateTwoFactorToken`, `ValidateTwoFactorToken`,
  `ConsumeTwoFactorToken`, and `DisableTotp`. Use `Status`, `Enroll`,
  `VerifyCode`, `CreateChallengeToken`, `ValidateChallengeToken`,
  `ConsumeChallengeToken`, and `DisableTOTP` instead.
- Removed the `totp.EnrollmentResult` alias; use `totp.EnrollmentResponse`.
- `totp.RewrapSecrets` now takes `totp.RewrapStore` instead of `db.Store`. Pass
  `store.TOTP()` (or any value implementing `ListSecretsForRewrap` and
  `UpdateSecretForRewrap`); a `db.Store` value no longer satisfies the
  parameter. A nil store now returns `autherr.CodeDatabaseError` instead of
  panicking.
- Renamed `db.TotpStore` to `db.TOTPStore` and split it into the
  `TOTPSecretStore`, `TOTPBackupCodeStore`, `TOTPRewrapStore`, `TOTPReplayStore`
  and `TOTPChallengeStore` sub-ports. Custom implementations must rename the
  type and satisfy the composed port. `db.Store` itself keeps its ten-method
  shape; only its `TOTP()` accessor was renamed.
- Removed `UpdateBackupCodes` and `UpdateBackupCodesJSON` from the TOTP store
  port, and deleted both implementations from the GORM and Mongo adapters.
  `UpdateBackupCodesCAS` (now on `db.TOTPBackupCodeStore`) is the only
  backup-code update path; enrollment still writes the initial hashed codes
  through `EnableSecret`.
- Renamed `MongoStore.Totp()` to `MongoStore.TOTP()` (it now returns
  `db.TOTPStore`), and renamed the MongoDB document types
  `mongostore.TotpSecretDoc` and `mongostore.TotpUsedCodeDoc` to `TOTPSecretDoc`
  and `TOTPUsedCodeDoc`. The collection names are unchanged.
- `gormstore.New(database *gorm.DB)` now returns `(*GormStore, error)` and fails
  fast with `autherr.CodeInvalidConfig` ("gorm database cannot be nil") when
  `database` is nil. Update every call site to handle the error.
- `mongostore.New(client, database, allowNonTransactional)` now returns
  `(*MongoStore, error)` and fails fast with `autherr.CodeInvalidConfig` when
  the client or the database is nil. Update every call site to handle the
  error.
- `handler.NewSessionHandlerWithStore(session.Service, db.Store, *config.Config)`
  was removed and replaced by `handler.NewSessionHandler(session.Service, *config.Config)`;
  the dropped `db.Store` argument was never used by the handler.
- `handler.WithOAuthService(svc oauth.Service, providers map[string]oauth.Provider)`
  was removed. Use `handler.WithOAuthRegistry(svc, registry)` with a registry
  that resolves the provider by slug; the handler's provider gate now resolves
  exclusively through the registry.
- `handler.RequireAuth` now takes a `handler.SessionGetter`
  (`GetSession(ctx, rawID) (*session.Session, error)`) instead of
  `session.Service`; existing `session.Service` values are accepted unchanged.
- `handler.WithAuthSessionService` now takes a `handler.AuthSessionService`
  (`CreateSession` and `InvalidateSession` only) instead of the full
  `session.Service`.
- `handler.New` no longer constructs `session.Service`, `SessionHandler` or
  `totp.Service` from `WithStore`. Session and TOTP routes are mounted only
  when `WithSessionHandler` / `WithSessionService` and `WithTOTPService` are
  supplied; otherwise those endpoints return `404`. Use `goauth.NewWithStore`
  for the previous wiring.
- `goauth.Auth.EmailDispatcher()` now returns `nil` when no verification or
  password-reset sender is configured, because the dispatcher is only created
  when a sender exists. Callers that invoke the dispatcher directly must check
  for `nil` — previously a dispatcher was always present and the call was a
  logged no-op.
- `crypto` sentinel errors are now built with `autherr.New`; their names, codes
  and messages are unchanged, but the concrete error type is `*autherr.Error`
  instead of `*errors.Error`.
- `email.ErrDispatcherClosed` is now built with `autherr.New`; the sentinel
  name, code and message are unchanged, but the concrete error type is
  `*autherr.Error`.
- `oauthmock.Mock` now implements `oauth.Provider` with the canonical
  `*oauth.OAuthToken` and `*oauth.OAuthUser` types; the `oauth.TokenResponse`
  and `oauth.UserInfo` aliases they replaced were removed.
- Renamed the `oauthmock` IdP doubles to `IDP` casing: `MicrosoftIdP` →
  `MicrosoftIDP`, `FacebookIdP` → `FacebookIDP`, `DiscordIdP` → `DiscordIDP`,
  and `NewMicrosoftIdP` / `NewFacebookIdP` / `NewDiscordIdP` accordingly.
  `XIdP` and `NewXIdP` keep their existing names.

### Added

- Shipped in `v0.2.0`: `oauth_accounts.provider_tenant_id` scopes OAuth
  identities to the tenant that issued them, and migration 000011 makes it part
  of the unique key. A Microsoft `sub` is pairwise: unique per user, per
  tenant, per application, not globally, so the same `sub` in two tenants is now
  two distinct links instead of a collision. MongoDB replaces the tenant-blind
  index at startup.
- Shipped in `v0.2.0`: `oauth_accounts.verified` records whether the provider
  attested the linked identity. Migration 000009 backfills it `TRUE` where the
  owning account's email was already verified locally and `FALSE` everywhere
  else, so links on existing verified accounts keep working after the upgrade.
  It deletes no rows. MongoDB gets the same backfill from a one-shot startup
  task (marker `schema_migrations/000009_oauth_account_verified`) because the
  driver path has no migration runner.
- Shipped in `v0.2.0`: Facebook `assert_email_verified` (default `false`)
  declares that a non-empty Graph email is trustworthy. Without it the address
  is stored as unverified.
- Shipped in `v0.2.0`: provider access and refresh tokens are persisted
  encrypted on every link path. Each value is sealed with AES-256-GCM under a
  keyring key identified by its `kid`, and the envelope binds the provider, the
  account row, and the token field as additional authenticated data, so a
  ciphertext cannot be replayed onto another row or field. `oauth_accounts`
  stores no plaintext token.
- Shipped in `v0.2.0`: `LinkedAccountToken` returns a linked account's access
  token and renews an expired one on demand. The refresh token never leaves the
  library; the rotated pair is written back with a compare-and-swap on the
  stored refresh-token fingerprint, and concurrent renewals of one account
  within a process collapse into a single provider request.
- Shipped in `v0.2.0`: X renews a stored grant through `POST /2/oauth2/token`
  with `grant_type=refresh_token` and treats `invalid_grant` as a dead grant.
  Other provider errors keep the stored grant. Providers without refresh support
  report `OAUTH_REFRESH_UNSUPPORTED`.
- Shipped in `v0.2.0`: TOTP secrets are sealed through the same envelope as
  OAuth tokens, under a distinct AAD label and bound to the owning user id plus
  the `encrypted_secret` field, so a sealed envelope cannot be transplanted onto
  another user's row or another column. Rows still in the pre-envelope
  `nonce||ciphertext||tag` layout carry neither binding and keep opening for any
  owner until `totp.RewrapSecrets` replaces them. `TOTP.Keyring` adds an optional
  `kid:base64key[,…]` ring; `TOTP.EncryptionKey` joins it under the fixed kid
  `legacy`, so an unchanged deployment keeps reading its rows and a rotation only
  needs a new ring head. With no `Keyring` set, the hex key is the ring's only
  entry and encrypts. Either surface enables TOTP. That composition reserves
  `legacy`: a `Keyring` that already defines it together with a non-empty
  `EncryptionKey` is rejected by configuration validation at startup instead of
  failing every TOTP operation at runtime.
- Shipped in `v0.2.0`: `totp.RewrapSecrets` rewrites stored secrets onto the
  active key: keyset-batched, idempotent, resumable, one CAS-guarded `UPDATE`
  per row that writes ciphertext and the new `totp_secrets.secret_kid` hint
  together. It is an explicit call, never a startup hook. Migration 000013 adds
  the hint column; it carries no key material, no ciphertext, and no data
  `UPDATE`. See `docs/totp-key-management.md` for the rollout order.
- `goauth.NewWithStore` accepts variadic `goauth.Option` values.
  `goauth.WithOAuthProvider(p)` registers a custom OAuth provider and
  `goauth.WithOAuthRegistry(r)` supplies a caller-owned provider registry, so
  providers outside the built-in set can be served without a `config` entry.
- Added `config.Config.ValidateForExternalStore()`, the validation entry point
  for callers that supply a pre-built `db.Store`. It skips the whole
  database-dialect block: the `DatabaseURL` requirement and format checks, the
  unsupported-database-type rejection, and the per-dialect defaults and
  normalization (MySQL `MaxOpenConns`, the Mongo database name and timeout
  defaults). The `DatabaseType` default and every other validation rule still
  apply. `config.Config.Validate()` is unchanged.
- Exported the OAuth provider registry implementation as
  `oauth.ProviderRegistry`; it satisfies `oauth.Registry` and is returned by
  `oauth.NewRegistry()`. Its zero value is usable — `Register` allocates the
  provider map on first use.
- Added the `db.TOTPSecretStore`, `db.TOTPBackupCodeStore`, `db.TOTPRewrapStore`,
  `db.TOTPReplayStore` and `db.TOTPChallengeStore` sub-ports; `db.TOTPStore`
  composes all five.
- Split `db.OAuthAccountStore` into `db.OAuthLinkStore` and
  `db.OAuthTokenGrantStore`; `OAuthAccountStore` now composes both. The
  required method set is unchanged, so existing implementations keep compiling.
- Exported `gormstore.GormStore` (previously the unexported `gormStore`); its
  `Users`, `Sessions`, `VerificationTokens`, `PasswordResetTokens`,
  `OAuthAccounts`, `TOTP`, `ClaimedEmails`, `Transaction`, `Ping`, `Close` and
  `DB` methods are now part of the public surface. The fields stay unexported —
  construct it with `gormstore.New`.
- `handler` now declares its own dependency interfaces — `Pinger`,
  `OAuthService`, `OAuthRegistry`, `SessionGetter` and `AuthSessionService` —
  narrowing the dependencies of `handler.New`, `handler.RequireAuth`,
  `handler.WithAuthSessionService` and `handler.WithOAuthRegistry`. Implement
  only the listed methods to satisfy them.
- Added `handler.WithPinger(pinger)`. `handler.WithStore(store db.Store)` now
  only wires the store as the health-check probe; it no longer constructs
  `session.Service` or `totp.Service`. `WithPinger` takes precedence over
  `WithStore` regardless of option order.
- `db/gorm` and `db/mongo` now require `github.com/kaiizer777/go-auth v0.3.0`,
  so they inherit the `db.Store` / `db.TOTPStore` renames. The
  `db/gorm/v0.3.0` and `db/mongo/v0.3.0` tags are published; neither submodule
  has a GitHub release page, so their release notes live in the root `v0.3.0`
  release.

### Changed

- Shipped in `v0.2.0`: an unverified OAuth link signs in only the account it was
  created on, and only while that account's address is unproven. It can never
  merge into another account, recover access, or resolve an account by email.
- Shipped in `v0.2.0`: `?link=true` requires the target account to have a
  locally verified email (`users.email_verified`). A password alone no longer
  qualifies: anyone can set one on an unverified address, and a link attached
  that way outlived the real owner's password recovery.
- Shipped in `v0.2.0`: setting a password via password-only signup deletes
  unverified OAuth links while leaving the account's email unverified
  (`users.email_verified = false`), preventing unverified third-party links from
  retaining access.
- Shipped in `v0.2.0`: once the address is proven — email verification or a
  completed password reset — the account's unverified OAuth links are deleted
  and any later callback through one is rejected. Attested links are kept. A
  password reset now also marks the address verified, since the reset token was
  delivered to the mailbox.
- Shipped in `v0.2.0`: links that migration 000009 leaves `FALSE` therefore stop
  working at the moment the owner proves the address, not before: until then
  such a link keeps signing in its own account. Residual risk: an unverified
  link planted through the old unvalidated `?link=true` path on an address that
  was already verified locally is backfilled `TRUE` and trusted.
- Shipped in `v0.2.0`: Microsoft OAuth `trusted_tenants`: an empty allowlist
  means no tenant restriction, so every tenant the configured authority admits
  stays trusted. A non-empty allowlist marks unlisted tenants untrusted: their
  existing Microsoft links are deleted on the next callback and the sign-in is
  refused with `OAUTH_TENANT_INVALID`.
- Shipped in `v0.2.0`: Microsoft OAuth identities are keyed by their verified
  tenant. The tenant is the issuer segment bound to the configured authority
  during `id_token` verification; every link read, write, and legacy `oid`
  fallback is scoped to it, so one tenant can no longer resolve or block
  another tenant's identity.
- Shipped in `v0.2.0`: a Microsoft token without an `id_token` no longer signs
  in under the multi-tenant `common` or `organizations` authorities, with or
  without an allowlist: the unsigned `/userinfo` payload names no tenant, so no
  tenant-qualified key can be formed. Such sign-ins fail before the userinfo
  request. A pinned tenant (GUID or domain) and the `consumers` authority still
  accept this path, keying the identity on the configured tenant.
- `goauth.Auth.OAuthService()` and `goauth.Auth.TOTPService()` never return
  `nil`. When the service is not configured they return a fail-closed
  implementation whose every method fails with `autherr.CodeInvalidConfig`
  ("oauth is not configured" / "totp is not configured") instead of panicking on
  a nil interface. Feature-detection code must check the error code rather than
  compare the service against `nil`.
- `goauth.NewWithStore` validates the configuration with
  `config.Config.ValidateForExternalStore()` instead of
  `config.Config.Validate()`, and that entry point skips the database dialect
  rules entirely. The `DatabaseURL` is no longer required or parsed, an
  unsupported `DatabaseType` is no longer rejected, and the MongoDB connection
  defaults and `Mongo = MongoDB` normalization are no longer applied. Every
  other validation rule is unchanged, and `config.Config.Validate()` itself is
  unchanged.
- `goauth.Auth.RequireAuth`, `goauth.Auth.CSRF` and
  `goauth.Auth.SessionService` no longer panic when called on a nil `*Auth`;
  they return a nil-configured middleware or `nil` respectively.
- `goauth.NewWithStore` rejects a `db.Store` that is a typed-nil pointer
  instead of deferring the failure to the first store call, and
  `goauth.Auth.PurgeExpiredSessions` tolerates a typed-nil session service.
- `config.EmailHooks` are now dispatched through the library's email dispatcher
  instead of being handed to the auth service directly. They keep precedence
  over `config.SendVerificationEmail`, still receive only the recipient and
  token, and are now subject to `config.DisableAsyncEmailDispatch` and
  `config.EmailDispatchTimeout`.
- `oauth.NewServiceWithRegistry` now rejects a nil or typed-nil store, session
  service, or registry instead of returning a service that fails on first use.
- Providers are now resolved exclusively through the `oauth.Registry`; the
  static provider map of the removed `oauth.NewServiceWithStore` no longer
  exists as a fallback, so an unregistered provider fails with
  `autherr.ErrOAuthProviderNotFound`.
- `session.NewServiceWithStore` no longer panics on a nil store; it returns
  `autherr.CodeDatabaseError` ("store is required"), including for typed-nil
  store implementations.
- `totp.Service` no longer parses a user id at runtime: a malformed id is now
  a compile error, and a zero UUID returns `autherr.ErrUserNotFound`.
- `totp.NewServiceWithStore` now fails fast: an unusable TOTP key surface
  returns `autherr.CodeInvalidConfig` (wrapping the cause) instead of logging a
  warning and deferring the failure to the first TOTP operation, and a nil store
  returns `autherr.CodeDatabaseError` instead of panicking.
- `totp.NewServiceWithStore` detects a typed-nil `Limiter` and discards it; the
  service then runs without rate limiting rather than panicking on the first
  limiter call.
- `email.AsyncDispatcher` no longer blocks the caller when all 128 dispatch
  slots are busy. Up to 256 further dispatches are queued and wait up to the
  dispatch timeout (10s by default); beyond that the dispatch is dropped with a
  warning and the caller still sees success. A queued dispatch is no longer
  cancelled when the request context is cancelled. Verification and
  password-reset emails can therefore be dropped under sustained load.
- `email.AsyncDispatcher` checks for a nil email hook before queueing, and
  `Shutdown` no longer aborts dispatches that are already queued: a queued
  dispatch may still run after `Shutdown`, and `Shutdown` can block for up to
  the dispatch timeout.
- `handler.New` and `handler.NewAuthHandler` no longer construct default rate
  limiters from `cfg`. A handler built directly (without
  `goauth.NewWithStore`) is now unthrottled on every endpoint unless limiters
  are passed explicitly via `WithRateLimiters`, `WithIPRateLimiters` and
  `WithOAuthIPLimiters`. `goauth.NewWithStore` is unchanged and still wires all
  limiters.
- `handler.New` no longer creates a default TOTP attempt limiter. The
  `v0.2.0` default (5 attempts per 5 minutes per IP, gated on
  `cfg.TOTP.MaxAttemptsPerWindow`) is gone — pass
  `handler.WithTOTPLimiter(limiter)` to keep per-IP and per-user TOTP attempt
  throttling. `goauth.NewWithStore` still wires it.
- Service constructors now detect a typed-nil dependency instead of only a nil
  interface, so a nil `db.Store` or session service fails fast with
  `autherr.CodeDatabaseError` rather than panicking on first use. The handler
  constructors detect a typed-nil service too, but they normalize it to `nil`
  and return a handler without an error, so the affected routes answer `404`.
- `auth.EmailDispatcher` methods return no error. `auth` no longer logs delivery
  failures, recovers panics, or applies `config.EmailDispatchTimeout` — the
  dispatcher owns dispatch errors, panic containment and the timeout. Use
  `email.NewAsyncDispatcher(...)` or provide those guarantees in your own
  dispatcher.

### Fixed

- Shipped in `v0.2.0`: X `ExchangeCode` no longer reports success for a 2xx
  response whose body is an RFC 7807 problem document
  (`application/problem+json`, or a `type`/`title`/`detail`/`errors` body with
  no `access_token`). It returns `OAUTH_PROVIDER_ERROR` like the non-2xx path,
  keeping the upstream detail in the cause, and a 2xx body without an
  `access_token` is now an error instead of an empty token (#78).
- `goauth.Auth.Close()` now stops the OAuth IP rate limiter's cleanup goroutine.
  It closes the limiters, the email dispatcher and the store; it does not shut
  down the HTTP handler.
- `handler.Recovery` now detects a wrapped `http.ErrAbortHandler` with
  `errors.Is` and re-panics instead of converting it into a `500`.
- `crypto` rejects tokens longer than `math.MaxUint32` bytes instead of
  truncating the length prefix, and panics on an AAD component that exceeds
  `uint32` length.
- `totp.Service.DisableTOTP` prunes expired TOTP replay records outside the
  delete transaction to avoid InnoDB gap-lock deadlocks.
- MongoDB `IncrementCredentialVersion` now refuses to increment
  `credential_version` outside `[0, math.MaxInt32]` and reports
  `autherr.CodeDatabaseError` ("credential version out of range") instead of
  returning a wrapped `uint32`. A missing user still returns `(0, nil)`.

### Upgrade notes

- Shipped in `v0.2.0`: `GOAUTH_TOKEN_KEK` (or `OAuth.TokenKEK`) is required
  whenever a provider is configured. Startup fails with an
  invalid-configuration error when the keyring is missing or malformed; there
  is no plaintext mode and no generated fallback.
- Shipped in `v0.2.0`: `GOAUTH_TOKEN_KEK` takes comma-separated `kid:base64key`
  entries, for example `k1:<base64 of 32 bytes>,k0:<base64 of 32 bytes>`. A kid
  is 1-32 characters of `[A-Za-z0-9._-]`; each key must decode from strict
  padded standard base64 to exactly 32 bytes. The first entry encrypts new
  values and every entry can decrypt.
- Shipped in `v0.2.0`: key rotation: prepend the new entry and keep the old one
  until every affected row has been rewritten by a login or a refresh, then
  remove the old entry. There is no `kid` column, so after removing a key the
  only signal that a row still references it is the decryption error logged the
  first time that row is used.
- Shipped in `v0.2.0`: a provider that rejects a stored grant clears it and
  reports `OAUTH_REAUTH_REQUIRED`; the user must go through the provider again.
  The application session stays valid: a dead provider grant does not sign the
  user out.
- Shipped in `v0.2.0`: TOTP rotation is not automatic. Deploy a binary that can
  read envelopes to the whole fleet, verify it, and only then run
  `totp.RewrapSecrets`. A rewrapped row is unreadable to the previous binary,
  so rolling back after a partial sweep locks out the users it already
  migrated. Migration 000013 is additive and its down file drops only the key-id
  hint, so a rollback of the schema never changes a stored secret.
- Shipped in `v0.2.0`: migration 000011 adds `oauth_accounts.provider_tenant_id`
  as `NOT NULL` without a default and rolls the unique key over to
  `(provider_id, provider_tenant_id, provider_user_id)`. The column add requires
  an empty `oauth_accounts` table: Postgres rejects a non-empty table because
  the `NOT NULL` column has no default, and MySQL aborts before the `ALTER`
  rather than backfilling the implicit `''` scope. MySQL, two branches: if the
  empty-table guard trips, nothing has been changed — empty the table, then
  `migrate force 10` and re-run 000011 (never force 11, which would record a
  migration that never ran); if it fails after the `ALTER`, do not re-run the
  `ALTER TABLE` — complete the remaining statements by hand and `migrate force
  11`. See the recovery note in the up file.
- Shipped in `v0.2.0`: rolling 000011 back splits the same way: if the restored
  tenant-blind index clashes, nothing was changed, so the schema is untouched at
  000011 while version 10 is recorded dirty — resolve the duplicate identities,
  then `migrate force 11` and re-run the down; if a later statement fails, the
  rollback is nearly complete — finish it by hand and `migrate force 10`. See the
  recovery note in the down file.
- Shipped in `v0.2.0`: MongoDB has no schema migration: on the first boot of a
  new schema version it refuses an `oauth_accounts` document whose
  `provider_tenant_id` is missing, null, or not a single string (an array that
  contains a string included), because Mongo would index it as `null` or as a
  multi-key value that no tenant-qualified lookup could reach. The verdict is
  recorded in `schema_migrations`, so the scan does not repeat on every start;
  backfill or remove such documents before upgrading.
- Shipped in `v0.2.0`: MySQL only: if migration 000009 fails between
  `ALTER TABLE` and the backfill, version 9 is recorded dirty with the column
  present but every row still `0`. Do not re-run it. Inspect `oauth_accounts`,
  run the backfill `UPDATE` from the up file by hand, then `migrate force 9`.
- A custom OAuth provider registered through `goauth.WithOAuthProvider` or
  `goauth.WithOAuthRegistry` requires the same keyring and state secret as a
  configured provider: `goauth.NewWithStore` now fails with
  `autherr.ErrOAuthTokenKEKMissing` when `OAuth.TokenKEK` (or `GOAUTH_TOKEN_KEK`)
  is missing, and with `autherr.ErrOAuthStateSecretRequired` when
  `OAuth.StateSecret` is empty. The state secret must be at least 32 bytes, as
  for built-in providers; a shorter one is rejected with
  `autherr.ErrOAuthStateSecretTooShort`.
- `oauth.NewServiceWithRegistry` now fails fast when `cfg.OAuth.TokenKEK` is
  empty or unparsable, returning `autherr.ErrOAuthTokenKEKMissing` /
  `autherr.ErrOAuthTokenKEKInvalid` instead of building a service that cannot
  seal provider tokens.
- `session.NewServiceWithStore`, `totp.NewServiceWithStore` and
  `oauth.NewServiceWithRegistry` can now fail where they previously always
  succeeded. Handle the returned error at every call site: a nil or typed-nil
  store returns `autherr.CodeDatabaseError`, and an unusable key surface or a
  missing keyring returns `autherr.CodeInvalidConfig`.
- `gormstore.New` and `mongostore.New` fail fast on a nil database, client or
  database handle instead of returning a store that panics on first use. Handle
  the returned error at every call site.
- A handler built directly is unthrottled on every endpoint and returns `404`
  on the session and TOTP routes until the required services are supplied — the
  session routes need both a session service and a session handler, the TOTP
  routes need a TOTP service. Missing limiters leave the mounted routes
  unthrottled. Use `goauth.NewWithStore` for the previous wiring, or pass
  `WithSessionService` / `WithSessionHandler` / `WithTOTPService` and
  `WithRateLimiters` / `WithIPRateLimiters` / `WithOAuthIPLimiters` /
  `WithTOTPLimiter`.
- `totp.RewrapSecrets` no longer accepts a `db.Store`. Update every call site
  to `totp.RewrapSecrets(ctx, store.TOTP(), cfg, logger)`.
- `goauth.NewWithStore` no longer validates the database configuration. A
  `DatabaseURL` that is missing or malformed, or an unsupported
  `DatabaseType`, is no longer rejected at boot; the misconfiguration now
  surfaces from the store implementation instead.
- `goauth.Auth.EmailDispatcher()` can return `nil`. Check for `nil` before
  dispatching.
- The `tests` module now requires `github.com/kaiizer777/go-auth v0.3.0`. It is
  not published under a version tag, so it must be consumed by commit or
  pseudo-version rather than `go get github.com/kaiizer777/go-auth/tests@v0.3.0`.
- The `db/gorm` and `db/mongo` modules are published as `db/gorm/v0.3.0` and
  `db/mongo/v0.3.0`. Both are tag-only: no GitHub release page exists for
  either submodule, so their release notes live in the root `v0.3.0` release.
