# Configuration Reference

## `config.Config`

Use `config.DefaultConfig()` as the baseline and override fields as needed:

- **Core & URLs**: `BaseURL` (required), `TrustedProxies`, `TrustedProxyHeader`.
- **Sessions & Cookies**: `SessionIdleTimeout`, `SessionAbsoluteMaxAge`, `SessionCookieName`, `SessionCookieDomain`, `SessionCookiePath`, `SessionCookieSecure`, `SessionCookieSameSite`.
- **Passwords & Tokens**: `Argon2` (`Memory`, `Time`, `Parallelism`, `SaltLength`, `KeyLength`), `RequireEmailVerification`.
- **Email**: `EmailHooks` (`SendVerificationEmail`, `SendPasswordResetEmail`), `DisableAsyncEmailDispatch`, `EmailDispatchTimeout`.
- **Rate Limiting**: `RateLimitCleanupTick`, `RateLimitLoginWindow`, `RateLimitLoginMax`, `RateLimitLoginIPMax`, `RateLimitSignupWindow`, `RateLimitSignupMax`, `RateLimitSignupIPMax`, `RateLimitResetWindow`, `RateLimitResetMax`, `RateLimitResetIPMax`, `RateLimitOAuthWindow`, `RateLimitOAuthIPMax`.
- **OAuth**: `OAuth.StateSecret`, `OAuth.TokenKEK`, provider configs.
- **TOTP**: `TOTP.EncryptionKey`, `TOTP.Keyring`, `TOTP.AttemptWindow`, `TOTP.MaxAttemptsPerWindow`.
- **WebAuthn**: `WebAuthn.Enabled`, `WebAuthn.RPID`, `WebAuthn.RPDisplayName`, `WebAuthn.RPOrigins`, `WebAuthn.ChallengeTTL`, `WebAuthn.UserVerification`.

## `goauth.Option` Functions

Pass functional options to `goauth.NewWithStore(store, cfg, opts...)`:

- `WithHooks(h hooks.Hooks)`: Registers typed lifecycle hook callbacks (`OnSignup`, `OnLogin`, `OnLoginFailed`, `OnLogout`, `OnPasswordResetRequested`, `OnPasswordReset`, `OnEmailVerified`, `OnOAuthLogin`, `OnOAuthLinked`, `OnTOTPEnabled`, `OnTOTPDisabled`, `OnTOTPVerified`, `OnSessionCreated`, `OnSessionInvalidated`, `OnPasskeyRegistered`, `OnPasskeyDeleted`, `OnPasskeyLogin`, `OnPasskeyCloneDetected`).
- `WithHookMode(m hooks.Mode)`: Sets hook execution mode (`hooks.ModeNonBlocking` or `hooks.ModeBlocking`).
- `WithOAuthProvider(p oauth.Provider)`: Registers a custom OAuth provider.
- `WithOAuthRegistry(r oauth.Registry)`: Supplies a custom OAuth provider registry.
- `WithRateLimiters(...)` / `WithIPRateLimiters(...)` / `WithOAuthIPLimiter(...)` / `WithResendRateLimiters(...)`: Injects custom rate limiters.

## Lifecycle Hook Semantics

- **Non-blocking mode (`hooks.ModeNonBlocking`, default)**: Dispatches hooks onto a bounded worker pool (`128` active, `256` pending) using `context.WithoutCancel(ctx)` with a 5s timeout. Errors, panics, and queue drops are logged via `slog`. `Auth.Close()` drains in-flight hooks.
- **Blocking mode (`hooks.ModeBlocking`)**: Executes hooks synchronously in the caller's goroutine with panic recovery and `slog` error logging.
- **Security**: `hooks.Event` carries only non-secret metadata (`UserID`, `SessionID` hash, `Provider`, `IP`, `UserAgent`, `Timestamp`).
