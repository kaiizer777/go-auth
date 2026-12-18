// Package goauth provides a composable, modular authentication library for Go.
//
// All core implementations are encapsulated in subpackages. The root package serves
// as the public facade and configuration entrypoint.
package goauth

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/handler"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/magiclink"
	"github.com/kaiizer777/go-auth/oauth"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
	"github.com/kaiizer777/go-auth/user"
)

// Auth is the main entry point for the authentication library.
type Auth struct {
	store           db.CoreStore
	cfg             config.Config
	emailDispatcher *email.AsyncDispatcher
	hookDispatcher  *hooks.Dispatcher

	// Handler is the root HTTP handler with mounted routes and middleware.
	handler http.Handler

	authSvc    auth.Service
	sessionSvc session.Service
	userSvc    user.Service
	auditSvc   audit.Service
	passkeySvc passkey.Service
	// MagicLink is nil when magic link is disabled.
	magicLinkSvc magiclink.Service

	oauth oauth.Service
	totp  totp.Service

	sessionHandler *handler.SessionHandler

	loginLimiter             ratelimit.RateLimiter
	loginIPLimiter           ratelimit.RateLimiter
	resetLimiter             ratelimit.RateLimiter
	resetIPLimiter           ratelimit.RateLimiter
	resendLimiter            ratelimit.RateLimiter
	resendIPLimiter          ratelimit.RateLimiter
	profileLimiter           ratelimit.RateLimiter
	profileIPLimiter         ratelimit.RateLimiter
	deleteLimiter            ratelimit.RateLimiter
	deleteIPLimiter          ratelimit.RateLimiter
	sessionLimiter           ratelimit.RateLimiter
	sessionIPLimiter         ratelimit.RateLimiter
	logoutLimiter            ratelimit.RateLimiter
	logoutIPLimiter          ratelimit.RateLimiter
	signupLimiter            ratelimit.RateLimiter
	signupIPLimiter          ratelimit.RateLimiter
	oauthIPLimiter           ratelimit.RateLimiter
	totpLimiter              ratelimit.RateLimiter
	magicLinkLimiter         ratelimit.RateLimiter
	magicLinkIPLimiter       ratelimit.RateLimiter
	passkeyRegisterLimiter   ratelimit.RateLimiter
	passkeyRegisterIPLimiter ratelimit.RateLimiter
	auditLimiter             ratelimit.RateLimiter
	auditIPLimiter           ratelimit.RateLimiter
	ownedLimiters            []*ratelimit.Limiter
	limiterDone              chan struct{}
	closeErr                 error
	closeOnce                sync.Once
}

// Option configures optional dependencies for NewWithStore.
type Option func(*options)

type options struct {
	oauthProviders           []oauth.Provider
	oauthRegistry            oauth.Registry
	loginLimiter             ratelimit.RateLimiter
	loginIPLimiter           ratelimit.RateLimiter
	resetLimiter             ratelimit.RateLimiter
	resetIPLimiter           ratelimit.RateLimiter
	resendLimiter            ratelimit.RateLimiter
	resendIPLimiter          ratelimit.RateLimiter
	profileLimiter           ratelimit.RateLimiter
	profileIPLimiter         ratelimit.RateLimiter
	deleteLimiter            ratelimit.RateLimiter
	deleteIPLimiter          ratelimit.RateLimiter
	sessionLimiter           ratelimit.RateLimiter
	sessionIPLimiter         ratelimit.RateLimiter
	logoutLimiter            ratelimit.RateLimiter
	logoutIPLimiter          ratelimit.RateLimiter
	signupLimiter            ratelimit.RateLimiter
	signupIPLimiter          ratelimit.RateLimiter
	oauthIPLimiter           ratelimit.RateLimiter
	totpLimiter              ratelimit.RateLimiter
	passkeyRegisterLimiter   ratelimit.RateLimiter
	passkeyRegisterIPLimiter ratelimit.RateLimiter
	auditLimiter             ratelimit.RateLimiter
	auditIPLimiter           ratelimit.RateLimiter
	hooks                    hooks.Hooks
	hookMode                 hooks.Mode
}

// WithHooks registers typed lifecycle hook callbacks on the Auth instance.
func WithHooks(h hooks.Hooks) Option {
	return func(o *options) {
		o.hooks = h
	}
}

// WithHookMode configures whether lifecycle hooks run in non-blocking (default) or blocking mode.
func WithHookMode(m hooks.Mode) Option {
	return func(o *options) {
		o.hookMode = m
	}
}

// WithOAuthProvider registers a custom OAuth provider on the Auth instance's registry.
func WithOAuthProvider(p oauth.Provider) Option {
	return func(o *options) {
		if !nilcheck.IsNil(p) {
			o.oauthProviders = append(o.oauthProviders, p)
		}
	}
}

// WithOAuthRegistry supplies an OAuth provider registry for NewWithStore.
func WithOAuthRegistry(r oauth.Registry) Option {
	return func(o *options) {
		if !nilcheck.IsNil(r) {
			o.oauthRegistry = r
		}
	}
}

// WithRateLimiters supplies custom account-tier rate limiters for login, reset, and signup.
// Auth.Close does not close custom limiters; the caller owns their lifecycle.
func WithRateLimiters(login, reset, signup ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(login) {
			o.loginLimiter = login
		}
		if !nilcheck.IsNil(reset) {
			o.resetLimiter = reset
		}
		if !nilcheck.IsNil(signup) {
			o.signupLimiter = signup
		}
	}
}

// WithIPRateLimiters supplies custom IP-tier rate limiters for login, reset, and signup.
// Auth.Close does not close custom limiters; the caller owns their lifecycle.
func WithIPRateLimiters(loginIP, resetIP, signupIP ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(loginIP) {
			o.loginIPLimiter = loginIP
		}
		if !nilcheck.IsNil(resetIP) {
			o.resetIPLimiter = resetIP
		}
		if !nilcheck.IsNil(signupIP) {
			o.signupIPLimiter = signupIP
		}
	}
}

// WithOAuthIPLimiter supplies a custom IP-tier rate limiter for OAuth routes.
func WithOAuthIPLimiter(oauthIP ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(oauthIP) {
			o.oauthIPLimiter = oauthIP
		}
	}
}

// WithResendRateLimiters supplies a custom account-tier rate limiter for the
// resend-verification endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithResendRateLimiters(resend ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(resend) {
			o.resendLimiter = resend
		}
	}
}

// WithResendIPRateLimiters supplies a custom IP-tier rate limiter for the
// resend-verification endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithResendIPRateLimiters(resendIP ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(resendIP) {
			o.resendIPLimiter = resendIP
		}
	}
}

// WithProfileRateLimiters supplies a custom user-tier rate limiter for the
// profile-update endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithProfileRateLimiters(profile ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(profile) {
			o.profileLimiter = profile
		}
	}
}

// WithProfileIPRateLimiters supplies a custom IP-tier rate limiter for the
// profile-update endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithProfileIPRateLimiters(profileIP ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(profileIP) {
			o.profileIPLimiter = profileIP
		}
	}
}

// WithDeleteRateLimiters supplies a custom user-tier rate limiter for the
// account-deletion endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithDeleteRateLimiters(del ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(del) {
			o.deleteLimiter = del
		}
	}
}

// WithDeleteIPRateLimiters supplies a custom IP-tier rate limiter for the
// account-deletion endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithDeleteIPRateLimiters(delIP ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(delIP) {
			o.deleteIPLimiter = delIP
		}
	}
}

// WithSessionRateLimiters supplies a custom user-tier rate limiter for
// the session endpoints. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithSessionRateLimiters(sessionLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(sessionLimiter) {
			o.sessionLimiter = sessionLimiter
		}
	}
}

// WithSessionIPRateLimiters supplies a custom IP-tier rate limiter for
// the session endpoints. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithSessionIPRateLimiters(sessionIPLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(sessionIPLimiter) {
			o.sessionIPLimiter = sessionIPLimiter
		}
	}
}

// WithLogoutRateLimiters supplies a custom user-tier rate limiter for
// the fallback logout endpoint. Auth.Close does not close custom
// limiters; the caller owns their lifecycle.
func WithLogoutRateLimiters(logoutLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(logoutLimiter) {
			o.logoutLimiter = logoutLimiter
		}
	}
}

// WithLogoutIPRateLimiters supplies a custom IP-tier rate limiter for
// the fallback logout endpoint. Auth.Close does not close custom
// limiters; the caller owns their lifecycle.
func WithLogoutIPRateLimiters(logoutIPLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(logoutIPLimiter) {
			o.logoutIPLimiter = logoutIPLimiter
		}
	}
}

// WithTOTPLimiter supplies a custom rate limiter for TOTP verification.
func WithTOTPLimiter(limiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(limiter) {
			o.totpLimiter = limiter
		}
	}
}

// WithPasskeyRegisterRateLimiters supplies a custom user-tier rate limiter
// for passkey registration. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithPasskeyRegisterRateLimiters(limiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(limiter) {
			o.passkeyRegisterLimiter = limiter
		}
	}
}

// WithPasskeyRegisterIPRateLimiters supplies a custom IP-tier rate limiter
// for passkey registration. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithPasskeyRegisterIPRateLimiters(limiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(limiter) {
			o.passkeyRegisterIPLimiter = limiter
		}
	}
}

// WithAuditRateLimiters supplies a custom user-tier rate limiter for the
// audit-log list endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithAuditRateLimiters(auditLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(auditLimiter) {
			o.auditLimiter = auditLimiter
		}
	}
}

// WithAuditIPRateLimiters supplies a custom IP-tier rate limiter for the
// audit-log list endpoint. Auth.Close does not close custom limiters;
// the caller owns their lifecycle.
func WithAuditIPRateLimiters(auditIPLimiter ratelimit.RateLimiter) Option {
	return func(o *options) {
		if !nilcheck.IsNil(auditIPLimiter) {
			o.auditIPLimiter = auditIPLimiter
		}
	}
}

func resolveLimiter(
	custom ratelimit.RateLimiter,
	window time.Duration,
	maxAttempts int,
	tick time.Duration,
	done <-chan struct{},
	owned *[]*ratelimit.Limiter,
) ratelimit.RateLimiter {
	if custom != nil {
		return custom
	}
	l := ratelimit.NewLimiter(window, maxAttempts)
	l.StartCleanup(tick, done)
	*owned = append(*owned, l)
	return l
}

// tokenKEKEnvVar is the only place the token keyring environment variable is read.
const tokenKEKEnvVar = "GOAUTH_TOKEN_KEK"

// resolveTokenKEK applies the environment keyring when the config leaves it
// unset; an explicit config value always wins. Config.Validate stays free of
// environment reads on purpose.
func resolveTokenKEK(cfg *config.Config) {
	if cfg.OAuth.TokenKEK != "" {
		return
	}
	cfg.OAuth.TokenKEK = strings.TrimSpace(os.Getenv(tokenKEKEnvVar))
}

// requireProviderTokenKEK fails closed when a provider is configured without a
// keyring. cfg must have passed Validate so Providers carries the resolved
// enable flags; there is no default, generated, or plaintext fallback.
func requireProviderTokenKEK(cfg *config.Config, hasCustomOAuth bool) error {
	if cfg.OAuth.TokenKEK != "" {
		return nil
	}
	if hasCustomOAuth {
		return autherr.Wrap(autherr.ErrOAuthTokenKEKMissing, autherr.CodeInvalidConfig, "goauth: invalid configuration")
	}
	for _, provider := range cfg.OAuth.Providers {
		if provider.Enabled {
			return autherr.Wrap(autherr.ErrOAuthTokenKEKMissing, autherr.CodeInvalidConfig, "goauth: invalid configuration")
		}
	}
	return nil
}

// NewWithStore initializes Auth using an existing db.CoreStore.
func NewWithStore(store db.CoreStore, cfg config.Config, opts ...Option) (*Auth, error) {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	hasCustomOAuth := o.oauthRegistry != nil || len(o.oauthProviders) > 0

	resolveTokenKEK(&cfg)
	if err := cfg.ValidateForExternalStore(); err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInvalidConfig, "goauth: invalid configuration")
	}

	if hasCustomOAuth && cfg.OAuth.StateSecret == "" {
		return nil, autherr.Wrap(autherr.ErrOAuthStateSecretRequired, autherr.CodeInvalidConfig, "goauth: invalid configuration")
	}
	if err := requireProviderTokenKEK(&cfg, hasCustomOAuth); err != nil {
		return nil, err
	}
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
	}

	hookDispatcher := hooks.NewDispatcher(o.hooks, o.hookMode, 0, slog.Default())

	var sendVerification email.SendVerificationEmailFunc
	if cfg.EmailHooks.SendVerificationEmail != nil {
		sendVerification = func(ctx context.Context, payload email.VerificationEmailPayload) error {
			return cfg.EmailHooks.SendVerificationEmail(ctx, payload.To, payload.Token)
		}
	}
	var sendPasswordReset email.SendPasswordResetEmailFunc
	if cfg.EmailHooks.SendPasswordResetEmail != nil {
		sendPasswordReset = func(ctx context.Context, payload email.PasswordResetEmailPayload) error {
			return cfg.EmailHooks.SendPasswordResetEmail(ctx, payload.To, payload.Token)
		}
	}
	var sendMagicLink email.SendMagicLinkEmailFunc
	if cfg.EmailHooks.SendMagicLinkEmail != nil {
		sendMagicLink = func(ctx context.Context, payload email.MagicLinkEmailPayload) error {
			return cfg.EmailHooks.SendMagicLinkEmail(ctx, payload.To, payload.Token)
		}
	}

	var emailDispatcher *email.AsyncDispatcher
	if sendVerification != nil || sendPasswordReset != nil || sendMagicLink != nil {
		emailDispatcher = email.NewAsyncDispatcher(email.DispatcherConfig{
			BaseURL:                   cfg.BaseURL,
			DisableAsyncEmailDispatch: cfg.DisableAsyncEmailDispatch,
			EmailDispatchTimeout:      cfg.EmailDispatchTimeout,
			SendVerificationEmail:     sendVerification,
			SendPasswordResetEmail:    sendPasswordReset,
			SendMagicLinkEmail:        sendMagicLink,
		}, slog.Default())
	}

	authSvc, err := auth.NewWithStore(cfg, store, emailDispatcher)
	if err != nil {
		return nil, err
	}

	sessionSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		return nil, err
	}

	auditStore, ok := store.(db.AuditStore)
	if !ok {
		return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.AuditStore", nil)
	}
	auditSvc, err := audit.NewService(auditStore)
	if err != nil {
		return nil, err
	}

	accountStore, ok := store.(db.AccountStore)
	if !ok {
		return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.AccountStore", nil)
	}
	userSvc, err := user.NewService(accountStore, auditSvc, hookDispatcher, o.hooks)
	if err != nil {
		return nil, err
	}

	var passkeySvc passkey.Service
	if cfg.WebAuthn.Enabled {
		passkeyStore, ok := store.(db.PasskeyStore)
		if !ok {
			return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.PasskeyStore", nil)
		}
		passkeySvc, err = passkey.NewService(cfg.WebAuthn, passkeyStore, hookDispatcher, &o.hooks, auditSvc)
		if err != nil {
			return nil, err
		}
	}

	type hookSetter interface {
		SetHookDispatcher(*hooks.Dispatcher)
	}
	if hs, ok := authSvc.(hookSetter); ok {
		hs.SetHookDispatcher(hookDispatcher)
	}
	if hs, ok := sessionSvc.(hookSetter); ok {
		hs.SetHookDispatcher(hookDispatcher)
	}

	limiterDone := make(chan struct{})
	cleanupTick := cfg.RateLimit.CleanupTick
	if cleanupTick <= 0 {
		cleanupTick = config.DefaultConfig().RateLimit.CleanupTick
	}
	var ownedLimiters []*ratelimit.Limiter
	loginLimiter := resolveLimiter(o.loginLimiter, cfg.RateLimit.LoginWindow, cfg.RateLimit.LoginMax, cleanupTick, limiterDone, &ownedLimiters)
	loginIPLimiter := resolveLimiter(o.loginIPLimiter, cfg.RateLimit.LoginWindow, cfg.RateLimit.LoginIPMax, cleanupTick, limiterDone, &ownedLimiters)
	resetLimiter := resolveLimiter(o.resetLimiter, cfg.RateLimit.ResetWindow, cfg.RateLimit.ResetMax, cleanupTick, limiterDone, &ownedLimiters)
	resetIPLimiter := resolveLimiter(o.resetIPLimiter, cfg.RateLimit.ResetWindow, cfg.RateLimit.ResetIPMax, cleanupTick, limiterDone, &ownedLimiters)
	signupLimiter := resolveLimiter(o.signupLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	signupIPLimiter := resolveLimiter(o.signupIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated resend buckets sized from the reset window: separate instances
	// so resend traffic cannot exhaust reset quota or vice versa, with no new
	// config surface.
	resendLimiter := resolveLimiter(o.resendLimiter, cfg.RateLimit.ResetWindow, cfg.RateLimit.ResetMax, cleanupTick, limiterDone, &ownedLimiters)
	resendIPLimiter := resolveLimiter(o.resendIPLimiter, cfg.RateLimit.ResetWindow, cfg.RateLimit.ResetIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated profile buckets sized from the signup window: separate
	// instances so profile traffic cannot exhaust signup quota or vice
	// versa, with no new config surface.
	profileLimiter := resolveLimiter(o.profileLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	profileIPLimiter := resolveLimiter(o.profileIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated delete buckets sized from the signup window, like the
	// profile buckets above: separate instances so deletion traffic
	// cannot exhaust profile or signup quota, with no new config surface.
	deleteLimiter := resolveLimiter(o.deleteLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	deleteIPLimiter := resolveLimiter(o.deleteIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated session buckets sized from the signup window, like the
	// profile/delete buckets above: separate instances so session
	// traffic cannot exhaust other quotas, with no new config surface.
	sessionLimiter := resolveLimiter(o.sessionLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	sessionIPLimiter := resolveLimiter(o.sessionIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated logout buckets sized from the signup window, like the
	// session buckets above: separate instances so fallback logout
	// traffic cannot exhaust other quotas, with no new config surface.
	logoutLimiter := resolveLimiter(
		o.logoutLimiter, cfg.RateLimit.SignupWindow,
		cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	logoutIPLimiter := resolveLimiter(
		o.logoutIPLimiter, cfg.RateLimit.SignupWindow,
		cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated passkey-registration buckets sized from the signup
	// window, like the profile/delete/session buckets above: separate
	// instances so registration traffic cannot exhaust other quotas,
	// with no new config surface.
	passkeyRegisterLimiter := resolveLimiter(o.passkeyRegisterLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	passkeyRegisterIPLimiter := resolveLimiter(o.passkeyRegisterIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	// Dedicated audit buckets sized from the signup window, like the
	// profile/delete/session buckets above: separate instances so audit
	// polling cannot exhaust other quotas, with no new config surface.
	auditLimiter := resolveLimiter(o.auditLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupMax, cleanupTick, limiterDone, &ownedLimiters)
	auditIPLimiter := resolveLimiter(o.auditIPLimiter, cfg.RateLimit.SignupWindow, cfg.RateLimit.SignupIPMax, cleanupTick, limiterDone, &ownedLimiters)
	oauthIPLimiter := resolveLimiter(o.oauthIPLimiter, cfg.RateLimit.OAuthWindow, cfg.RateLimit.OAuthIPMax, cleanupTick, limiterDone, &ownedLimiters)

	sessHandler := handler.NewSessionHandler(sessionSvc, &cfg)

	providers, err := newOAuthProviders(cfg.OAuth)
	if err != nil {
		close(limiterDone)
		return nil, err
	}
	registry := o.oauthRegistry
	if registry == nil {
		registry = oauth.NewRegistry()
	}
	for _, p := range providers {
		if err := registry.Register(p); err != nil {
			close(limiterDone)
			return nil, err
		}
	}
	for _, p := range o.oauthProviders {
		if err := registry.Register(p); err != nil {
			close(limiterDone)
			return nil, err
		}
	}
	var oauthSvc oauth.Service
	var oauthOpt handler.Option
	if len(providers) > 0 || hasCustomOAuth {
		oauthStore, ok := store.(db.Store)
		if !ok {
			close(limiterDone)
			return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.Store", nil)
		}
		oauthSvc, err = oauth.NewServiceWithRegistry(oauthStore, sessionSvc, registry, &cfg)
		if err != nil {
			close(limiterDone)
			return nil, err
		}
		if hs, ok := oauthSvc.(hookSetter); ok {
			hs.SetHookDispatcher(hookDispatcher)
		}
		oauthOpt = handler.WithOAuthRegistry(oauthSvc, registry)
	}

	var totpSvc totp.Service
	var totpLimiter ratelimit.RateLimiter
	if cfg.TOTP.EncryptionKey != "" || cfg.TOTP.Keyring != "" {
		twoFactorStore, ok := store.(db.TwoFactorStore)
		if !ok {
			close(limiterDone)
			return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.TwoFactorStore", nil)
		}
		window := cfg.TOTP.AttemptWindow
		if window <= 0 {
			window = 5 * time.Minute
		}
		maxAttempts := cfg.TOTP.MaxAttemptsPerWindow
		if maxAttempts <= 0 {
			maxAttempts = 5
		}
		totpLimiter = resolveLimiter(o.totpLimiter, window, maxAttempts, cleanupTick, limiterDone, &ownedLimiters)
		totpSvc, err = totp.NewServiceWithStore(twoFactorStore, cfg.TOTP, crypto.HashParams{
			Memory:      cfg.Argon2.Memory,
			Time:        cfg.Argon2.Time,
			Parallelism: cfg.Argon2.Parallelism,
			SaltLength:  cfg.Argon2.SaltLength,
			KeyLength:   cfg.Argon2.KeyLength,
		}, totpLimiter, slog.Default())
		if err != nil {
			close(limiterDone)
			return nil, err
		}
		if hs, ok := totpSvc.(hookSetter); ok {
			hs.SetHookDispatcher(hookDispatcher)
		}
	}

	ipResolver, err := ratelimit.NewIPResolverWithHeader(cfg.TrustedProxies, ratelimit.ProxyHeader(cfg.TrustedProxyHeader))
	if err != nil {
		close(limiterDone)
		return nil, err
	}

	handlerOpts := []handler.Option{
		handler.WithStore(store),
		handler.WithSessionService(sessionSvc),
		handler.WithSessionHandler(sessHandler),
		handler.WithUserService(userSvc),
		handler.WithAuditService(auditSvc),
		handler.WithPasskeyService(passkeySvc),
		handler.WithPasskeyRegisterLimiters(passkeyRegisterLimiter),
		handler.WithPasskeyRegisterIPLimiters(passkeyRegisterIPLimiter),
		handler.WithAuditLimiters(auditLimiter),
		handler.WithAuditIPLimiters(auditIPLimiter),
		handler.WithRateLimiters(loginLimiter, resetLimiter, signupLimiter),
		handler.WithIPRateLimiters(loginIPLimiter, resetIPLimiter, signupIPLimiter),
		handler.WithResendLimiters(resendLimiter),
		handler.WithResendIPLimiters(resendIPLimiter),
		handler.WithProfileLimiters(profileLimiter),
		handler.WithProfileIPLimiters(profileIPLimiter),
		handler.WithDeleteLimiters(deleteLimiter),
		handler.WithDeleteIPLimiters(deleteIPLimiter),
		handler.WithSessionLimiters(sessionLimiter),
		handler.WithSessionIPLimiters(sessionIPLimiter),
		handler.WithLogoutLimiters(logoutLimiter),
		handler.WithLogoutIPLimiters(logoutIPLimiter),
		handler.WithOAuthIPLimiters(oauthIPLimiter),
		handler.WithIPResolver(ipResolver),
		handler.WithHookDispatcher(hookDispatcher),
		handler.WithLogger(slog.Default()),
	}
	if oauthOpt != nil {
		handlerOpts = append(handlerOpts, oauthOpt)
	}
	if totpSvc != nil {
		handlerOpts = append(handlerOpts, handler.WithTOTPService(totpSvc))
	}
	if totpLimiter != nil {
		handlerOpts = append(handlerOpts, handler.WithTOTPLimiter(totpLimiter))
	}

	var magicLinkSvc magiclink.Service
	var magicLinkLimiter ratelimit.RateLimiter
	var magicLinkIPLimiter ratelimit.RateLimiter
	if cfg.MagicLink.Enabled {
		if sendMagicLink == nil {
			close(limiterDone)
			return nil, autherr.New(autherr.CodeInvalidConfig, "magic link requires EmailHooks.SendMagicLinkEmail", nil)
		}
		backingStore, ok := store.(db.MagicLinkBackingStore)
		if !ok {
			close(limiterDone)
			return nil, autherr.New(autherr.CodeDatabaseError, "store does not implement db.MagicLinkBackingStore", nil)
		}
		magicLinkStore := backingStore.MagicLinkTokens()
		magicLinkLimiter = resolveLimiter(nil, cfg.MagicLink.RateLimitWindow, cfg.MagicLink.RateLimitMax, cleanupTick, limiterDone, &ownedLimiters)
		magicLinkIPLimiter = resolveLimiter(nil, cfg.MagicLink.RateLimitWindow, cfg.MagicLink.RateLimitIPMax, cleanupTick, limiterDone, &ownedLimiters)
		magicLinkSvc, err = magiclink.NewService(magiclink.Dependencies{
			Config:          &cfg,
			Store:           backingStore,
			MagicLinkStore:  magicLinkStore,
			SessionSvc:      sessionSvc,
			EmailDispatcher: emailDispatcher,
			TOTPSvc:         totpSvc,
			HookDispatcher:  hookDispatcher,
			AuditSvc:        auditSvc,
		})
		if err != nil {
			close(limiterDone)
			return nil, err
		}
		handlerOpts = append(handlerOpts,
			handler.WithMagicLinkService(magicLinkSvc),
			handler.WithMagicLinkLimiters(magicLinkLimiter, magicLinkIPLimiter),
		)
	}

	h := handler.New(cfg, authSvc, handlerOpts...)

	a := &Auth{
		store:                    store,
		cfg:                      cfg,
		emailDispatcher:          emailDispatcher,
		hookDispatcher:           hookDispatcher,
		handler:                  h,
		authSvc:                  authSvc,
		sessionSvc:               sessionSvc,
		userSvc:                  userSvc,
		auditSvc:                 auditSvc,
		passkeySvc:               passkeySvc,
		magicLinkSvc:             magicLinkSvc,
		oauth:                    oauthSvc,
		totp:                     totpSvc,
		sessionHandler:           sessHandler,
		loginLimiter:             loginLimiter,
		loginIPLimiter:           loginIPLimiter,
		resetLimiter:             resetLimiter,
		resetIPLimiter:           resetIPLimiter,
		resendLimiter:            resendLimiter,
		resendIPLimiter:          resendIPLimiter,
		profileLimiter:           profileLimiter,
		profileIPLimiter:         profileIPLimiter,
		deleteLimiter:            deleteLimiter,
		deleteIPLimiter:          deleteIPLimiter,
		sessionLimiter:           sessionLimiter,
		sessionIPLimiter:         sessionIPLimiter,
		logoutLimiter:            logoutLimiter,
		logoutIPLimiter:          logoutIPLimiter,
		signupLimiter:            signupLimiter,
		signupIPLimiter:          signupIPLimiter,
		oauthIPLimiter:           oauthIPLimiter,
		totpLimiter:              totpLimiter,
		magicLinkLimiter:         magicLinkLimiter,
		magicLinkIPLimiter:       magicLinkIPLimiter,
		passkeyRegisterLimiter:   passkeyRegisterLimiter,
		passkeyRegisterIPLimiter: passkeyRegisterIPLimiter,
		auditLimiter:             auditLimiter,
		auditIPLimiter:           auditIPLimiter,
		ownedLimiters:            ownedLimiters,
		limiterDone:              limiterDone,
	}
	return a, nil
}

// newOAuthProviders instantiates every enabled entry of the resolved provider
// config. cfg must have passed Config.Validate, which merges the typed sections
// into cfg.Providers and applies defaults.
func newOAuthProviders(cfg config.OAuthConfig) (map[string]oauth.Provider, error) {
	providers := make(map[string]oauth.Provider, len(cfg.Providers))
	for id, pcfg := range cfg.Providers {
		if !pcfg.Enabled {
			continue
		}
		p, err := oauth.NewProvider(id, pcfg)
		if err != nil {
			return nil, err
		}
		providers[id] = p
	}
	return providers, nil
}

// Close terminates the underlying storage connection and background cleanups.
// It is fully idempotent; subsequent calls return the result of the first close.
func (a *Auth) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		if a.limiterDone != nil {
			close(a.limiterDone)
		}
		for _, l := range a.ownedLimiters {
			l.Close()
		}
		if a.emailDispatcher != nil {
			timeout := a.cfg.EmailDispatchTimeout
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			if err := a.emailDispatcher.Shutdown(ctx); err != nil && a.closeErr == nil {
				a.closeErr = err
			}
		}
		if a.hookDispatcher != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := a.hookDispatcher.Shutdown(ctx); err != nil && a.closeErr == nil {
				a.closeErr = err
			}
		}
		if a.store != nil {
			if err := a.store.Close(); err != nil && a.closeErr == nil {
				a.closeErr = err
			}
		}
	})
	return a.closeErr
}

// Store returns the underlying storage abstraction implementation.
func (a *Auth) Store() db.CoreStore {
	if a == nil {
		return nil
	}
	return a.store
}

// RequireAuth returns middleware that validates session credentials from cookies or Bearer headers.
func (a *Auth) RequireAuth(next http.Handler) http.Handler {
	if a == nil {
		return handler.RequireAuth(nil, nil)(next)
	}
	return handler.RequireAuth(a.sessionSvc, &a.cfg)(next)
}

// CSRF returns middleware that enforces Double Submit Cookie CSRF protection.
func (a *Auth) CSRF(next http.Handler) http.Handler {
	if a == nil {
		return csrf.Middleware(nil)(next)
	}
	return csrf.Middleware(&a.cfg)(next)
}

// Handler returns the root HTTP handler, or a fail-closed stub when Auth is unconfigured.
func (a *Auth) Handler() http.Handler {
	if a == nil || nilcheck.IsNil(a.handler) {
		return unconfiguredHandler{}
	}
	return a.handler
}

// AuthService returns the core authentication service, or a fail-closed stub
// when Auth is unconfigured.
func (a *Auth) AuthService() auth.Service {
	if a == nil || nilcheck.IsNil(a.authSvc) {
		return unconfiguredAuthService{}
	}
	return a.authSvc
}

// SessionService returns the session management service, or a fail-closed stub
// when Auth is unconfigured.
func (a *Auth) SessionService() session.Service {
	if a == nil || nilcheck.IsNil(a.sessionSvc) {
		return unconfiguredSessionService{}
	}
	return a.sessionSvc
}

// UserService returns the self-service user management service, or a
// fail-closed stub when Auth is unconfigured.
func (a *Auth) UserService() user.Service {
	if a == nil || nilcheck.IsNil(a.userSvc) {
		return unconfiguredUserService{}
	}
	return a.userSvc
}

// AuditService returns the security audit log service, or a fail-closed stub
// when Auth is unconfigured.
func (a *Auth) AuditService() audit.Service {
	if a == nil || nilcheck.IsNil(a.auditSvc) {
		return unconfiguredAuditService{}
	}
	return a.auditSvc
}

// PasskeyService returns the WebAuthn / Passkey service, or a fail-closed stub
// when WebAuthn is disabled.
func (a *Auth) PasskeyService() passkey.Service {
	if a == nil || nilcheck.IsNil(a.passkeySvc) {
		return unconfiguredPasskeyService{}
	}
	return a.passkeySvc
}

// MagicLinkService returns the passwordless magic link service, or a
// fail-closed stub when it is disabled.
func (a *Auth) MagicLinkService() magiclink.Service {
	if a == nil || nilcheck.IsNil(a.magicLinkSvc) {
		return unconfiguredMagicLinkService{}
	}
	return a.magicLinkSvc
}

// SessionHandler returns the HTTP handler for session management, or a
// fail-closed handler when Auth is unconfigured.
func (a *Auth) SessionHandler() *handler.SessionHandler {
	if a == nil || nilcheck.IsNil(a.sessionHandler) {
		return handler.NewSessionHandler(unconfiguredSessionService{}, nil)
	}
	return a.sessionHandler
}

// OAuthService returns the configured OAuth service, or an unconfigured
// implementation that fails closed with a typed autherr error.
func (a *Auth) OAuthService() oauth.Service {
	if a == nil || nilcheck.IsNil(a.oauth) {
		return unconfiguredOAuthService{}
	}
	return a.oauth
}

// TOTPService returns the configured TOTP two-factor authentication service,
// or an unconfigured implementation that fails closed with a typed autherr error.
func (a *Auth) TOTPService() totp.Service {
	if a == nil || nilcheck.IsNil(a.totp) {
		return unconfiguredTOTPService{}
	}
	return a.totp
}

// PurgeExpiredSessions deletes all sessions past their absolute expiration or idle timeout across all users.
func (a *Auth) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	if a == nil || nilcheck.IsNil(a.sessionSvc) {
		return 0, errSessionNotConfigured
	}
	return a.sessionSvc.PurgeExpired(ctx)
}

// EmailDispatcher returns the configured email dispatcher.
func (a *Auth) EmailDispatcher() email.Dispatcher {
	if a == nil || a.emailDispatcher == nil {
		return nil
	}
	return a.emailDispatcher
}

var (
	errAuthNotConfigured      = autherr.New(autherr.CodeInvalidConfig, "auth is not configured", nil)
	errSessionNotConfigured   = autherr.New(autherr.CodeInvalidConfig, "session is not configured", nil)
	errUserNotConfigured      = autherr.New(autherr.CodeInvalidConfig, "user is not configured", nil)
	errAuditNotConfigured     = autherr.New(autherr.CodeInvalidConfig, "audit is not configured", nil)
	errPasskeyNotConfigured   = autherr.New(autherr.CodeInvalidConfig, "passkey is not configured", nil)
	errMagicLinkNotConfigured = autherr.New(autherr.CodeInvalidConfig, "magic link is not configured", nil)
	errOAuthNotConfigured     = autherr.New(autherr.CodeInvalidConfig, "oauth is not configured", nil)
	errTOTPNotConfigured      = autherr.New(autherr.CodeInvalidConfig, "totp is not configured", nil)
)

type unconfiguredHandler struct{}

func (unconfiguredHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	autherr.WriteJSON(w, errAuthNotConfigured)
}

type unconfiguredAuthService struct{}

var _ auth.Service = unconfiguredAuthService{}

func (unconfiguredAuthService) Signup(context.Context, auth.SignupRequest) (*db.UserView, error) {
	return nil, errAuthNotConfigured
}

func (unconfiguredAuthService) Login(context.Context, auth.LoginRequest) (*db.UserView, error) {
	return nil, errAuthNotConfigured
}

func (unconfiguredAuthService) Logout(context.Context, string) error {
	return errAuthNotConfigured
}

func (unconfiguredAuthService) VerifyEmail(context.Context, auth.VerifyEmailRequest) (*db.UserView, error) {
	return nil, errAuthNotConfigured
}

func (unconfiguredAuthService) RequestPasswordReset(context.Context, auth.PasswordResetRequest) error {
	return errAuthNotConfigured
}

func (unconfiguredAuthService) ResendVerification(context.Context, auth.ResendVerificationRequest) error {
	return errAuthNotConfigured
}

func (unconfiguredAuthService) ResetPassword(context.Context, auth.PasswordResetConfirmRequest) (*db.UserView, error) {
	return nil, errAuthNotConfigured
}

type unconfiguredSessionService struct{}

var _ session.Service = unconfiguredSessionService{}

func (unconfiguredSessionService) CreateSession(context.Context, uuid.UUID, uint32, db.SessionType, string, string) (*session.Session, string, error) {
	return nil, "", errSessionNotConfigured
}

func (unconfiguredSessionService) GetSession(context.Context, string) (*session.Session, error) {
	return nil, errSessionNotConfigured
}

func (unconfiguredSessionService) InvalidateSession(context.Context, string) error {
	return errSessionNotConfigured
}

func (unconfiguredSessionService) InvalidateAllUserSessions(context.Context, uuid.UUID) error {
	return errSessionNotConfigured
}

func (unconfiguredSessionService) RotateSession(context.Context, string, string, string) (*session.Session, string, error) {
	return nil, "", errSessionNotConfigured
}

func (unconfiguredSessionService) ListSessions(context.Context, uuid.UUID) ([]*session.Session, error) {
	return nil, errSessionNotConfigured
}

func (unconfiguredSessionService) PurgeExpired(context.Context) (int64, error) {
	return 0, errSessionNotConfigured
}

type unconfiguredUserService struct{}

var _ user.Service = unconfiguredUserService{}

func (unconfiguredUserService) GetProfile(context.Context, uuid.UUID) (*db.UserView, error) {
	return nil, errUserNotConfigured
}

func (unconfiguredUserService) UpdateProfile(context.Context, uuid.UUID, user.UpdateProfileRequest, string, string) (*db.UserView, error) {
	return nil, errUserNotConfigured
}

func (unconfiguredUserService) DeleteAccount(context.Context, uuid.UUID, string, string) error {
	return errUserNotConfigured
}

type unconfiguredAuditService struct{}

var _ audit.Service = unconfiguredAuditService{}

func (unconfiguredAuditService) Record(context.Context, *db.AuditLog) error {
	return errAuditNotConfigured
}

func (unconfiguredAuditService) RecordTx(context.Context, db.AuditLogStore, *db.AuditLog) error {
	return errAuditNotConfigured
}

// LogRecorded has no error return, so the stub is a no-op rather than failing loudly.
func (unconfiguredAuditService) LogRecorded(context.Context, *db.AuditLog) {}

func (unconfiguredAuditService) List(context.Context, db.AuditLogFilter) ([]*db.AuditLog, error) {
	return nil, errAuditNotConfigured
}

type unconfiguredPasskeyService struct{}

var _ passkey.Service = unconfiguredPasskeyService{}

func (unconfiguredPasskeyService) BeginRegistration(context.Context, uuid.UUID) (*protocol.CredentialCreation, error) {
	return nil, errPasskeyNotConfigured
}

func (unconfiguredPasskeyService) FinishRegistration(context.Context, uuid.UUID, string, *http.Request) (*db.WebAuthnCredential, error) {
	return nil, errPasskeyNotConfigured
}

func (unconfiguredPasskeyService) BeginLogin(context.Context, string) (*protocol.CredentialAssertion, error) {
	return nil, errPasskeyNotConfigured
}

func (unconfiguredPasskeyService) FinishLogin(context.Context, *http.Request) (*db.User, error) {
	return nil, errPasskeyNotConfigured
}

func (unconfiguredPasskeyService) ListCredentials(context.Context, uuid.UUID) ([]*db.WebAuthnCredential, error) {
	return nil, errPasskeyNotConfigured
}

func (unconfiguredPasskeyService) DeleteCredential(context.Context, uuid.UUID, uuid.UUID, *http.Request) error {
	return errPasskeyNotConfigured
}

type unconfiguredMagicLinkService struct{}

var _ magiclink.Service = unconfiguredMagicLinkService{}

func (unconfiguredMagicLinkService) Request(context.Context, string, string, string) error {
	return errMagicLinkNotConfigured
}

// Verify never populates the raw session token field of magiclink.VerifyResult.
func (unconfiguredMagicLinkService) Verify(context.Context, string, db.SessionType, string, string) (*magiclink.VerifyResult, error) {
	return nil, errMagicLinkNotConfigured
}

type unconfiguredOAuthService struct{}

var _ oauth.Service = unconfiguredOAuthService{}

func (unconfiguredOAuthService) InitiateFlow(http.ResponseWriter, *http.Request, string) (string, error) {
	return "", errOAuthNotConfigured
}

func (unconfiguredOAuthService) HandleCallback(context.Context, http.ResponseWriter, *http.Request, string, string, string, db.SessionType) (*session.Session, string, string, error) {
	return nil, "", "", errOAuthNotConfigured
}

func (unconfiguredOAuthService) LinkedAccountToken(context.Context, uuid.UUID, string) (*oauth.OAuthToken, error) {
	return nil, errOAuthNotConfigured
}

type unconfiguredTOTPService struct{}

var _ totp.Service = unconfiguredTOTPService{}

func (unconfiguredTOTPService) Enroll(context.Context, uuid.UUID) (*totp.EnrollmentResponse, error) {
	return nil, errTOTPNotConfigured
}

func (unconfiguredTOTPService) ConfirmEnrollment(context.Context, uuid.UUID, string) ([]string, error) {
	return nil, errTOTPNotConfigured
}

func (unconfiguredTOTPService) CreateChallengeToken(context.Context, uuid.UUID) (string, error) {
	return "", errTOTPNotConfigured
}

func (unconfiguredTOTPService) ValidateChallengeToken(context.Context, string) (*db.TwoFactorToken, error) {
	return nil, errTOTPNotConfigured
}

func (unconfiguredTOTPService) RecordTokenAttempt(context.Context, string) (int, error) {
	return 0, errTOTPNotConfigured
}

func (unconfiguredTOTPService) VerifyCode(context.Context, uuid.UUID, string, string) error {
	return errTOTPNotConfigured
}

func (unconfiguredTOTPService) VerifyBackupCode(context.Context, uuid.UUID, string, string) error {
	return errTOTPNotConfigured
}

func (unconfiguredTOTPService) ConsumeChallengeToken(context.Context, string) (*db.UserView, error) {
	return nil, errTOTPNotConfigured
}

func (unconfiguredTOTPService) DisableTOTP(context.Context, uuid.UUID, string, string) error {
	return errTOTPNotConfigured
}

func (unconfiguredTOTPService) Status(context.Context, uuid.UUID) (bool, error) {
	return false, errTOTPNotConfigured
}

func (unconfiguredTOTPService) RetryAfter(uuid.UUID) time.Duration {
	return 0
}
