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
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/handler"
	"github.com/kaiizer777/go-auth/oauth"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
)

// Auth is the main entry point for the authentication library.
type Auth struct {
	store           db.Store
	cfg             config.Config
	emailDispatcher *email.AsyncDispatcher

	// Handler is the root HTTP handler with mounted routes and middleware.
	Handler http.Handler

	// Auth is the core authentication service.
	Auth auth.Service

	// Session is the session management service.
	Session session.Service

	oauth oauth.Service
	totp  totp.Service

	// SessionHandler is the HTTP handler for session management.
	SessionHandler *handler.SessionHandler

	loginLimiter    *ratelimit.Limiter
	loginIPLimiter  *ratelimit.Limiter
	resetLimiter    *ratelimit.Limiter
	resetIPLimiter  *ratelimit.Limiter
	signupLimiter   *ratelimit.Limiter
	signupIPLimiter *ratelimit.Limiter
	oauthIPLimiter  *ratelimit.Limiter
	totpLimiter     *ratelimit.Limiter
	limiterDone     chan struct{}
	closeErr        error
	closeOnce       sync.Once
}

// Option configures optional dependencies for NewWithStore.
type Option func(*options)

type options struct {
	oauthProviders []oauth.Provider
	oauthRegistry  oauth.Registry
}

// WithOAuthProvider registers a custom OAuth provider on the Auth instance's registry.
func WithOAuthProvider(p oauth.Provider) Option {
	return func(o *options) {
		if !isNilInterface(p) {
			o.oauthProviders = append(o.oauthProviders, p)
		}
	}
}

// WithOAuthRegistry supplies an OAuth provider registry for NewWithStore.
func WithOAuthRegistry(r oauth.Registry) Option {
	return func(o *options) {
		if !isNilInterface(r) {
			o.oauthRegistry = r
		}
	}
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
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

// NewWithStore initializes Auth using an existing db.Store.
func NewWithStore(store db.Store, cfg config.Config, opts ...Option) (*Auth, error) {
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
	if isNilInterface(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
	}

	sendVerification := cfg.SendVerificationEmail
	if cfg.EmailHooks.SendVerificationEmail != nil {
		sendVerification = func(ctx context.Context, payload email.VerificationEmailPayload) error {
			return cfg.EmailHooks.SendVerificationEmail(ctx, payload.To, payload.Token)
		}
	}
	sendPasswordReset := cfg.SendPasswordResetEmail
	if cfg.EmailHooks.SendPasswordResetEmail != nil {
		sendPasswordReset = func(ctx context.Context, payload email.PasswordResetEmailPayload) error {
			return cfg.EmailHooks.SendPasswordResetEmail(ctx, payload.To, payload.Token)
		}
	}

	var emailDispatcher *email.AsyncDispatcher
	if sendVerification != nil || sendPasswordReset != nil {
		emailDispatcher = email.NewAsyncDispatcher(email.DispatcherConfig{
			BaseURL:                   cfg.BaseURL,
			DisableAsyncEmailDispatch: cfg.DisableAsyncEmailDispatch,
			EmailDispatchTimeout:      cfg.EmailDispatchTimeout,
			SendVerificationEmail:     sendVerification,
			SendPasswordResetEmail:    sendPasswordReset,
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

	loginLimiter := ratelimit.NewLimiter(cfg.RateLimitLoginWindow, cfg.RateLimitLoginMax)
	loginIPLimiter := ratelimit.NewLimiter(cfg.RateLimitLoginWindow, cfg.RateLimitLoginIPMax)
	resetLimiter := ratelimit.NewLimiter(cfg.RateLimitResetWindow, cfg.RateLimitResetMax)
	resetIPLimiter := ratelimit.NewLimiter(cfg.RateLimitResetWindow, cfg.RateLimitResetIPMax)
	signupLimiter := ratelimit.NewLimiter(cfg.RateLimitSignupWindow, cfg.RateLimitSignupMax)
	signupIPLimiter := ratelimit.NewLimiter(cfg.RateLimitSignupWindow, cfg.RateLimitSignupIPMax)
	oauthIPLimiter := ratelimit.NewLimiter(cfg.RateLimitOAuthWindow, cfg.RateLimitOAuthIPMax)

	limiterDone := make(chan struct{})
	cleanupTick := cfg.RateLimitCleanupTick
	if cleanupTick <= 0 {
		cleanupTick = config.DefaultConfig().RateLimitCleanupTick
	}
	loginLimiter.StartCleanup(cleanupTick, limiterDone)
	loginIPLimiter.StartCleanup(cleanupTick, limiterDone)
	resetLimiter.StartCleanup(cleanupTick, limiterDone)
	resetIPLimiter.StartCleanup(cleanupTick, limiterDone)
	signupLimiter.StartCleanup(cleanupTick, limiterDone)
	signupIPLimiter.StartCleanup(cleanupTick, limiterDone)
	oauthIPLimiter.StartCleanup(cleanupTick, limiterDone)

	sessHandler := handler.NewSessionHandlerWithStore(sessionSvc, &cfg)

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
		oauthSvc, err = oauth.NewServiceWithRegistry(store, sessionSvc, registry, &cfg)
		if err != nil {
			close(limiterDone)
			return nil, err
		}
		oauthOpt = handler.WithOAuthRegistry(oauthSvc, registry)
	}

	var totpSvc totp.Service
	var totpLimiter *ratelimit.Limiter
	if cfg.TOTP.EncryptionKey != "" || cfg.TOTP.Keyring != "" {
		window := cfg.TOTP.AttemptWindow
		if window <= 0 {
			window = 5 * time.Minute
		}
		maxAttempts := cfg.TOTP.MaxAttemptsPerWindow
		if maxAttempts <= 0 {
			maxAttempts = 5
		}
		totpLimiter = ratelimit.NewLimiter(window, maxAttempts)
		totpLimiter.StartCleanup(cleanupTick, limiterDone)
		totpSvc, err = totp.NewServiceWithStore(store, cfg.TOTP, totpLimiter, slog.Default())
		if err != nil {
			close(limiterDone)
			return nil, err
		}
	}

	handlerOpts := []handler.Option{
		handler.WithStore(store),
		handler.WithSessionService(sessionSvc),
		handler.WithSessionHandler(sessHandler),
		handler.WithRateLimiters(loginLimiter, resetLimiter, signupLimiter),
		handler.WithIPRateLimiters(loginIPLimiter, resetIPLimiter, signupIPLimiter),
		handler.WithOAuthIPLimiters(oauthIPLimiter),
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
	h, err := handler.New(cfg, authSvc, handlerOpts...)
	if err != nil {
		close(limiterDone)
		return nil, err
	}

	a := &Auth{
		store:           store,
		cfg:             cfg,
		emailDispatcher: emailDispatcher,
		Handler:         h,
		Auth:            authSvc,
		Session:         sessionSvc,
		oauth:           oauthSvc,
		totp:            totpSvc,
		SessionHandler:  sessHandler,
		loginLimiter:    loginLimiter,
		loginIPLimiter:  loginIPLimiter,
		resetLimiter:    resetLimiter,
		resetIPLimiter:  resetIPLimiter,
		signupLimiter:   signupLimiter,
		signupIPLimiter: signupIPLimiter,
		oauthIPLimiter:  oauthIPLimiter,
		totpLimiter:     totpLimiter,
		limiterDone:     limiterDone,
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
		if c, ok := a.Handler.(interface{ Close() }); ok {
			c.Close()
		}
		if a.loginLimiter != nil {
			a.loginLimiter.Close()
		}
		if a.loginIPLimiter != nil {
			a.loginIPLimiter.Close()
		}
		if a.resetLimiter != nil {
			a.resetLimiter.Close()
		}
		if a.resetIPLimiter != nil {
			a.resetIPLimiter.Close()
		}
		if a.signupLimiter != nil {
			a.signupLimiter.Close()
		}
		if a.signupIPLimiter != nil {
			a.signupIPLimiter.Close()
		}
		if a.oauthIPLimiter != nil {
			a.oauthIPLimiter.Close()
		}
		if a.totpLimiter != nil {
			a.totpLimiter.Close()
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
		if a.store != nil {
			if err := a.store.Close(); err != nil && a.closeErr == nil {
				a.closeErr = err
			}
		}
	})
	return a.closeErr
}

// Store returns the underlying storage abstraction implementation.
func (a *Auth) Store() db.Store {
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
	return handler.RequireAuth(a.Session, &a.cfg)(next)
}

// CSRF returns middleware that enforces Double Submit Cookie CSRF protection.
func (a *Auth) CSRF(next http.Handler) http.Handler {
	if a == nil {
		return csrf.Middleware(nil)(next)
	}
	return csrf.Middleware(&a.cfg)(next)
}

// SessionService returns the configured session service.
func (a *Auth) SessionService() session.Service {
	if a == nil {
		return nil
	}
	return a.Session
}

// OAuthService returns the configured OAuth service, or an unconfigured
// implementation that fails closed with a typed autherr error.
func (a *Auth) OAuthService() oauth.Service {
	if a == nil || isNilInterface(a.oauth) {
		return unconfiguredOAuthService{}
	}
	return a.oauth
}

// TOTPService returns the configured TOTP two-factor authentication service,
// or an unconfigured implementation that fails closed with a typed autherr error.
func (a *Auth) TOTPService() totp.Service {
	if a == nil || isNilInterface(a.totp) {
		return unconfiguredTOTPService{}
	}
	return a.totp
}

// PurgeExpiredSessions deletes all sessions past their absolute expiration or idle timeout across all users.
func (a *Auth) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	if a == nil || isNilInterface(a.Session) {
		return 0, nil
	}
	return a.Session.PurgeExpired(ctx)
}

// EmailDispatcher returns the configured email dispatcher.
func (a *Auth) EmailDispatcher() email.Dispatcher {
	if a == nil || a.emailDispatcher == nil {
		return nil
	}
	return a.emailDispatcher
}

var (
	errOAuthNotConfigured = autherr.New(autherr.CodeInvalidConfig, "oauth is not configured", nil)
	errTOTPNotConfigured  = autherr.New(autherr.CodeInvalidConfig, "totp is not configured", nil)
)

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

func (unconfiguredTOTPService) ConsumeChallengeToken(context.Context, string) (*db.User, error) {
	return nil, errTOTPNotConfigured
}

func (unconfiguredTOTPService) DisableTOTP(context.Context, uuid.UUID, string, string) error {
	return errTOTPNotConfigured
}

func (unconfiguredTOTPService) Status(context.Context, uuid.UUID) (bool, error) {
	return false, errTOTPNotConfigured
}
