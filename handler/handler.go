package handler

import (
	"bytes"
	"context"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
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

// Pinger checks backend storage availability for the /health endpoint.
type Pinger interface {
	// Ping checks backend connectivity and returns an error if unavailable.
	Ping(ctx context.Context) error
}

// OAuthService handles OAuth flow initiation and callback completion.
type OAuthService interface {
	// InitiateFlow starts an OAuth authorization flow and returns the provider redirect URL.
	InitiateFlow(w http.ResponseWriter, r *http.Request, providerID string) (string, error)
	// HandleCallback completes an OAuth callback and returns the created session, raw token, and redirect target.
	HandleCallback(ctx context.Context, w http.ResponseWriter, r *http.Request, providerID, code, state string, sessionType db.SessionType) (*session.Session, string, string, error)
}

// OAuthRegistry resolves configured OAuth providers by slug.
type OAuthRegistry interface {
	// Get returns the configured provider for providerID.
	Get(providerID string) (oauth.Provider, error)
}

// Handler is a pure HTTP router and middleware assembler for authentication,
// session, OAuth, and TOTP endpoints.
type Handler struct {
	mux                      *http.ServeMux
	chain                    http.Handler
	pinger                   Pinger
	cfg                      config.Config
	authSvc                  auth.Service
	sessionSvc               session.Service
	oauthSvc                 OAuthService
	oauthRegistry            OAuthRegistry
	sessHandler              *SessionHandler
	loginLimiter             ratelimit.RateLimiter
	signupLimiter            ratelimit.RateLimiter
	resetLimiter             ratelimit.RateLimiter
	loginIPLimiter           ratelimit.RateLimiter
	signupIPLimiter          ratelimit.RateLimiter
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
	oauthIPLimiter           ratelimit.RateLimiter
	totpSvc                  totp.Service
	userSvc                  user.Service
	auditSvc                 audit.Service
	auditLimiter             ratelimit.RateLimiter
	auditIPLimiter           ratelimit.RateLimiter
	passkeySvc               passkey.Service
	passkeyRegisterLimiter   ratelimit.RateLimiter
	passkeyRegisterIPLimiter ratelimit.RateLimiter
	magicLinkSvc             magiclink.Service
	totpLimiter              ratelimit.RateLimiter
	magicLinkLimiter         ratelimit.RateLimiter
	magicLinkIPLimiter       ratelimit.RateLimiter
	ipResolver               *ratelimit.IPResolver
	hookDispatcher           *hooks.Dispatcher
	logger                   *slog.Logger
}

// WithHookDispatcher injects a lifecycle hook dispatcher into Handler.
func WithHookDispatcher(d *hooks.Dispatcher) Option {
	return func(h *Handler) {
		h.hookDispatcher = d
	}
}

// WithLogger injects the logger used by the chain's panic recovery.
// A nil logger resolves to slog.Default() in New.
func WithLogger(logger *slog.Logger) Option {
	return func(h *Handler) {
		h.logger = logger
	}
}

// WithMagicLinkService attaches a magic link service to the Handler.
func WithMagicLinkService(svc magiclink.Service) Option {
	return func(h *Handler) {
		h.magicLinkSvc = svc
	}
}

// WithMagicLinkLimiters attaches email and IP rate limiters for magic link initiation.
func WithMagicLinkLimiters(emailLimiter, ipLimiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.magicLinkLimiter = emailLimiter
		h.magicLinkIPLimiter = ipLimiter
	}
}

// Option configures optional dependencies for Handler.
type Option func(*Handler)

// WithIPResolver injects a proxy-aware IPResolver for client IP extraction.
func WithIPResolver(r *ratelimit.IPResolver) Option {
	return func(h *Handler) {
		h.ipResolver = r
	}
}

// WithStore wires a Pinger as the health-check when no explicit Pinger is set.
func WithStore(pinger Pinger) Option {
	return func(h *Handler) {
		if nilcheck.IsNil(h.pinger) && !nilcheck.IsNil(pinger) {
			h.pinger = pinger
		}
	}
}

// WithPinger attaches a health-check Pinger to the Handler.
func WithPinger(pinger Pinger) Option {
	return func(h *Handler) {
		h.pinger = pinger
	}
}

// WithSessionService attaches a session service to the Handler.
func WithSessionService(svc session.Service) Option {
	return func(h *Handler) {
		h.sessionSvc = svc
	}
}

// WithSessionHandler attaches a pre-configured SessionHandler.
func WithSessionHandler(sh *SessionHandler) Option {
	return func(h *Handler) {
		h.sessHandler = sh
	}
}

// WithUserService attaches a user.Service for self-service user endpoints.
func WithUserService(us user.Service) Option {
	return func(h *Handler) {
		if !nilcheck.IsNil(us) {
			h.userSvc = us
		}
	}
}

// WithAuditService attaches an audit.Service for security audit log endpoints.
func WithAuditService(as audit.Service) Option {
	return func(h *Handler) {
		if !nilcheck.IsNil(as) {
			h.auditSvc = as
		}
	}
}

// WithPasskeyService attaches a passkey.Service for WebAuthn / Passkey endpoints.
func WithPasskeyService(ps passkey.Service) Option {
	return func(h *Handler) {
		if !nilcheck.IsNil(ps) {
			h.passkeySvc = ps
		}
	}
}

// WithOAuthRegistry attaches the OAuth linking service and the registry that
// resolves dynamic providers, so the handler's gate accepts them.
func WithOAuthRegistry(svc OAuthService, registry OAuthRegistry) Option {
	return func(h *Handler) {
		h.oauthSvc = svc
		h.oauthRegistry = registry
	}
}

// WithRateLimiters attaches custom rate limiters to the Handler.
func WithRateLimiters(login, reset, signup ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.loginLimiter = login
		h.resetLimiter = reset
		h.signupLimiter = signup
	}
}

// WithIPRateLimiters attaches custom IP-tier rate limiters to the Handler.
func WithIPRateLimiters(loginIP, resetIP, signupIP ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.loginIPLimiter = loginIP
		h.resetIPLimiter = resetIP
		h.signupIPLimiter = signupIP
	}
}

// WithOAuthIPLimiters attaches a custom IP-tier rate limiter for the
// OAuth initiate/callback routes. No account tier exists: no identity is
// authenticated before the callback completes.
func WithOAuthIPLimiters(oauthIP ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.oauthIPLimiter = oauthIP
	}
}

// WithResendLimiters attaches a dedicated account-tier rate limiter for the
// resend-verification routes. Dedicated so resend traffic cannot exhaust
// reset quota or vice versa.
func WithResendLimiters(resend ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.resendLimiter = resend
	}
}

// WithResendIPLimiters attaches a dedicated IP-tier rate limiter for the
// resend-verification routes.
func WithResendIPLimiters(resendIP ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.resendIPLimiter = resendIP
	}
}

// WithProfileLimiters attaches a dedicated user-tier rate limiter for the
// profile-update routes.
func WithProfileLimiters(profile ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.profileLimiter = profile
	}
}

// WithProfileIPLimiters attaches a dedicated IP-tier rate limiter for the
// profile-update routes.
func WithProfileIPLimiters(profileIP ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.profileIPLimiter = profileIP
	}
}

// WithAuditLimiters attaches a dedicated user-tier rate limiter for the
// audit-log list route.
func WithAuditLimiters(auditLimiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.auditLimiter = auditLimiter
	}
}

// WithAuditIPLimiters attaches a dedicated IP-tier rate limiter for the
// audit-log list route.
func WithAuditIPLimiters(auditIPLimiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.auditIPLimiter = auditIPLimiter
	}
}

// WithPasskeyRegisterLimiters attaches a dedicated user-tier rate limiter
// for the passkey registration routes.
func WithPasskeyRegisterLimiters(limiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.passkeyRegisterLimiter = limiter
	}
}

// WithPasskeyRegisterIPLimiters attaches a dedicated IP-tier rate limiter
// for the passkey registration routes.
func WithPasskeyRegisterIPLimiters(limiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.passkeyRegisterIPLimiter = limiter
	}
}

// WithDeleteLimiters attaches a dedicated user-tier rate limiter for the
// account-deletion route.
func WithDeleteLimiters(del ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.deleteLimiter = del
	}
}

// WithDeleteIPLimiters attaches a dedicated IP-tier rate limiter for the
// account-deletion route.
func WithDeleteIPLimiters(delIP ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.deleteIPLimiter = delIP
	}
}

// WithSessionLimiters attaches a dedicated user-tier rate limiter for
// the session routes. A non-nil limiter overwrites any limiter supplied
// to the SessionHandler constructor; nil preserves it.
func WithSessionLimiters(limiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.sessionLimiter = limiter
	}
}

// WithSessionIPLimiters attaches a dedicated IP-tier rate limiter for
// the session routes.
func WithSessionIPLimiters(ipLimiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.sessionIPLimiter = ipLimiter
	}
}

// WithLogoutLimiters attaches a dedicated user-tier rate limiter for
// the fallback logout route.
func WithLogoutLimiters(limiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.logoutLimiter = limiter
	}
}

// WithLogoutIPLimiters attaches a dedicated IP-tier rate limiter for
// the fallback logout route.
func WithLogoutIPLimiters(ipLimiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.logoutIPLimiter = ipLimiter
	}
}

// WithTOTPService attaches a TOTP two-factor authentication service to the Handler.
func WithTOTPService(svc totp.Service) Option {
	return func(h *Handler) {
		h.totpSvc = svc
	}
}

// WithTOTPLimiter attaches a custom rate limiter for TOTP verification.
func WithTOTPLimiter(limiter ratelimit.RateLimiter) Option {
	return func(h *Handler) {
		h.totpLimiter = limiter
	}
}

// New assembles a Handler from pre-constructed services and rate limiters,
// mounts routes, and wraps dispatch with SecurityHeaders, CORS, the request
// timeout (config.Config.RequestTimeout), and panic recovery middleware.
// GET /health is always mounted (returning unavailable when Pinger is nil);
// optional feature routes mount when their required dependencies are provided
// (with OAuth routes also mounting when an OAuthRegistry is attached without
// an OAuthService to surface wiring errors), and nil limiters leave endpoints
// unthrottled.
func New(cfg config.Config, authSvc auth.Service, opts ...Option) *Handler {
	h := &Handler{
		mux:     http.NewServeMux(),
		cfg:     cfg,
		authSvc: authSvc,
	}
	for _, opt := range opts {
		opt(h)
	}
	if h.logger == nil {
		h.logger = slog.Default()
	}
	if nilcheck.IsNil(h.authSvc) {
		h.authSvc = nil
	}
	if nilcheck.IsNil(h.pinger) {
		h.pinger = nil
	}
	if nilcheck.IsNil(h.sessionSvc) {
		h.sessionSvc = nil
	}
	if nilcheck.IsNil(h.oauthSvc) {
		h.oauthSvc = nil
	}
	if nilcheck.IsNil(h.oauthRegistry) {
		h.oauthRegistry = nil
	}
	if nilcheck.IsNil(h.totpSvc) {
		h.totpSvc = nil
	}
	if nilcheck.IsNil(h.passkeySvc) {
		h.passkeySvc = nil
	}
	if nilcheck.IsNil(h.magicLinkSvc) {
		h.magicLinkSvc = nil
	}
	h.cfg.Session.CookiePath = config.EffectiveSessionCookiePath(&h.cfg)
	h.cfg.OAuth.StateCookiePath = config.EffectiveStateCookiePath(&h.cfg)
	for _, l := range []*ratelimit.RateLimiter{
		&h.loginLimiter,
		&h.signupLimiter,
		&h.resetLimiter,
		&h.loginIPLimiter,
		&h.signupIPLimiter,
		&h.resetIPLimiter,
		&h.resendLimiter,
		&h.resendIPLimiter,
		&h.profileLimiter,
		&h.profileIPLimiter,
		&h.deleteLimiter,
		&h.deleteIPLimiter,
		&h.sessionLimiter,
		&h.sessionIPLimiter,
		&h.logoutLimiter,
		&h.logoutIPLimiter,
		&h.oauthIPLimiter,
		&h.totpLimiter,
		&h.magicLinkLimiter,
		&h.magicLinkIPLimiter,
		&h.passkeyRegisterLimiter,
		&h.passkeyRegisterIPLimiter,
		&h.auditLimiter,
		&h.auditIPLimiter,
	} {
		if nilcheck.IsNil(*l) {
			*l = nil
		}
	}
	if h.ipResolver == nil && len(h.cfg.TrustedProxies) > 0 {
		ipResolver, err := ratelimit.NewIPResolverWithHeader(
			h.cfg.TrustedProxies,
			ratelimit.ProxyHeader(h.cfg.TrustedProxyHeader),
		)
		if err != nil {
			slog.Warn("invalid trusted proxies; falling back to socket peer", "error", err)
			ipResolver = &ratelimit.IPResolver{}
		}
		h.ipResolver = ipResolver
	}

	h.registerRoutes()
	h.chain = SecurityHeaders(&h.cfg)(
		CORS(h.cfg)(
			RequestTimeout(h.cfg.RequestTimeout)(
				Recovery(h.logger)(
					http.HandlerFunc(h.serveMux)))))
	return h
}

// ServeHTTP handles requests, dispatching through SecurityHeaders, CORS,
// the request timeout, and panic recovery middleware, and translating
// 404/405 to standardized JSON responses.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.chain != nil {
		h.chain.ServeHTTP(w, r)
		return
	}
	h.serveMux(w, r)
}

func (h *Handler) serveMux(w http.ResponseWriter, r *http.Request) {
	ri := &responseInterceptor{ResponseWriter: w}
	h.mux.ServeHTTP(ri, r)

	if !ri.headerWritten {
		if ri.statusCode == http.StatusNotFound {
			h.NotFound(w, r)
			return
		}
		if ri.statusCode == http.StatusMethodNotAllowed {
			h.MethodNotAllowed(w, r)
			return
		}
		if ri.statusCode != 0 {
			w.WriteHeader(ri.statusCode)
		}
		if ri.body.Len() > 0 {
			_, _ = w.Write(ri.body.Bytes())
		}
	}
}

// NotFound writes a standardized 404 NOT_FOUND JSON error response.
func (h *Handler) NotFound(w http.ResponseWriter, r *http.Request) {
	autherr.WriteJSON(w, autherr.New(autherr.CodeNotFound, "not found", nil))
}

// MethodNotAllowed writes a standardized 405 METHOD_NOT_ALLOWED JSON error response.
func (h *Handler) MethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	autherr.WriteJSON(w, autherr.New(autherr.CodeMethodNotAllowed, "method not allowed", nil))
}

// NotFoundHandler returns an http.Handler that writes a 404 NOT_FOUND JSON response.
func NotFoundHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeNotFound, "not found", nil))
	})
}

// MethodNotAllowedHandler returns an http.Handler that writes a 405 METHOD_NOT_ALLOWED JSON response.
func MethodNotAllowedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeMethodNotAllowed, "method not allowed", nil))
	})
}

// registerRoutes configures default and endpoint routes on the
// internal multiplexer from one declarative route table. Entries are
// appended only inside the gate that constructs their handler, so the
// nil-service wiring matrix is unchanged.
func (h *Handler) registerRoutes() {
	type route struct {
		pattern string
		handler http.Handler
	}
	var routes []route
	add := func(pattern string, handler http.Handler) {
		routes = append(routes, route{
			pattern: pattern,
			handler: handler,
		})
	}

	add("GET /health", http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if h.pinger == nil {
				autherr.WriteJSON(w, autherr.New(
					autherr.CodeDatabaseUnavailable,
					"database unavailable", nil))
				return
			}
			if err := h.pinger.Ping(r.Context()); err != nil {
				autherr.WriteJSON(w, autherr.New(
					autherr.CodeDatabaseUnavailable,
					"database unavailable", nil))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))

	if h.authSvc != nil {
		authH := NewAuthHandler(h.authSvc,
			WithAuthSessionService(h.sessionSvc),
			WithAuthTOTPService(h.totpSvc),
			WithAuthConfig(&h.cfg),
			WithAuthRateLimiters(ratelimit.RateLimiters{
				Login:    h.loginLimiter,
				LoginIP:  h.loginIPLimiter,
				Signup:   h.signupLimiter,
				SignupIP: h.signupIPLimiter,
				Reset:    h.resetLimiter,
				ResetIP:  h.resetIPLimiter,
				Resend:   h.resendLimiter,
				ResendIP: h.resendIPLimiter,
				Logout:   h.logoutLimiter,
				LogoutIP: h.logoutIPLimiter,
			}),
			WithAuthIPResolver(h.ipResolver),
			WithAuthHookDispatcher(h.hookDispatcher),
		)
		// Pre-auth handlers never consume the Authorization
		// header, so the bearer exemption must not apply here
		// (login CSRF bypass).
		csrfMw := csrf.PreAuthMiddleware(&h.cfg)
		wrap := func(hf http.HandlerFunc) http.Handler {
			return csrfMw(hf)
		}

		add("POST /auth/signup", wrap(authH.Signup))
		add("POST /auth/login", wrap(authH.Login))
		if h.sessHandler == nil || h.sessionSvc == nil {
			logoutWrap := csrf.Middleware(&h.cfg)
			add("POST /auth/logout",
				logoutWrap(http.HandlerFunc(authH.Logout)))
		}
		add("POST /auth/verify", wrap(authH.VerifyEmail))
		add("POST /auth/verify/resend",
			wrap(authH.ResendVerification))
		add("POST /auth/password/reset-request",
			wrap(authH.RequestPasswordReset))
		add("POST /auth/password/reset", wrap(authH.ResetPassword))

		// Email links target these GET routes. The token rides
		// in the URL fragment, which is never sent to the
		// server, so the shells stay token-free and
		// side-effect free until the page posts above.
		add("GET /auth/verify/email",
			http.HandlerFunc(h.ServeEmailVerificationLanding))
		add("GET /auth/password/reset",
			http.HandlerFunc(h.ServePasswordResetLanding))
	}

	// Pre-auth token and email-link script shared by every
	// pre-auth feature; one entry each under the combined gate
	// so no wiring cell registers a pattern twice.
	if h.authSvc != nil || h.magicLinkSvc != nil ||
		h.passkeySvc != nil {
		add("GET /auth/email-link.js",
			http.HandlerFunc(h.ServeEmailLinkScript))
		add("GET /auth/csrf", http.HandlerFunc(h.GetCSRFToken))
	}

	if h.magicLinkSvc != nil {
		mlH := NewMagicLinkHandler(h.magicLinkSvc,
			WithMagicLinkHandlerConfig(&h.cfg),
			WithMagicLinkHandlerRateLimiters(ratelimit.RateLimiters{
				MagicLink:   h.magicLinkLimiter,
				MagicLinkIP: h.magicLinkIPLimiter,
			}),
			WithMagicLinkHandlerIPResolver(h.ipResolver),
		)
		csrfMw := csrf.PreAuthMiddleware(&h.cfg)
		wrap := func(hf http.HandlerFunc) http.Handler {
			return csrfMw(hf)
		}

		add("POST /auth/magic-link", wrap(mlH.Initiate))
		add("GET /auth/magic-link/verify",
			http.HandlerFunc(h.ServeMagicLinkLanding))
		add("POST /auth/magic-link/verify", wrap(mlH.Verify))
	}

	if h.sessHandler != nil && h.sessionSvc != nil {
		authMw := RequireAuth(h.sessionSvc, &h.cfg)
		csrfMw := csrf.Middleware(&h.cfg)
		sessionWrap := func(hf http.HandlerFunc) http.Handler {
			return authMw(csrfMw(hf))
		}
		if h.sessionLimiter != nil {
			h.sessHandler.sessionLimiter = h.sessionLimiter
		}
		if h.sessionIPLimiter != nil {
			h.sessHandler.sessionIPLimiter = h.sessionIPLimiter
		}

		add("GET /auth/session",
			sessionWrap(h.sessHandler.GetCurrentSession))
		add("DELETE /auth/session",
			sessionWrap(h.sessHandler.Logout))
		if h.authSvc != nil {
			add("POST /auth/logout",
				sessionWrap(h.sessHandler.Logout))
		}
		add("GET /auth/sessions",
			sessionWrap(h.sessHandler.ListSessions))
		add("DELETE /auth/sessions",
			sessionWrap(h.sessHandler.InvalidateAllSessions))
		add("POST /auth/session/rotate",
			sessionWrap(h.sessHandler.RotateSession))

		if h.userSvc != nil {
			uh := NewUserHandler(h.userSvc, h.ipResolver,
				WithUserConfig(&h.cfg),
				WithUserRateLimiters(ratelimit.RateLimiters{
					Profile:   h.profileLimiter,
					ProfileIP: h.profileIPLimiter,
					Delete:    h.deleteLimiter,
					DeleteIP:  h.deleteIPLimiter,
				}),
			)
			add("GET /auth/user", sessionWrap(uh.GetProfile))
			add("PATCH /auth/user",
				sessionWrap(uh.UpdateProfile))
			add("DELETE /auth/user",
				sessionWrap(uh.DeleteAccount))
		}
		if h.auditSvc != nil {
			ah := NewAuditHandler(h.auditSvc,
				WithAuditHandlerIPResolver(h.ipResolver),
				WithAuditHandlerRateLimiters(ratelimit.RateLimiters{
					Audit:   h.auditLimiter,
					AuditIP: h.auditIPLimiter,
				}))
			auditLogs := sessionWrap(ah.ListAuditLogs)
			add("GET /auth/audit-logs", http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Cache-Control", "no-store")
					auditLogs.ServeHTTP(w, r)
				}))
		}
		if h.passkeySvc != nil {
			ph := NewPasskeyHandler(h.passkeySvc, h.sessionSvc,
				&h.cfg, h.loginIPLimiter, h.ipResolver,
				WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{
					PasskeyRegister:   h.passkeyRegisterLimiter,
					PasskeyRegisterIP: h.passkeyRegisterIPLimiter,
				}))
			add("POST /auth/passkeys/register/begin",
				sessionWrap(ph.BeginRegistration))
			add("POST /auth/passkeys/register/finish",
				sessionWrap(ph.FinishRegistration))
			add("GET /auth/passkeys",
				sessionWrap(ph.ListCredentials))
			add("DELETE /auth/passkeys/{id}",
				sessionWrap(ph.DeleteCredential))
		}
	}
	if h.passkeySvc != nil {
		if h.ipResolver != nil {
			if setter, ok := h.passkeySvc.(interface {
				SetIPResolver(*ratelimit.IPResolver)
			}); ok {
				setter.SetIPResolver(h.ipResolver)
			}
		}
		ph := NewPasskeyHandler(h.passkeySvc, h.sessionSvc,
			&h.cfg, h.loginIPLimiter, h.ipResolver)
		preAuthCsrf := csrf.PreAuthMiddleware(&h.cfg)
		preAuthWrap := func(hf http.HandlerFunc) http.Handler {
			return preAuthCsrf(hf)
		}
		add("POST /auth/passkeys/login/begin",
			preAuthWrap(ph.BeginLogin))
		add("POST /auth/passkeys/login/finish",
			preAuthWrap(ph.FinishLogin))
	}

	// An attached registry without a service still mounts the
	// routes so the nil-service 500 reports the wiring bug
	// instead of a 404. Mounted RAW outside
	// csrf.Middleware/PreAuthMiddleware: Apple form_post
	// callbacks carry no CSRF cookie+header, and RFC 6749
	// state validation in HandleCallback is the CSRF defense.
	if h.oauthSvc != nil || h.oauthRegistry != nil {
		add("GET /auth/oauth/{provider}",
			http.HandlerFunc(h.OAuthInitiate))
		add("GET /auth/oauth/{provider}/callback",
			http.HandlerFunc(h.OAuthCallback))
		add("POST /auth/oauth/{provider}/callback",
			http.HandlerFunc(h.OAuthCallback))
	}

	if h.totpSvc != nil {
		authMw := RequireAuth(h.sessionSvc, &h.cfg)
		csrfMw := csrf.Middleware(&h.cfg)
		preAuthCsrfMw := csrf.PreAuthMiddleware(&h.cfg)

		authedWrap := func(hf http.HandlerFunc) http.Handler {
			return authMw(csrfMw(hf))
		}
		preAuthWrap := func(hf http.HandlerFunc) http.Handler {
			return preAuthCsrfMw(hf)
		}

		add("POST /auth/totp/enroll",
			authedWrap(h.HandleTOTPEnroll))
		add("POST /auth/totp/confirm",
			authedWrap(h.HandleTOTPConfirm))
		add("POST /auth/totp/disable",
			authedWrap(h.HandleTOTPDisable))
		add("DELETE /auth/totp",
			authedWrap(h.HandleTOTPDisable))
		add("GET /auth/totp/status",
			authedWrap(h.HandleTOTPStatus))

		add("POST /auth/totp/verify",
			preAuthWrap(h.HandleTOTPVerify))
		add("POST /auth/totp/backup",
			preAuthWrap(h.HandleTOTPBackup))
		add("POST /auth/totp/backup-code",
			preAuthWrap(h.HandleTOTPBackup))
	}

	for _, r := range routes {
		h.mux.Handle(r.pattern, r.handler)
	}
}

type responseInterceptor struct {
	http.ResponseWriter
	statusCode    int
	headerWritten bool
	body          bytes.Buffer
}

func (rw *responseInterceptor) WriteHeader(code int) {
	if rw.headerWritten || rw.statusCode != 0 {
		return
	}
	rw.statusCode = code
	if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		rw.headerWritten = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

func isJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json")
	}
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func (rw *responseInterceptor) Write(b []byte) (int, error) {
	if !rw.headerWritten {
		if rw.statusCode == 0 {
			rw.statusCode = http.StatusOK
		}
		if isJSONContentType(rw.Header().Get("Content-Type")) {
			rw.headerWritten = true
			rw.ResponseWriter.WriteHeader(rw.statusCode)
			return rw.ResponseWriter.Write(b)
		}
		if rw.statusCode != http.StatusNotFound && rw.statusCode != http.StatusMethodNotAllowed {
			rw.headerWritten = true
			rw.ResponseWriter.WriteHeader(rw.statusCode)
			return rw.ResponseWriter.Write(b)
		}
	}
	if (rw.statusCode == http.StatusNotFound || rw.statusCode == http.StatusMethodNotAllowed) && !isJSONContentType(rw.Header().Get("Content-Type")) {
		return rw.body.Write(b)
	}
	return rw.ResponseWriter.Write(b)
}

func (rw *responseInterceptor) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *responseInterceptor) Flush() {
	flusher, ok := rw.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}
	if !rw.headerWritten {
		if rw.statusCode == 0 {
			rw.statusCode = http.StatusOK
		}
		if (rw.statusCode == http.StatusNotFound || rw.statusCode == http.StatusMethodNotAllowed) && !isJSONContentType(rw.Header().Get("Content-Type")) {
			return
		}
		rw.headerWritten = true
		rw.ResponseWriter.WriteHeader(rw.statusCode)
	}
	flusher.Flush()
}
