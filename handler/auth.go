package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
)

// LoginResponse represents the response envelope on successful login.
type LoginResponse struct {
	UserID uuid.UUID `json:"user_id"`
}

// MessageResponse represents a generic success response message envelope.
type MessageResponse struct {
	Message string `json:"message"`
}

// AuthSessionService defines the session operations required by AuthHandler.
type AuthSessionService interface {
	// CreateSession creates a new session and returns the model and raw session token.
	CreateSession(ctx context.Context, userID uuid.UUID, credentialVersion uint32, sessionType db.SessionType, ipAddress, userAgent string) (*session.Session, string, error)
	// InvalidateSession revokes the session identified by the raw session token.
	InvalidateSession(ctx context.Context, sessionID string) error
}

// WithAuthHookDispatcher attaches a lifecycle hook dispatcher to AuthHandler.
func WithAuthHookDispatcher(d *hooks.Dispatcher) AuthOption {
	return func(h *AuthHandler) {
		h.hookDispatcher = d
	}
}

// AuthHandler handles HTTP requests for user authentication and lifecycle operations.
type AuthHandler struct {
	svc             auth.Service
	sessionSvc      AuthSessionService
	totpSvc         totp.Service
	cfg             *config.Config
	hookDispatcher  *hooks.Dispatcher
	loginLimiter    ratelimit.RateLimiter
	loginIPLimiter  ratelimit.RateLimiter
	signupLimiter   ratelimit.RateLimiter
	signupIPLimiter ratelimit.RateLimiter
	resetLimiter    ratelimit.RateLimiter
	resetIPLimiter  ratelimit.RateLimiter
	resendLimiter   ratelimit.RateLimiter
	resendIPLimiter ratelimit.RateLimiter
	logoutLimiter   ratelimit.RateLimiter
	logoutIPLimiter ratelimit.RateLimiter
	ipResolver      *ratelimit.IPResolver
}

// WithAuthIPResolver configures a proxy-aware IPResolver for AuthHandler.
func WithAuthIPResolver(r *ratelimit.IPResolver) AuthOption {
	return func(h *AuthHandler) {
		h.ipResolver = r
	}
}

func (h *AuthHandler) clientIP(r *http.Request) string {
	return h.ipResolver.Resolve(r)
}

// AuthOption configures optional dependencies for AuthHandler.
type AuthOption func(*AuthHandler)

// WithAuthTOTPService configures the TOTP service for AuthHandler.
func WithAuthTOTPService(svc totp.Service) AuthOption {
	return func(h *AuthHandler) {
		h.totpSvc = svc
	}
}

// WithAuthSessionService configures the session service for AuthHandler.
func WithAuthSessionService(sessionSvc AuthSessionService) AuthOption {
	return func(h *AuthHandler) {
		h.sessionSvc = sessionSvc
	}
}

// WithAuthConfig configures the runtime configuration for AuthHandler.
func WithAuthConfig(cfg *config.Config) AuthOption {
	return func(h *AuthHandler) {
		h.cfg = cfg
	}
}

// WithAuthLimiters configures account-tier rate limiters for AuthHandler.
func WithAuthLimiters(login, signup, reset ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.loginLimiter = login
		h.signupLimiter = signup
		h.resetLimiter = reset
	}
}

// WithAuthIPLimiters configures IP-tier rate limiters for AuthHandler.
func WithAuthIPLimiters(loginIP, signupIP, resetIP ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.loginIPLimiter = loginIP
		h.signupIPLimiter = signupIP
		h.resetIPLimiter = resetIP
	}
}

// WithAuthResendLimiters configures the dedicated account-tier rate limiter
// for ResendVerification. Dedicated (never sharing the reset limiter) so
// resend traffic cannot exhaust reset quota or vice versa.
func WithAuthResendLimiters(resend ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.resendLimiter = resend
	}
}

// WithAuthResendIPLimiters configures the dedicated IP-tier rate limiter
// for ResendVerification.
func WithAuthResendIPLimiters(resendIP ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.resendIPLimiter = resendIP
	}
}

// WithAuthLogoutLimiters configures the dedicated user-tier rate limiter
// for the fallback Logout route.
func WithAuthLogoutLimiters(logout ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.logoutLimiter = logout
	}
}

// WithAuthLogoutIPLimiters configures the dedicated IP-tier rate limiter
// for the fallback Logout route.
func WithAuthLogoutIPLimiters(logoutIP ratelimit.RateLimiter) AuthOption {
	return func(h *AuthHandler) {
		h.logoutIPLimiter = logoutIP
	}
}

// NewAuthHandler constructs a new AuthHandler from injected services and optional
// rate limiters. Nil limiters leave the corresponding endpoints unthrottled.
func NewAuthHandler(svc auth.Service, opts ...AuthOption) *AuthHandler {
	h := &AuthHandler{svc: svc}
	for _, opt := range opts {
		opt(h)
	}
	if nilcheck.IsNil(h.svc) {
		h.svc = nil
	}
	if nilcheck.IsNil(h.sessionSvc) {
		h.sessionSvc = nil
	}
	if nilcheck.IsNil(h.totpSvc) {
		h.totpSvc = nil
	}
	for _, l := range []*ratelimit.RateLimiter{
		&h.loginLimiter,
		&h.signupLimiter,
		&h.resetLimiter,
		&h.resendLimiter,
		&h.loginIPLimiter,
		&h.signupIPLimiter,
		&h.resetIPLimiter,
		&h.resendIPLimiter,
		&h.logoutLimiter,
		&h.logoutIPLimiter,
	} {
		if nilcheck.IsNil(*l) {
			*l = nil
		}
	}
	if h.cfg == nil {
		defaultCfg := config.DefaultConfig()
		h.cfg = &defaultCfg
	}
	return h
}

func decodeJSON[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var target T
	if r.Body == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "invalid request body", nil))
		return target, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&target); err != nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "invalid request body", err))
		return target, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "unexpected trailing data in request body", nil))
		return target, false
	}
	return target, true
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// Signup handles user registration.
func (h *AuthHandler) Signup(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.SignupRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := h.clientIP(r)
	slog.InfoContext(r.Context(), "signup_attempt",
		"ip", ip,
		"user_agent", r.UserAgent(),
		"account", db.NormalizeEmail(req.Email),
	)

	ipKey := ratelimit.IPKey(ip)
	if h.signupIPLimiter != nil && !h.signupIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, h.signupIPLimiter.RetryAfter(ipKey))
		return
	}

	accountKey := ratelimit.AccountKey(db.NormalizeEmail(req.Email))
	if h.signupLimiter != nil && !h.signupLimiter.Allow(accountKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"account", db.NormalizeEmail(req.Email),
		)
		ratelimit.WriteRateLimitError(w, h.signupLimiter.RetryAfter(accountKey))
		return
	}

	user, err := h.svc.Signup(r.Context(), req)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	if user != nil {
		slog.InfoContext(r.Context(), "signup_success",
			"user_id", user.ID.String(),
			"ip", ip,
			"user_agent", r.UserAgent(),
			"account", db.NormalizeEmail(req.Email),
		)
	}
	writeJSON(w, http.StatusOK, MessageResponse{
		Message: "if this email is new, a verification link has been sent",
	})
}

// Login handles user authentication and credential verification.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.LoginRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := h.clientIP(r)
	ipKey := ratelimit.IPKey(ip)
	if h.loginIPLimiter != nil && !h.loginIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, h.loginIPLimiter.RetryAfter(ipKey))
		return
	}

	accountKey := ratelimit.AccountKey(db.NormalizeEmail(req.Email))
	if h.loginLimiter != nil && !h.loginLimiter.Allow(accountKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"account", db.NormalizeEmail(req.Email),
		)
		ratelimit.WriteRateLimitError(w, h.loginLimiter.RetryAfter(accountKey))
		return
	}

	user, err := h.svc.Login(r.Context(), req)
	if err != nil {
		slog.WarnContext(r.Context(), "login_failure",
			"ip", ip,
			"user_agent", r.UserAgent(),
			"account", accountKey,
			"reason", "invalid_credentials",
		)
		_ = h.hookDispatcher.OnLoginFailed(r.Context(), hooks.Event{
			IP:        ip,
			UserAgent: r.UserAgent(),
		})
		autherr.WriteJSON(w, err)
		return
	}

	if h.loginLimiter != nil {
		h.loginLimiter.Reset(accountKey)
	}
	if h.loginIPLimiter != nil {
		h.loginIPLimiter.Reset(ipKey)
	}

	if h.totpSvc != nil {
		enabled, err := h.totpSvc.Status(r.Context(), user.ID)
		if err != nil {
			autherr.WriteJSON(w, err)
			return
		}
		if enabled {
			challengeToken, err := h.totpSvc.CreateChallengeToken(r.Context(), user.ID)
			if err != nil {
				autherr.WriteJSON(w, err)
				return
			}
			slog.InfoContext(r.Context(), "two_factor_challenge_issued",
				"user_id", user.ID.String(),
				"ip", ip,
			)
			ttlSeconds := 300
			if h.cfg != nil && h.cfg.TOTP.ChallengeTokenTTL > 0 {
				ttlSeconds = int(h.cfg.TOTP.ChallengeTokenTTL / time.Second)
			}
			w.Header().Set("Cache-Control", "no-store, private")
			w.Header().Set("Pragma", "no-cache")
			writeJSON(w, http.StatusOK, map[string]any{
				"two_factor_required": true,
				"challenge_token":     challengeToken,
				"expires_in":          ttlSeconds,
			})
			return
		}
	}

	if h.sessionSvc != nil {
		sessType := db.SessionTypeCookie
		if r.Header.Get("X-Auth-Type") == "bearer" {
			sessType = db.SessionTypeBearer
		}

		sess, rawID, err := h.sessionSvc.CreateSession(r.Context(), user.ID, user.CredentialVersion, sessType, ip, r.UserAgent())
		if err != nil {
			// Stale credentials at mint (e.g. reset won the race after Login
			// captured the version) surface as 401, not 500.
			var appErr *autherr.Error
			if errors.As(err, &appErr) && appErr != nil {
				if appErr.Code() == autherr.CodeSessionInvalid {
					slog.InfoContext(r.Context(), "session_create_rejected_stale_credentials", "user_id", user.ID.String())
					autherr.WriteJSON(w, err)
					return
				}
			}
			slog.ErrorContext(r.Context(), "session_create_failed", "user_id", user.ID.String(), "error", err)
			autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "failed to create session", err))
			return
		}

		slog.InfoContext(r.Context(), "login_success",
			"user_id", user.ID.String(),
			"ip", ip,
			"user_agent", r.UserAgent(),
			"session_type", string(sessType),
		)

		if sessType == db.SessionTypeBearer {
			// Bearer responses carry a raw token; never let caches store them.
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeJSON(w, http.StatusOK, map[string]any{
				"user_id":    user.ID,
				"token":      rawID,
				"expires_at": sess.AbsoluteExpiresAt,
			})
			return
		}

		cfg := h.cfg
		if cfg == nil {
			defaultCfg := config.DefaultConfig()
			cfg = &defaultCfg
		}
		session.SetSessionCookie(w, rawID, cfg)
		// Expose the rotated token in the body: cookie-jar clients cannot
		// extract the fresh value from the Set-Cookie alone.
		csrfToken, err := csrf.IssueCookie(w, cfg)
		if err != nil {
			slog.ErrorContext(r.Context(), "failed to issue csrf cookie on login", "err", err)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id":    user.ID,
			"csrf_token": csrfToken,
			"message":    "Login successful",
		})
		return
	}

	writeJSON(w, http.StatusOK, LoginResponse{
		UserID: user.ID,
	})
}

// Logout terminates the current session.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ip := h.clientIP(r)
	if h.logoutIPLimiter != nil {
		ipKey := "logout_ip:" + ip
		if !h.logoutIPLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded",
				"ip", ip,
				"endpoint", r.URL.Path,
			)
			ratelimit.WriteRateLimitError(
				w, h.logoutIPLimiter.RetryAfter(ipKey))
			return
		}
	}
	var sessionID string
	var isBearer bool
	if r.Header.Get("Authorization") != "" {
		isBearer = true
		rawID, err := session.ReadBearerToken(r)
		if err != nil {
			autherr.WriteJSON(w, err)
			return
		}
		sessionID = rawID
	} else if rawID, err := session.ReadSessionCookie(r, h.cfg); err == nil {
		sessionID = rawID
	}

	if h.sessionSvc != nil && sessionID != "" {
		sg, ok := h.sessionSvc.(SessionGetter)
		if !ok {
			autherr.WriteJSON(w, autherr.ErrSessionInvalid)
			return
		}
		sess, err := sg.GetSession(r.Context(), sessionID)
		if err != nil || sess == nil {
			autherr.WriteJSON(w, autherr.ErrSessionInvalid)
			return
		}
		if (isBearer && sess.Type != db.SessionTypeBearer) || (!isBearer && sess.Type != db.SessionTypeCookie) {
			autherr.WriteJSON(w, autherr.ErrSessionInvalid)
			return
		}
		if h.logoutLimiter != nil && sess.UserID != uuid.Nil {
			userKey := "logout_user:" + sess.UserID.String()
			if !h.logoutLimiter.Allow(userKey) {
				slog.WarnContext(r.Context(), "rate_limit_exceeded",
					"ip", ip,
					"endpoint", r.URL.Path,
					"user_id", sess.UserID.String(),
				)
				ratelimit.WriteRateLimitError(
					w, h.logoutLimiter.RetryAfter(userKey))
				return
			}
		}
		if err := h.sessionSvc.InvalidateSession(r.Context(), sessionID); err != nil {
			autherr.WriteJSON(w, err)
			return
		}
	}
	session.ClearSessionCookie(w, h.cfg)
	csrf.ClearCookie(w, h.cfg)

	if h.svc != nil {
		if err := h.svc.Logout(r.Context(), sessionID); err != nil {
			autherr.WriteJSON(w, err)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Logged out successfully"})
}

// VerifyEmail verifies a user's email with a single-use token.
func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.VerifyEmailRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	slog.InfoContext(r.Context(), "email_verification_attempt",
		"ip", h.clientIP(r),
		"user_agent", r.UserAgent(),
	)
	user, err := h.svc.VerifyEmail(r.Context(), req)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	if user == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "email verification succeeded without a user", nil))
		return
	}
	slog.InfoContext(r.Context(), "email_verified",
		"user_id", user.ID.String(),
		"ip", h.clientIP(r),
	)
	writeJSON(w, http.StatusOK, MessageResponse{
		Message: "email verified",
	})
}

// RequestPasswordReset initiates a password reset flow.
func (h *AuthHandler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.PasswordResetRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := h.clientIP(r)
	ipKey := ratelimit.IPKey(ip)
	if h.resetIPLimiter != nil && !h.resetIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, h.resetIPLimiter.RetryAfter(ipKey))
		return
	}

	accountKey := ratelimit.AccountKey(db.NormalizeEmail(req.Email))
	if h.resetLimiter != nil && !h.resetLimiter.Allow(accountKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"account", db.NormalizeEmail(req.Email),
		)
		ratelimit.WriteRateLimitError(w, h.resetLimiter.RetryAfter(accountKey))
		return
	}

	if err := h.svc.RequestPasswordReset(r.Context(), req); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	slog.InfoContext(r.Context(), "password_reset_request",
		"ip", ip,
		"user_agent", r.UserAgent(),
		"account", db.NormalizeEmail(req.Email),
	)
	writeJSON(w, http.StatusOK, MessageResponse{
		Message: "if an account with that email exists, a password reset link has been sent",
	})
}

// ResendVerification re-sends the verification email to a still-unverified address.
func (h *AuthHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.ResendVerificationRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := h.clientIP(r)
	ipKey := ratelimit.IPKey(ip)
	if h.resendIPLimiter != nil && !h.resendIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, h.resendIPLimiter.RetryAfter(ipKey))
		return
	}

	accountKey := ratelimit.AccountKey(db.NormalizeEmail(req.Email))
	if h.resendLimiter != nil && !h.resendLimiter.Allow(accountKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"account", db.NormalizeEmail(req.Email),
		)
		ratelimit.WriteRateLimitError(w, h.resendLimiter.RetryAfter(accountKey))
		return
	}

	if err := h.svc.ResendVerification(r.Context(), req); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	slog.InfoContext(r.Context(), "verification_resend_request",
		"ip", ip,
		"user_agent", r.UserAgent(),
		"account", db.NormalizeEmail(req.Email),
	)
	// Reset-style generic message for all outcomes: verified,
	// nonexistent, unverified, and dispatch-failed addresses are
	// indistinguishable.
	writeJSON(w, http.StatusOK, MessageResponse{
		Message: "if an account with that email exists and is unverified, a verification link has been sent",
	})
}

// ResetPassword completes a password reset using a single-use token.
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[auth.PasswordResetConfirmRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := h.clientIP(r)
	key := ratelimit.Key(ip, "reset-confirm")
	limiter := h.resetIPLimiter
	usedIPLimiter := limiter != nil
	if !usedIPLimiter {
		limiter = h.resetLimiter
	}
	if limiter != nil && !limiter.Allow(key) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, limiter.RetryAfter(key))
		return
	}
	if usedIPLimiter && h.resetLimiter != nil && !sameLimiter(h.resetLimiter, h.resetIPLimiter) && !h.resetLimiter.Allow(key) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, h.resetLimiter.RetryAfter(key))
		return
	}

	user, err := h.svc.ResetPassword(r.Context(), req)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	if user == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "password reset succeeded without a user", nil))
		return
	}
	slog.InfoContext(r.Context(), "password_changed",
		"user_id", user.ID.String(),
		"ip", ip,
		"user_agent", r.UserAgent(),
	)

	session.ClearSessionCookie(w, h.cfg)

	writeJSON(w, http.StatusOK, MessageResponse{
		Message: "password reset successful",
	})
}

// emailVerifyShell and emailResetShell are the library-hosted landing pages.
// The link token is only ever read from the URL fragment, so these bodies are
// identical for every token value and never contain one.
const emailVerifyShell = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify your email</title>
</head>
<body data-flow="verify">
<main>
<h1>Verify your email</h1>
<p id="status">Confirm your email address.</p>
<button id="action" type="button">Verify email address</button>
</main>
<script src="/auth/email-link.js"></script>
</body>
</html>
`

const magicLinkVerifyShell = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in with magic link</title>
</head>
<body data-flow="magic-link">
<main>
<h1>Sign in with magic link</h1>
<p id="status">Confirm your sign-in.</p>
<button id="action" type="button">Sign in</button>
<form id="totp-form" hidden>
<label for="totp-code">Authentication code</label>
<input id="totp-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required>
<button id="totp-submit" type="submit">Verify code</button>
</form>
</main>
<script src="/auth/email-link.js"></script>
</body>
</html>
`

const emailResetShell = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reset your password</title>
</head>
<body data-flow="reset">
<main>
<h1>Reset your password</h1>
<p id="status">Choose a new password for your account.</p>
<form id="reset-form" method="post" action="/auth/password/reset">
<label for="new-password">New password</label>
<input id="new-password" name="new_password" type="password" autocomplete="new-password" required>
<button id="reset-submit" type="submit">Reset password</button>
</form>
</main>
<script src="/auth/email-link.js"></script>
</body>
</html>
`

// emailLinkScript reads the fragment, strips it from history, and exchanges the
// token through the existing CSRF-protected POST routes. It never renders the
// response body: only generic success/failure text reaches the page.
const emailLinkScript = `(function () {
  "use strict";

  var CSRF_HEADER = __CSRF_HEADER__;
  var PASSWORD_REJECTIONS = ["PASSWORD_TOO_SHORT", "PASSWORD_TOO_LONG", "PASSWORD_TOO_COMMON"];
  var statusEl = document.getElementById("status");
  var flow = document.body ? document.body.getAttribute("data-flow") : "";

  function setStatus(message) {
    if (statusEl) {
      statusEl.textContent = message;
    }
  }

  function linkToken() {
    var fragment = window.location.hash.replace(/^#/, "");
    return new URLSearchParams(fragment).get("token") || "";
  }

  function stripFragment() {
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, document.title, window.location.pathname);
    }
  }

  function csrfToken() {
    return fetch("/auth/csrf", { credentials: "same-origin" }).then(function (response) {
      if (!response.ok) {
        throw new Error("csrf");
      }
      return response.json();
    }).then(function (body) {
      return (body && body.csrf_token) || "";
    });
  }

  function post(endpoint, payload) {
    return csrfToken().then(function (token) {
      if (!token) {
        throw new Error("csrf");
      }
      var headers = { "Content-Type": "application/json", "Accept": "application/json" };
      headers[CSRF_HEADER] = token;
      return fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers: headers,
        body: JSON.stringify(payload)
      });
    }).then(function (response) {
      return response.json().catch(function () {
        return {};
      }).then(function (body) {
        if (response.ok) {
          return body || {};
        }
        var err = new Error("request");
        err.code = (body && body.code) || "";
        throw err;
      });
    });
  }

  function startTOTP(challengeToken) {
    var form = document.getElementById("totp-form");
    var codeEl = document.getElementById("totp-code");
    var actionButton = document.getElementById("action");
    if (!form || !codeEl) {
      setStatus("Additional verification is required.");
      return;
    }
    if (actionButton) {
      actionButton.hidden = true;
    }
    form.hidden = false;
    if (codeEl.focus) {
      codeEl.focus();
    }
    setStatus("Enter the code from your authenticator app.");
    var TERMINAL_CODES = ["TWO_FACTOR_TOKEN_INVALID", "TWO_FACTOR_TOKEN_EXPIRED", "TWO_FACTOR_MAX_ATTEMPTS_EXCEEDED"];
    var submitting = false;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (submitting) {
        return;
      }
      var code = codeEl.value.replace(/\s/g, "");
      if (!/^[0-9]{6}$/.test(code)) {
        setStatus("Enter a 6-digit code.");
        return;
      }
      submitting = true;
      setStatus("Verifying...");
      post("/auth/totp/verify", { challenge_token: challengeToken, code: code }).then(function () {
        form.hidden = true;
        setStatus("You are now signed in.");
      }).catch(function (err) {
        var errorCode = (err && err.code) || "";
        if (TERMINAL_CODES.indexOf(errorCode) !== -1) {
          form.hidden = true;
          codeEl.disabled = true;
          setStatus("That code is invalid or has expired. Request a new magic link.");
          return;
        }
        submitting = false;
        setStatus("That code is invalid or has expired.");
      });
    });
  }

  var token = linkToken();
  stripFragment();

  if (!token) {
    var invalidForm = document.getElementById("reset-form");
    var invalidButton = document.getElementById("action");
    if (invalidForm) {
      invalidForm.hidden = true;
    }
    if (invalidButton) {
      invalidButton.disabled = true;
    }
    setStatus("This link is invalid or has expired.");
    return;
  }

  if (flow === "reset") {
    var form = document.getElementById("reset-form");
    var passwordEl = document.getElementById("new-password");
    var submitButton = document.getElementById("reset-submit");
    if (!form || !passwordEl) {
      return;
    }
    var submitting = false;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (submitting) {
        return;
      }
      var password = passwordEl.value;
      if (!password) {
        setStatus("Enter a new password.");
        return;
      }
      submitting = true;
      if (submitButton) {
        submitButton.disabled = true;
      }
      setStatus("Resetting your password...");
      post("/auth/password/reset", { token: token, new_password: password }).then(function () {
        form.hidden = true;
        setStatus("Your password has been reset.");
      }).catch(function (error) {
        submitting = false;
        if (submitButton) {
          submitButton.disabled = false;
        }
        if (error && PASSWORD_REJECTIONS.indexOf(error.code) !== -1) {
          setStatus("Your password does not meet the requirements.");
          return;
        }
        setStatus("This link is invalid or has expired.");
      });
    });
    return;
  }

  var button = document.getElementById("action");
  if (!button) {
    return;
  }
  button.addEventListener("click", function () {
    button.disabled = true;
    if (flow === "magic-link") {
      setStatus("Signing in...");
      post("/auth/magic-link/verify", { token: token }).then(function (body) {
        if (body && body.two_factor_required) {
          startTOTP(body.challenge_token);
          return;
        }
        setStatus("You are now signed in.");
      }).catch(function () {
        setStatus("This link is invalid or has expired.");
        button.disabled = false;
      });
      return;
    }

    setStatus("Verifying your email...");
    post("/auth/verify", { token: token }).then(function () {
      setStatus("Your email has been verified.");
    }).catch(function () {
      setStatus("This link is invalid or has expired.");
      button.disabled = false;
    });
  });
})();
`

// ServeEmailVerificationLanding serves the token-free verification shell.
func (h *Handler) ServeEmailVerificationLanding(w http.ResponseWriter, r *http.Request) {
	writeEmailShell(w, emailVerifyShell)
}

// ServePasswordResetLanding serves the token-free reset shell, which collects
// the new password and posts it to the existing CSRF-protected route.
func (h *Handler) ServePasswordResetLanding(w http.ResponseWriter, r *http.Request) {
	writeEmailShell(w, emailResetShell)
}

// ServeMagicLinkLanding serves the token-free magic link verification shell.
func (h *Handler) ServeMagicLinkLanding(w http.ResponseWriter, r *http.Request) {
	writeEmailShell(w, magicLinkVerifyShell)
}

func writeEmailShell(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

// ServeEmailLinkScript serves the same-origin exchange script. The CSRF header
// name is injected from config so a renamed header keeps working.
func (h *Handler) ServeEmailLinkScript(w http.ResponseWriter, r *http.Request) {
	headerName := h.cfg.CSRF.HeaderName
	if headerName == "" {
		headerName = config.DefaultConfig().CSRF.HeaderName
	}
	header, err := json.Marshal(headerName)
	if err != nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "failed to encode email link script", err))
		return
	}
	script := strings.ReplaceAll(emailLinkScript, "__CSRF_HEADER__", string(header))
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func sameLimiter(a, b ratelimit.RateLimiter) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}
