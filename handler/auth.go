package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
)

// AuthSessionService defines the session operations required by AuthHandler.
type AuthSessionService interface {
	// CreateSession creates a new session and returns the model and raw session token.
	CreateSession(ctx context.Context, userID uuid.UUID, credentialVersion int, sessionType db.SessionType, ipAddress, userAgent string) (*session.Session, string, error)
	// InvalidateSession revokes the session identified by the raw session token.
	InvalidateSession(ctx context.Context, sessionID string) error
}

// AuthHandler handles HTTP requests for user authentication and lifecycle operations.
type AuthHandler struct {
	svc             auth.Service
	sessionSvc      AuthSessionService
	totpSvc         totp.Service
	cfg             *config.Config
	loginLimiter    *ratelimit.Limiter
	loginIPLimiter  *ratelimit.Limiter
	signupLimiter   *ratelimit.Limiter
	signupIPLimiter *ratelimit.Limiter
	resetLimiter    *ratelimit.Limiter
	resetIPLimiter  *ratelimit.Limiter
	ownedLimiters   []*ratelimit.Limiter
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

// WithAuthLimiters configures in-memory account-tier rate limiters for AuthHandler.
func WithAuthLimiters(login, signup, reset *ratelimit.Limiter) AuthOption {
	return func(h *AuthHandler) {
		h.loginLimiter = login
		h.signupLimiter = signup
		h.resetLimiter = reset
	}
}

// WithAuthIPLimiters configures in-memory IP-tier rate limiters for AuthHandler.
func WithAuthIPLimiters(loginIP, signupIP, resetIP *ratelimit.Limiter) AuthOption {
	return func(h *AuthHandler) {
		h.loginIPLimiter = loginIP
		h.signupIPLimiter = signupIP
		h.resetIPLimiter = resetIP
	}
}

// NewAuthHandler constructs a new AuthHandler. Callers must call Close() when
// finished to stop owned rate-limiter cleanup goroutines when IP limiters are
// omitted.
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
	if h.cfg == nil {
		defaultCfg := config.DefaultConfig()
		h.cfg = &defaultCfg
	}
	cleanupTick := rateLimitCleanupTick(h.cfg)
	if h.loginIPLimiter == nil && h.cfg.RateLimitLoginIPMax > 0 {
		h.loginIPLimiter = ratelimit.NewLimiter(h.cfg.RateLimitLoginWindow, h.cfg.RateLimitLoginIPMax)
		h.loginIPLimiter.StartCleanup(cleanupTick, nil)
		h.ownedLimiters = append(h.ownedLimiters, h.loginIPLimiter)
	}
	if h.signupIPLimiter == nil && h.cfg.RateLimitSignupIPMax > 0 {
		h.signupIPLimiter = ratelimit.NewLimiter(h.cfg.RateLimitSignupWindow, h.cfg.RateLimitSignupIPMax)
		h.signupIPLimiter.StartCleanup(cleanupTick, nil)
		h.ownedLimiters = append(h.ownedLimiters, h.signupIPLimiter)
	}
	if h.resetIPLimiter == nil && h.cfg.RateLimitResetIPMax > 0 {
		h.resetIPLimiter = ratelimit.NewLimiter(h.cfg.RateLimitResetWindow, h.cfg.RateLimitResetIPMax)
		h.resetIPLimiter.StartCleanup(cleanupTick, nil)
		h.ownedLimiters = append(h.ownedLimiters, h.resetIPLimiter)
	}
	return h
}

// Close stops background cleanup goroutines for limiters created by AuthHandler.
func (h *AuthHandler) Close() {
	if h == nil {
		return
	}
	for _, l := range h.ownedLimiters {
		if l != nil {
			l.Close()
		}
	}
}

func decodeJSON[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var target T
	if r.Body == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "invalid request body", nil))
		return target, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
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
	req, ok := decodeJSON[db.SignupRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := realIP(r)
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

	user, _, err := h.svc.Signup(r.Context(), req)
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
	writeJSON(w, http.StatusOK, db.MessageResponse{
		Message: "if this email is new, a verification link has been sent",
	})
}

// Login handles user authentication and credential verification.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[db.LoginRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := realIP(r)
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
		autherr.WriteJSON(w, err)
		return
	}

	if h.loginLimiter != nil {
		h.loginLimiter.Reset(accountKey)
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
		if r.Header.Get("X-Auth-Type") == "bearer" || r.URL.Query().Get("type") == "bearer" {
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

	writeJSON(w, http.StatusOK, db.LoginResponse{
		UserID: user.ID,
	})
}

// Logout terminates the current session.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var sessionID string
	if rawID, err := session.ReadSessionCookie(r, h.cfg); err == nil {
		sessionID = rawID
	} else if rawID, err := session.ReadBearerToken(r); err == nil {
		sessionID = rawID
	}

	if h.sessionSvc != nil && sessionID != "" {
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
	req, ok := decodeJSON[db.VerifyEmailRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	slog.InfoContext(r.Context(), "email_verification_attempt",
		"ip", realIP(r),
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
		"ip", realIP(r),
	)
	writeJSON(w, http.StatusOK, db.MessageResponse{
		Message: "email verified",
	})
}

// RequestPasswordReset initiates a password reset flow.
func (h *AuthHandler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[db.PasswordResetRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := realIP(r)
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

	if _, err := h.svc.RequestPasswordReset(r.Context(), req); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	slog.InfoContext(r.Context(), "password_reset_request",
		"ip", ip,
		"user_agent", r.UserAgent(),
		"account", db.NormalizeEmail(req.Email),
	)
	writeJSON(w, http.StatusOK, db.MessageResponse{
		Message: "if an account with that email exists, a password reset link has been sent",
	})
}

// ResetPassword completes a password reset using a single-use token.
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInternalError, "auth service is not configured", nil))
		return
	}
	req, ok := decodeJSON[db.PasswordResetConfirmRequest](w, r)
	if !ok {
		return
	}
	if err := req.Validate(); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	ip := realIP(r)
	key := ratelimit.Key(ip, "reset-confirm")
	limiter := h.resetIPLimiter
	if limiter == nil {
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
	if h.resetLimiter != nil && limiter != h.resetLimiter && !h.resetLimiter.Allow(key) {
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

	writeJSON(w, http.StatusOK, db.MessageResponse{
		Message: "password reset successful",
	})
}
