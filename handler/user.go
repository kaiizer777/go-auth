package handler

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/user"
)

// UserHandler serves self-service user profile and account lifecycle endpoints.
type UserHandler struct {
	svc              user.Service
	cfg              *config.Config
	ipResolver       *ratelimit.IPResolver
	profileLimiter   ratelimit.RateLimiter
	profileIPLimiter ratelimit.RateLimiter
	deleteLimiter    ratelimit.RateLimiter
	deleteIPLimiter  ratelimit.RateLimiter
}

// UserOption configures optional dependencies for UserHandler.
type UserOption func(*UserHandler)

// WithUserConfig configures the runtime configuration for UserHandler.
func WithUserConfig(cfg *config.Config) UserOption {
	return func(h *UserHandler) {
		h.cfg = cfg
	}
}

// WithUserProfileLimiters configures the dedicated user-tier rate limiter
// for UpdateProfile.
func WithUserProfileLimiters(profile ratelimit.RateLimiter) UserOption {
	return func(h *UserHandler) {
		h.profileLimiter = profile
	}
}

// WithUserProfileIPLimiters configures the dedicated IP-tier rate limiter
// for UpdateProfile.
func WithUserProfileIPLimiters(profileIP ratelimit.RateLimiter) UserOption {
	return func(h *UserHandler) {
		h.profileIPLimiter = profileIP
	}
}

// WithUserDeleteLimiters configures the dedicated user-tier rate limiter
// for DeleteAccount.
func WithUserDeleteLimiters(del ratelimit.RateLimiter) UserOption {
	return func(h *UserHandler) {
		h.deleteLimiter = del
	}
}

// WithUserDeleteIPLimiters configures the dedicated IP-tier rate limiter
// for DeleteAccount.
func WithUserDeleteIPLimiters(delIP ratelimit.RateLimiter) UserOption {
	return func(h *UserHandler) {
		h.deleteIPLimiter = delIP
	}
}

// NewUserHandler creates a UserHandler. resolver may be nil, in which case
// the socket peer address is used. Nil limiters leave UpdateProfile and
// DeleteAccount unthrottled.
func NewUserHandler(svc user.Service, resolver *ratelimit.IPResolver, opts ...UserOption) *UserHandler {
	h := &UserHandler{svc: svc, ipResolver: resolver}
	for _, opt := range opts {
		opt(h)
	}
	// ClearSessionCookie dereferences cfg, so a handler built without
	// one must fall back to defaults rather than panic on delete.
	if h.cfg == nil {
		defaultCfg := config.DefaultConfig()
		h.cfg = &defaultCfg
	}
	for _, l := range []*ratelimit.RateLimiter{
		&h.profileLimiter, &h.profileIPLimiter,
		&h.deleteLimiter, &h.deleteIPLimiter,
	} {
		if nilcheck.IsNil(*l) {
			*l = nil
		}
	}
	return h
}

func (uh *UserHandler) clientIP(r *http.Request) string {
	return uh.ipResolver.Resolve(r)
}

// GetProfile handles GET /auth/user.
func (uh *UserHandler) GetProfile(w http.ResponseWriter, r *http.Request) {
	uid, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	view, err := uh.svc.GetProfile(r.Context(), uid)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// UpdateProfile handles PATCH /auth/user.
func (uh *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	uid, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	ip := uh.clientIP(r)
	ipKey := ratelimit.IPKey(ip)
	if uh.profileIPLimiter != nil && !uh.profileIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, uh.profileIPLimiter.RetryAfter(ipKey))
		return
	}
	userKey := ratelimit.ProfileUserKey(uid.String())
	if uh.profileLimiter != nil && !uh.profileLimiter.Allow(userKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"user_id", uid.String(),
		)
		ratelimit.WriteRateLimitError(w, uh.profileLimiter.RetryAfter(userKey))
		return
	}
	if r.Body == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req user.UpdateProfileRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	view, err := uh.svc.UpdateProfile(r.Context(), uid, req, ip, r.UserAgent())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// DeleteAccount handles DELETE /auth/user.
func (uh *UserHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	uid, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	ip := uh.clientIP(r)
	ipKey := ratelimit.IPKey(ip)
	if uh.deleteIPLimiter != nil && !uh.deleteIPLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, uh.deleteIPLimiter.RetryAfter(ipKey))
		return
	}
	userKey := ratelimit.DeleteUserKey(uid.String())
	if uh.deleteLimiter != nil && !uh.deleteLimiter.Allow(userKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"user_id", uid.String(),
		)
		ratelimit.WriteRateLimitError(w, uh.deleteLimiter.RetryAfter(userKey))
		return
	}
	if err := uh.svc.DeleteAccount(r.Context(), uid, ip, r.UserAgent()); err != nil {
		writeServiceError(w, err)
		return
	}
	session.ClearSessionCookie(w, uh.cfg)
	csrf.ClearCookie(w, uh.cfg)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

const genericServerErrorMessage = "internal server error"

// writeServiceError writes a sanitized error response: canonical status for
// autherr errors, and never raw error or cause text in the body.
func writeServiceError(w http.ResponseWriter, err error) {
	status, message := statusAndMessageForErr(err)
	writeJSON(w, status, map[string]string{"error": message})
}

func statusAndMessageForErr(err error) (int, string) {
	var ae *autherr.Error
	if !errors.As(err, &ae) || ae == nil {
		return http.StatusInternalServerError, genericServerErrorMessage
	}
	status := ae.HTTPStatus()
	if status >= 500 {
		return status, genericServerErrorMessage
	}
	message := ae.Message()
	if message == "" {
		message = strings.ToLower(http.StatusText(status))
		if message == "" {
			message = "request failed"
		}
	}
	return status, message
}
