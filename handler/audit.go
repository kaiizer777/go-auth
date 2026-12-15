package handler

import (
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
)

// AuditHandler serves self-service security audit log endpoints.
type AuditHandler struct {
	svc        audit.Service
	ipResolver *ratelimit.IPResolver
	limiter    ratelimit.RateLimiter
	ipLimiter  ratelimit.RateLimiter
}

// AuditOption configures optional dependencies for AuditHandler.
type AuditOption func(*AuditHandler)

// WithAuditHandlerIPResolver configures the client IP resolver.
func WithAuditHandlerIPResolver(resolver *ratelimit.IPResolver) AuditOption {
	return func(ah *AuditHandler) {
		ah.ipResolver = resolver
	}
}

// WithAuditHandlerLimiters configures the dedicated user-tier rate limiter.
func WithAuditHandlerLimiters(limiter ratelimit.RateLimiter) AuditOption {
	return func(ah *AuditHandler) {
		ah.limiter = limiter
	}
}

// WithAuditHandlerIPLimiters configures the dedicated IP-tier rate limiter.
func WithAuditHandlerIPLimiters(limiter ratelimit.RateLimiter) AuditOption {
	return func(ah *AuditHandler) {
		ah.ipLimiter = limiter
	}
}

// NewAuditHandler creates an AuditHandler. Nil limiters leave
// ListAuditLogs unthrottled.
func NewAuditHandler(svc audit.Service, opts ...AuditOption) *AuditHandler {
	ah := &AuditHandler{svc: svc}
	for _, opt := range opts {
		opt(ah)
	}
	for _, l := range []*ratelimit.RateLimiter{&ah.limiter, &ah.ipLimiter} {
		if nilcheck.IsNil(*l) {
			*l = nil
		}
	}
	return ah
}

// ListAuditLogs handles GET /auth/audit-logs.
func (ah *AuditHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	uid, ok := UserIDFromContext(r.Context())
	if !ok {
		autherr.WriteJSON(w, autherr.ErrUnauthenticated)
		return
	}

	ip := ah.ipResolver.Resolve(r)
	ipKey := ratelimit.IPKey(ip)
	if ah.ipLimiter != nil && !ah.ipLimiter.Allow(ipKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
		)
		ratelimit.WriteRateLimitError(w, ah.ipLimiter.RetryAfter(ipKey))
		return
	}
	userKey := "audit:user:" + uid.String()
	if ah.limiter != nil && !ah.limiter.Allow(userKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"user_id", uid.String(),
		)
		ratelimit.WriteRateLimitError(w, ah.limiter.RetryAfter(userKey))
		return
	}

	limit := audit.DefaultLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > audit.MaxLimit {
			msg := fmt.Sprintf("limit must be between 1 and %d", audit.MaxLimit)
			autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, msg, nil))
			return
		}
		limit = parsed
	}

	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > audit.MaxOffset {
			msg := fmt.Sprintf("offset must be between 0 and %d", audit.MaxOffset)
			autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, msg, nil))
			return
		}
		offset = parsed
	}

	logs, err := ah.svc.List(r.Context(), db.AuditLogFilter{
		UserID:    uid,
		EventType: r.URL.Query().Get("event_type"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if logs == nil {
		logs = []*db.AuditLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}
