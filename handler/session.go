package handler

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

// SessionHandler exposes HTTP endpoints for session querying and revocation.
type SessionHandler struct {
	sessionSvc       session.Service
	cfg              *config.Config
	ipResolver       *ratelimit.IPResolver
	sessionLimiter   ratelimit.RateLimiter
	sessionIPLimiter ratelimit.RateLimiter
}

// SessionOption configures optional dependencies for SessionHandler.
type SessionOption func(*SessionHandler)

// WithSessionHandlerLimiters configures the user-tier rate limiter.
func WithSessionHandlerLimiters(limiter ratelimit.RateLimiter) SessionOption {
	return func(h *SessionHandler) {
		h.sessionLimiter = limiter
	}
}

// WithSessionHandlerIPLimiters configures the IP-tier rate limiter.
func WithSessionHandlerIPLimiters(limiter ratelimit.RateLimiter) SessionOption {
	return func(h *SessionHandler) {
		h.sessionIPLimiter = limiter
	}
}

func (h *SessionHandler) clientIP(r *http.Request) string {
	return h.ipResolver.Resolve(r)
}

// checkLimit runs the IP tier, then the user tier when userPrefix is set
// and userID is non-Nil. It writes the 429 response and returns false
// when blocked.
func (h *SessionHandler) checkLimit(
	w http.ResponseWriter, r *http.Request, ip string,
	userID uuid.UUID, ipPrefix, userPrefix string,
) bool {
	if h.sessionIPLimiter != nil {
		ipKey := ipPrefix + ip
		if !h.sessionIPLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded",
				"ip", ip,
				"endpoint", r.URL.Path,
			)
			ratelimit.WriteRateLimitError(w, h.sessionIPLimiter.RetryAfter(ipKey))
			return false
		}
	}
	if userPrefix == "" || userID == uuid.Nil || h.sessionLimiter == nil {
		return true
	}
	userKey := userPrefix + userID.String()
	if !h.sessionLimiter.Allow(userKey) {
		slog.WarnContext(r.Context(), "rate_limit_exceeded",
			"ip", ip,
			"endpoint", r.URL.Path,
			"user_id", userID.String(),
		)
		ratelimit.WriteRateLimitError(w, h.sessionLimiter.RetryAfter(userKey))
		return false
	}
	return true
}

// NewSessionHandler constructs a SessionHandler backed by sessionSvc.
// Nil limiters leave session endpoints unthrottled.
func NewSessionHandler(
	sessionSvc session.Service, cfg *config.Config, opts ...SessionOption,
) *SessionHandler {
	if cfg == nil {
		defaultCfg := config.DefaultConfig()
		cfg = &defaultCfg
	}
	ipResolver, err := ratelimit.NewIPResolverWithHeader(
		cfg.TrustedProxies,
		ratelimit.ProxyHeader(cfg.TrustedProxyHeader),
	)
	if err != nil {
		slog.Warn("invalid trusted proxies; falling back to socket peer", "error", err)
		ipResolver = &ratelimit.IPResolver{}
	}
	h := &SessionHandler{
		sessionSvc: sessionSvc,
		cfg:        cfg,
		ipResolver: ipResolver,
	}
	for _, opt := range opts {
		opt(h)
	}
	for _, l := range []*ratelimit.RateLimiter{
		&h.sessionLimiter, &h.sessionIPLimiter,
	} {
		if nilcheck.IsNil(*l) {
			*l = nil
		}
	}
	return h
}

// sessionWireResponse is the wire JSON shape for session endpoints.
// session_id is strictly the 64-character SHA-256 hex digest of the raw session ID.
// Raw session IDs and internal database UUIDs are never exposed.
type sessionWireResponse struct {
	SessionID    string    `json:"session_id"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	SessionType  string    `json:"session_type"`
}

func toWireResponse(s *session.Session) sessionWireResponse {
	return sessionWireResponse{
		SessionID:    s.IDHash,
		CreatedAt:    s.CreatedAt,
		LastActiveAt: s.LastActiveAt,
		ExpiresAt:    s.AbsoluteExpiresAt,
		SessionType:  string(s.Type),
	}
}

// GetCurrentSession returns the metadata of the currently authenticated session.
func (h *SessionHandler) GetCurrentSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sess := sessionFromContext(r.Context())
	if sess == nil {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}
	ip := h.clientIP(r)
	if !h.checkLimit(w, r, ip, uuid.Nil, "session_read_ip:", "") {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"session": toWireResponse(sess)})
}

// Logout invalidates the active session on the server and clears the session cookie.
func (h *SessionHandler) Logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.sessionSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInvalidConfig, "session service unconfigured", nil))
		return
	}
	rawID := rawIDFromContext(r.Context())
	userID := userIDFromContext(r.Context())
	ip := h.clientIP(r)

	if !h.checkLimit(
		w, r, ip, userID, "session_logout_ip:", "session_logout_user:",
	) {
		return
	}

	if rawID != "" {
		if err := h.sessionSvc.InvalidateSession(r.Context(), rawID); err != nil {
			autherr.WriteHTTP(w, err)
			return
		}
	}

	session.ClearSessionCookie(w, h.cfg)
	csrf.ClearCookie(w, h.cfg)

	slog.InfoContext(r.Context(), "logout",
		"user_id", userID.String(),
		"ip", ip,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Logged out successfully"})
}

// ListSessions returns all active, non-expired sessions belonging to the authenticated user.
func (h *SessionHandler) ListSessions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}
	currentSess := sessionFromContext(r.Context())

	if h.sessionSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "session service unconfigured", nil))
		return
	}

	ip := h.clientIP(r)
	if !h.checkLimit(w, r, ip, uuid.Nil, "session_read_ip:", "") {
		return
	}

	sessions, err := h.sessionSvc.ListSessions(r.Context(), userID)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	type sessionListItem struct {
		sessionWireResponse
		IsCurrent bool `json:"is_current"`
	}

	results := make([]sessionListItem, 0, len(sessions))
	for _, s := range sessions {
		isCurrent := currentSess != nil && s.IDHash == currentSess.IDHash
		results = append(results, sessionListItem{
			sessionWireResponse: sessionWireResponse{
				SessionID:    s.IDHash,
				CreatedAt:    s.CreatedAt,
				LastActiveAt: s.LastActiveAt,
				ExpiresAt:    s.AbsoluteExpiresAt,
				SessionType:  string(s.Type),
			},
			IsCurrent: isCurrent,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"sessions": results})
}

// InvalidateAllSessions revokes every session belonging to the user and clears the cookie.
func (h *SessionHandler) InvalidateAllSessions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}
	if h.sessionSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInvalidConfig, "session service unconfigured", nil))
		return
	}
	ip := h.clientIP(r)

	if !h.checkLimit(
		w, r, ip, userID, "session_invalidate_ip:", "session_invalidate_user:",
	) {
		return
	}

	if err := h.sessionSvc.InvalidateAllUserSessions(r.Context(), userID); err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	session.ClearSessionCookie(w, h.cfg)
	csrf.ClearCookie(w, h.cfg)

	slog.InfoContext(r.Context(), "all_sessions_invalidated",
		"user_id", userID.String(),
		"ip", ip,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "All sessions invalidated"})
}

// RotateSession generates a fresh session identifier and invalidates the old one.
func (h *SessionHandler) RotateSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	oldRawID := rawIDFromContext(r.Context())
	if oldRawID == "" {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}

	if h.sessionSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "session service unconfigured", nil))
		return
	}

	ip := h.clientIP(r)
	userID := userIDFromContext(r.Context())
	if !h.checkLimit(
		w, r, ip, userID, "session_rotate_ip:", "session_rotate_user:",
	) {
		return
	}
	ua := r.UserAgent()

	newSess, newRawID, err := h.sessionSvc.RotateSession(r.Context(), oldRawID, ip, ua)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	if newSess.Type == db.SessionTypeBearer {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      newRawID,
			"expires_at": newSess.AbsoluteExpiresAt,
		})
		return
	}

	session.SetSessionCookieWithExpiry(w, newRawID, newSess.AbsoluteExpiresAt, h.cfg)
	if _, err := csrf.IssueCookie(w, h.cfg); err != nil {
		slog.ErrorContext(r.Context(), "failed to issue csrf cookie on session rotate", "err", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Session rotated successfully",
	})
}
