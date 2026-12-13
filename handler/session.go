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
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

// SessionHandler exposes HTTP endpoints for session querying and revocation.
type SessionHandler struct {
	sessionSvc session.Service
	cfg        *config.Config
	ipResolver *ratelimit.IPResolver
}

func (h *SessionHandler) clientIP(r *http.Request) string {
	return h.ipResolver.Resolve(r)
}

// NewSessionHandler constructs a SessionHandler backed by sessionSvc.
func NewSessionHandler(sessionSvc session.Service, cfg *config.Config) *SessionHandler {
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
	return &SessionHandler{
		sessionSvc: sessionSvc,
		cfg:        cfg,
		ipResolver: ipResolver,
	}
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
	sess := sessionFromContext(r.Context())
	if sess == nil {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"session": toWireResponse(sess)})
}

// Logout invalidates the active session on the server and clears the session cookie.
func (h *SessionHandler) Logout(w http.ResponseWriter, r *http.Request) {
	rawID := rawIDFromContext(r.Context())
	userID := userIDFromContext(r.Context())
	ip := h.clientIP(r)

	if h.sessionSvc != nil && rawID != "" {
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
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
		return
	}
	ip := h.clientIP(r)

	if h.sessionSvc != nil {
		if err := h.sessionSvc.InvalidateAllUserSessions(r.Context(), userID); err != nil {
			autherr.WriteHTTP(w, err)
			return
		}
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
	_, _ = csrf.IssueCookie(w, h.cfg)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Session rotated successfully",
	})
}
