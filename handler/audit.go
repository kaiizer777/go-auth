package handler

import (
	"net/http"
	"strconv"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
)

// AuditHandler serves self-service security audit log endpoints.
type AuditHandler struct {
	svc audit.Service
	cfg config.Config
}

// NewAuditHandler creates an AuditHandler.
func NewAuditHandler(svc audit.Service, cfg *config.Config) *AuditHandler {
	var c config.Config
	if cfg != nil {
		c = *cfg
	}
	return &AuditHandler{svc: svc, cfg: c}
}

// ListAuditLogs handles GET /auth/audit-logs.
func (ah *AuditHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	uid, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}

	limit := audit.DefaultLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > audit.MaxLimit {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 100"})
			return
		}
		limit = parsed
	}

	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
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
