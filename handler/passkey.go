package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

// PasskeyHandler handles WebAuthn / Passkey HTTP endpoints.
type PasskeyHandler struct {
	svc        *passkey.Service
	sessionSvc session.Service
	cfg        *config.Config
	ipLimiter  ratelimit.RateLimiter
	ipResolver *ratelimit.IPResolver
}

// NewPasskeyHandler creates a PasskeyHandler.
func NewPasskeyHandler(
	svc *passkey.Service,
	sessionSvc session.Service,
	cfg *config.Config,
	ipLimiter ratelimit.RateLimiter,
	ipResolver *ratelimit.IPResolver,
) *PasskeyHandler {
	return &PasskeyHandler{
		svc:        svc,
		sessionSvc: sessionSvc,
		cfg:        cfg,
		ipLimiter:  ipLimiter,
		ipResolver: ipResolver,
	}
}

type passkeyCredentialResponse struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	BackupEligible bool      `json:"backup_eligible"`
	BackupState    bool      `json:"backup_state"`
	Transports     []string  `json:"transports,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// BeginRegistration handles POST /auth/passkeys/register/begin.
func (h *PasskeyHandler) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		autherr.WriteJSON(w, autherr.New(autherr.CodeUnauthenticated, "authentication required", nil))
		return
	}
	opts, err := h.svc.BeginRegistration(r.Context(), userID)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// FinishRegistration handles POST /auth/passkeys/register/finish.
func (h *PasskeyHandler) FinishRegistration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		autherr.WriteJSON(w, autherr.New(autherr.CodeUnauthenticated, "authentication required", nil))
		return
	}
	name := r.URL.Query().Get("name")
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	}
	cred, err := h.svc.FinishRegistration(r.Context(), userID, name, r)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, passkeyCredentialResponse{
		ID:             cred.ID,
		Name:           cred.Name,
		BackupEligible: cred.BackupEligible,
		BackupState:    cred.BackupState,
		Transports:     cred.Transports,
		CreatedAt:      cred.CreatedAt,
	})
}

type beginPasskeyLoginRequest struct {
	Email string `json:"email"`
}

// BeginLogin handles POST /auth/passkeys/login/begin.
func (h *PasskeyHandler) BeginLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.checkIPLimit(w, r) {
		return
	}
	var req beginPasskeyLoginRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "invalid request body", err))
			return
		}
	}
	opts, err := h.svc.BeginLogin(r.Context(), req.Email)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// FinishLogin handles POST /auth/passkeys/login/finish.
func (h *PasskeyHandler) FinishLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.checkIPLimit(w, r) {
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	}
	user, err := h.svc.FinishLogin(r.Context(), r)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	if h.sessionSvc != nil {
		ip := r.RemoteAddr
		if h.ipResolver != nil {
			ip = h.ipResolver.Resolve(r)
		}
		sessType := db.SessionTypeCookie
		if r.Header.Get("X-Auth-Type") == "bearer" {
			sessType = db.SessionTypeBearer
		}
		sess, rawID, sessErr := h.sessionSvc.CreateSession(r.Context(), user.ID, user.CredentialVersion, sessType, ip, r.UserAgent())
		if sessErr != nil {
			autherr.WriteJSON(w, sessErr)
			return
		}
		if sessType == db.SessionTypeBearer {
			w.Header().Set("Pragma", "no-cache")
			writeJSON(w, http.StatusOK, map[string]any{
				"user_id":    user.ID,
				"email":      user.Email,
				"token":      rawID,
				"expires_at": sess.AbsoluteExpiresAt,
			})
			return
		}
		session.SetSessionCookie(w, rawID, h.cfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id":    user.ID,
			"email":      user.Email,
			"session_id": sess.ID,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": user.ID,
		"email":   user.Email,
	})
}

// ListCredentials handles GET /auth/passkeys.
func (h *PasskeyHandler) ListCredentials(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		autherr.WriteJSON(w, autherr.New(autherr.CodeUnauthenticated, "authentication required", nil))
		return
	}
	creds, err := h.svc.ListCredentials(r.Context(), userID)
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	out := make([]passkeyCredentialResponse, 0, len(creds))
	for _, c := range creds {
		out = append(out, passkeyCredentialResponse{
			ID:             c.ID,
			Name:           c.Name,
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
			Transports:     c.Transports,
			CreatedAt:      c.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

// DeleteCredential handles DELETE /auth/passkeys/{id}.
func (h *PasskeyHandler) DeleteCredential(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		autherr.WriteJSON(w, autherr.New(autherr.CodeUnauthenticated, "authentication required", nil))
		return
	}
	credID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		autherr.WriteJSON(w, autherr.New(autherr.CodeValidationError, "invalid credential id", err))
		return
	}
	if err := h.svc.DeleteCredential(r.Context(), userID, credID, r); err != nil {
		autherr.WriteJSON(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *PasskeyHandler) checkIPLimit(w http.ResponseWriter, r *http.Request) bool {
	if h.ipLimiter == nil {
		return true
	}
	ip := r.RemoteAddr
	if h.ipResolver != nil {
		ip = h.ipResolver.Resolve(r)
	}
	if !h.ipLimiter.Allow(ip) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeRateLimitExceeded, "too many requests", nil))
		return false
	}
	return true
}
