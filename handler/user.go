package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/user"
)

// UserHandler serves self-service user profile and account lifecycle endpoints.
type UserHandler struct {
	svc user.Service
	cfg config.Config
}

// NewUserHandler creates a UserHandler.
func NewUserHandler(svc user.Service, cfg *config.Config) *UserHandler {
	var c config.Config
	if cfg != nil {
		c = *cfg
	}
	return &UserHandler{svc: svc, cfg: c}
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
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req user.UpdateProfileRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	view, err := uh.svc.UpdateProfile(r.Context(), uid, req)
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
	if err := uh.svc.DeleteAccount(r.Context(), uid); err != nil {
		writeServiceError(w, err)
		return
	}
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
