package handler

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

type totpConfirmRequest struct {
	Code string `json:"code"`
}

type totpVerifyRequest struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
}

type totpBackupRequest struct {
	ChallengeToken string `json:"challenge_token"`
	BackupCode     string `json:"backup_code"`
}

type totpDisableRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
	TotpCode string `json:"totp_code"`
}

func isSixDigits(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// HandleTOTPEnroll initiates TOTP setup for the authenticated user and returns the provisioning URI and QR code.
func (h *Handler) HandleTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrUnauthenticated)
		return
	}

	res, err := h.totpSvc.Enroll(r.Context(), userID)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	slog.InfoContext(r.Context(), "totp_enrolled",
		"user_id", userID.String(),
		"ip", h.clientIP(r),
		"user_agent", r.UserAgent(),
	)

	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, res)
}

// HandleTOTPConfirm verifies the initial setup code and activates TOTP for the authenticated user.
func (h *Handler) HandleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrUnauthenticated)
		return
	}

	ip := h.clientIP(r)
	if h.totpLimiter != nil {
		ipKey := ratelimit.TOTPIPKey(ip)
		if !h.totpLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded", "ip", ip, "endpoint", r.URL.Path)
			ratelimit.WriteRateLimitError(w, h.totpLimiter.RetryAfter(ipKey))
			return
		}
	}

	req, ok := decodeJSON[totpConfirmRequest](w, r)
	if !ok {
		return
	}

	code := strings.TrimSpace(req.Code)
	if !isSixDigits(code) {
		autherr.WriteHTTP(w, autherr.ErrTOTPCodeInvalid)
		return
	}

	backupCodes, err := h.totpSvc.ConfirmEnrollment(r.Context(), userID, code)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	if h.totpLimiter != nil {
		h.totpLimiter.Reset(ratelimit.TOTPIPKey(ip))
	}

	slog.InfoContext(r.Context(), "totp_confirmed",
		"user_id", userID.String(),
		"ip", ip,
	)

	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"confirmed":    true,
		"backup_codes": backupCodes,
	})
}

// HandleTOTPVerify validates a challenge token and TOTP code, issuing an authenticated session on success.
func (h *Handler) HandleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}

	req, ok := decodeJSON[totpVerifyRequest](w, r)
	if !ok {
		return
	}

	tokenStr := strings.TrimSpace(req.ChallengeToken)
	code := strings.TrimSpace(req.Code)
	if tokenStr == "" {
		autherr.WriteHTTP(w, autherr.ErrTwoFactorTokenInvalid)
		return
	}
	if !isSixDigits(code) {
		autherr.WriteHTTP(w, autherr.ErrTOTPCodeInvalid)
		return
	}

	ip := h.clientIP(r)

	// Step 1: Rate limit by client IP before token lookup
	if h.totpLimiter != nil {
		ipKey := ratelimit.TOTPIPKey(ip)
		if !h.totpLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded",
				"ip", ip,
				"endpoint", r.URL.Path,
			)
			ratelimit.WriteRateLimitError(w, h.totpLimiter.RetryAfter(ipKey))
			return
		}
	}

	// Validate challenge token non-destructively
	token, err := h.totpSvc.ValidateChallengeToken(r.Context(), tokenStr)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	// Verify the TOTP code (VerifyCode validates user-level rate limit and code)
	if err := h.totpSvc.VerifyCode(r.Context(), token.UserID, code, ""); err != nil {
		if _, attemptErr := h.totpSvc.RecordTokenAttempt(r.Context(), tokenStr); attemptErr != nil {
			autherr.WriteHTTP(w, attemptErr)
			return
		}
		autherr.WriteHTTP(w, err)
		return
	}

	if h.totpLimiter != nil {
		h.totpLimiter.Reset(ratelimit.TOTPIPKey(ip))
	}

	// Consume challenge token (hard delete) and retrieve user
	user, err := h.totpSvc.ConsumeChallengeToken(r.Context(), tokenStr)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	h.issueTotpSession(w, r, user, "totp_verified")
}

// HandleTOTPBackup validates a challenge token and single-use backup code, issuing a session on success.
func (h *Handler) HandleTOTPBackup(w http.ResponseWriter, r *http.Request) {
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}

	req, ok := decodeJSON[totpBackupRequest](w, r)
	if !ok {
		return
	}

	tokenStr := strings.TrimSpace(req.ChallengeToken)
	backupCode := strings.TrimSpace(req.BackupCode)
	if tokenStr == "" {
		autherr.WriteHTTP(w, autherr.ErrTwoFactorTokenInvalid)
		return
	}
	if backupCode == "" {
		autherr.WriteHTTP(w, autherr.ErrBackupCodeInvalid)
		return
	}

	ip := h.clientIP(r)

	// Step 1: Rate limit by client IP before token lookup
	if h.totpLimiter != nil {
		ipKey := ratelimit.TOTPIPKey(ip)
		if !h.totpLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded",
				"ip", ip,
				"endpoint", r.URL.Path,
			)
			ratelimit.WriteRateLimitError(w, h.totpLimiter.RetryAfter(ipKey))
			return
		}
	}

	// Validate challenge token non-destructively
	token, err := h.totpSvc.ValidateChallengeToken(r.Context(), tokenStr)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	// Verify the backup code (VerifyBackupCode validates user-level rate limit and code)
	if err := h.totpSvc.VerifyBackupCode(r.Context(), token.UserID, backupCode, ""); err != nil {
		if _, attemptErr := h.totpSvc.RecordTokenAttempt(r.Context(), tokenStr); attemptErr != nil {
			autherr.WriteHTTP(w, attemptErr)
			return
		}
		autherr.WriteHTTP(w, err)
		return
	}

	if h.totpLimiter != nil {
		h.totpLimiter.Reset(ratelimit.TOTPIPKey(ip))
	}

	// Consume challenge token (hard delete) and retrieve user
	user, err := h.totpSvc.ConsumeChallengeToken(r.Context(), tokenStr)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	h.issueTotpSession(w, r, user, "backup_code_used")
}

// HandleTOTPDisable verifies credentials and disables TOTP for the authenticated user.
func (h *Handler) HandleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrUnauthenticated)
		return
	}

	ip := h.clientIP(r)
	var ipKey string
	if h.totpLimiter != nil {
		ipKey = ratelimit.TOTPIPKey(ip)
		if !h.totpLimiter.Allow(ipKey) {
			slog.WarnContext(r.Context(), "rate_limit_exceeded", "ip", ip, "endpoint", r.URL.Path, "key_type", "ip")
			ratelimit.WriteRateLimitError(w, h.totpLimiter.RetryAfter(ipKey))
			return
		}
	}

	req, ok := decodeJSON[totpDisableRequest](w, r)
	if !ok {
		return
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TotpCode)
	}
	password := req.Password

	if password == "" && code == "" {
		autherr.WriteHTTP(w, autherr.ErrInvalidCredentials)
		return
	}

	if err := h.totpSvc.DisableTOTP(r.Context(), userID, password, code); err != nil {
		if errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
			if raSvc, ok := h.totpSvc.(interface {
				RetryAfter(uuid.UUID) time.Duration
			}); ok {
				if d := raSvc.RetryAfter(userID); d > 0 {
					seconds := int(math.Ceil(d.Seconds()))
					if seconds < 1 {
						seconds = 1
					}
					w.Header().Set("Retry-After", strconv.Itoa(seconds))
				}
			}
		}
		autherr.WriteHTTP(w, err)
		return
	}

	if h.totpLimiter != nil {
		h.totpLimiter.Reset(ipKey)
	}

	slog.InfoContext(r.Context(), "totp_disabled",
		"user_id", userID.String(),
		"ip", ip,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"disabled": true,
		"message":  "Two-factor authentication disabled",
	})
}

// HandleTOTPStatus returns whether TOTP is enabled for the authenticated user.
func (h *Handler) HandleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.totpSvc == nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "totp service unavailable", nil))
		return
	}
	userID := userIDFromContext(r.Context())
	if userID == uuid.Nil {
		autherr.WriteHTTP(w, autherr.ErrUnauthenticated)
		return
	}

	enabled, err := h.totpSvc.Status(r.Context(), userID)
	if err != nil {
		autherr.WriteHTTP(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": enabled,
	})
}

func (h *Handler) issueTotpSession(w http.ResponseWriter, r *http.Request, user *db.UserView, eventName string) {
	ip := h.clientIP(r)
	if h.sessionSvc != nil {
		sessType := db.SessionTypeCookie
		if r.Header.Get("X-Auth-Type") == "bearer" {
			sessType = db.SessionTypeBearer
		}

		sess, rawID, err := h.sessionSvc.CreateSession(r.Context(), user.ID, user.CredentialVersion, sessType, ip, r.UserAgent())
		if err != nil {
			var appErr *autherr.Error
			if errors.As(err, &appErr) && appErr != nil {
				if appErr.Code() == autherr.CodeSessionInvalid {
					slog.InfoContext(r.Context(), "session_create_rejected_stale_credentials", "user_id", user.ID.String())
					autherr.WriteHTTP(w, err)
					return
				}
			}
			slog.ErrorContext(r.Context(), "session_create_failed", "user_id", user.ID.String(), "error", err)
			autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "failed to create session", err))
			return
		}

		slog.InfoContext(r.Context(), eventName,
			"user_id", user.ID.String(),
			"ip", ip,
			"user_agent", r.UserAgent(),
			"session_type", string(sessType),
		)

		if sessType == db.SessionTypeBearer {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeJSON(w, http.StatusOK, map[string]any{
				"user_id":    user.ID,
				"token":      rawID,
				"expires_at": sess.AbsoluteExpiresAt,
			})
			return
		}

		session.SetSessionCookie(w, rawID, &h.cfg)
		csrfToken, err := csrf.IssueCookie(w, &h.cfg)
		if err != nil {
			slog.ErrorContext(r.Context(), "failed to issue csrf cookie on totp session creation", "err", err)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id":    user.ID,
			"csrf_token": csrfToken,
			"message":    "Two-factor authentication successful",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": user.ID,
		"message": "Two-factor authentication successful",
	})
}
