package user

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/internal/timing"
)

// UpdateProfileRequest carries optional self-service profile fields to update.
type UpdateProfileRequest struct {
	Email *string `json:"email,omitempty"`
}

// Service provides self-service user profile and account lifecycle operations.
type Service interface {
	GetProfile(ctx context.Context, userID uuid.UUID) (*db.UserView, error)
	UpdateProfile(ctx context.Context, userID uuid.UUID, req UpdateProfileRequest, clientIP string, userAgent string) (*db.UserView, error)
	DeleteAccount(ctx context.Context, userID uuid.UUID, clientIP string, userAgent string) error
}

type service struct {
	store          db.AccountStore
	auditSvc       audit.Service
	hookDispatcher *hooks.Dispatcher
	hooks          hooks.Hooks
}

// NewService creates a user management Service backed by a db.AccountStore.
func NewService(store db.AccountStore, auditSvc audit.Service, hookDispatcher *hooks.Dispatcher, h hooks.Hooks) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeInvalidConfig, "store is required", nil)
	}
	return &service{
		store:          store,
		auditSvc:       auditSvc,
		hookDispatcher: hookDispatcher,
		hooks:          h,
	}, nil
}

func (s *service) GetProfile(ctx context.Context, userID uuid.UUID) (*db.UserView, error) {
	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	u, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	return u.View(), nil
}

func (s *service) UpdateProfile(ctx context.Context, userID uuid.UUID, req UpdateProfileRequest, clientIP string, userAgent string) (*db.UserView, error) {
	start := time.Now()
	defer timing.WaitRemaining(ctx, start, timing.Floor)

	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	var normalizedEmail string
	if req.Email != nil {
		if err := db.ValidateClaimableEmail(*req.Email); err != nil {
			return nil, err
		}
		normalizedEmail = db.NormalizeEmail(*req.Email)
	}

	var updated *db.User
	var auditEntry *db.AuditLog
	emailChanged := false
	err := s.store.Transaction(ctx, func(tx db.Store) error {
		u, err := tx.Users().GetByIDExclusive(ctx, userID)
		if err != nil {
			return err
		}
		if req.Email != nil && normalizedEmail != strings.ToLower(strings.TrimSpace(u.Email)) {
			if u.Email != "" {
				if err := tx.ClaimedEmails().Release(ctx, strings.ToLower(strings.TrimSpace(u.Email)), userID); err != nil {
					return err
				}
			}
			if err := tx.ClaimedEmails().Claim(ctx, normalizedEmail, userID, false); err != nil {
				return err
			}
			// Deletes run after a successful claim so a conflict never
			// touches tokens or sessions, even on non-transactional stores.
			if _, err := tx.VerificationTokens().DeleteByUserID(ctx, userID); err != nil {
				return err
			}
			if _, err := tx.PasswordResetTokens().DeleteByUserID(ctx, userID); err != nil {
				return err
			}
			if err := tx.MagicLinkTokens().DeleteByUserID(ctx, userID); err != nil {
				return err
			}
			if _, err := tx.Sessions().DeleteByUserID(ctx, userID); err != nil {
				return err
			}
			u.Email = normalizedEmail
			u.EmailVerified = false
			emailChanged = true
		}
		u.UpdatedAt = time.Now().UTC()
		if err := tx.Users().Update(ctx, u); err != nil {
			return err
		}
		if emailChanged {
			// After the full-row update so the bump is not clobbered by it.
			ver, err := tx.Users().IncrementCredentialVersion(ctx, userID)
			if err != nil {
				return err
			}
			u.CredentialVersion = ver
		}
		updated = u
		entry := &db.AuditLog{
			UserID:    userID,
			EventType: "audit.user_profile_updated",
			IPAddress: clientIP,
			UserAgent: userAgent,
		}
		if err := s.recordTx(ctx, tx, entry); err != nil {
			return err
		}
		auditEntry = entry
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.logRecorded(ctx, auditEntry)
	if emailChanged && s.hookDispatcher != nil {
		_ = s.hookDispatcher.Dispatch(
			ctx,
			"on_session_invalidated",
			s.hooks.OnSessionInvalidated,
			hooks.Event{
				UserID:    userID.String(),
				Timestamp: time.Now().UTC(),
			},
		)
	}
	return updated.View(), nil
}

func (s *service) recordTx(ctx context.Context, tx db.Store, entry *db.AuditLog) error {
	if nilcheck.IsNil(s.auditSvc) {
		return autherr.New(autherr.CodeInternalError, "audit service is required", nil)
	}
	return s.auditSvc.RecordTx(ctx, tx.AuditLogs(), entry)
}

func (s *service) logRecorded(ctx context.Context, entry *db.AuditLog) {
	if nilcheck.IsNil(s.auditSvc) {
		return
	}
	s.auditSvc.LogRecorded(ctx, entry)
}

func (s *service) DeleteAccount(ctx context.Context, userID uuid.UUID, clientIP string, userAgent string) error {
	if userID == uuid.Nil {
		return autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}

	var auditEntry *db.AuditLog
	err := s.store.Transaction(ctx, func(tx db.Store) error {
		u, err := tx.Users().GetByIDExclusive(ctx, userID)
		if err != nil {
			return err
		}
		if _, err := tx.Sessions().DeleteByUserID(ctx, userID); err != nil {
			return err
		}
		if u.Email != "" {
			if err := tx.ClaimedEmails().Release(ctx, strings.ToLower(strings.TrimSpace(u.Email)), userID); err != nil {
				return err
			}
		}
		if err := tx.Users().Delete(ctx, userID); err != nil {
			return err
		}
		entry := &db.AuditLog{
			UserID:    userID,
			EventType: "audit.user_deleted",
			IPAddress: clientIP,
			UserAgent: userAgent,
		}
		if err := s.recordTx(ctx, tx, entry); err != nil {
			return err
		}
		auditEntry = entry
		return nil
	})
	if err != nil {
		return err
	}

	s.logRecorded(ctx, auditEntry)
	if s.hookDispatcher != nil {
		_ = s.hookDispatcher.Dispatch(
			ctx,
			"on_session_invalidated",
			s.hooks.OnSessionInvalidated,
			hooks.Event{
				UserID:    userID.String(),
				Timestamp: time.Now().UTC(),
			},
		)
	}
	return nil
}
