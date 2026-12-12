package user

import (
	"context"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
)

// UpdateProfileRequest carries optional self-service profile fields to update.
type UpdateProfileRequest struct {
	Email *string `json:"email,omitempty"`
}

// Service provides self-service user profile and account lifecycle operations.
type Service interface {
	GetProfile(ctx context.Context, userID uuid.UUID) (*db.UserView, error)
	UpdateProfile(ctx context.Context, userID uuid.UUID, req UpdateProfileRequest) (*db.UserView, error)
	DeleteAccount(ctx context.Context, userID uuid.UUID) error
}

type service struct {
	store          db.Store
	auditSvc       audit.Service
	hookDispatcher *hooks.Dispatcher
	hooks          hooks.Hooks
}

// NewService creates a user management Service backed by store.
func NewService(store db.Store, auditSvc audit.Service, hookDispatcher *hooks.Dispatcher, h hooks.Hooks) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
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

func (s *service) UpdateProfile(ctx context.Context, userID uuid.UUID, req UpdateProfileRequest) (*db.UserView, error) {
	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	var normalizedEmail string
	if req.Email != nil {
		var err error
		normalizedEmail, err = normalizeAndValidateEmail(*req.Email)
		if err != nil {
			return nil, err
		}
	}

	var updated *db.User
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
			u.Email = normalizedEmail
			u.EmailVerified = false
		}
		u.UpdatedAt = time.Now().UTC()
		if err := tx.Users().Update(ctx, u); err != nil {
			return err
		}
		updated = u
		return nil
	})
	if err != nil {
		return nil, err
	}

	slog.InfoContext(ctx, "audit.user_profile_updated", "user_id", userID.String())
	if !nilcheck.IsNil(s.auditSvc) {
		_ = s.auditSvc.Record(ctx, &db.AuditLog{
			UserID:    userID,
			EventType: "audit.user_profile_updated",
		})
	}

	return updated.View(), nil
}

func (s *service) DeleteAccount(ctx context.Context, userID uuid.UUID) error {
	if userID == uuid.Nil {
		return autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}

	err := s.store.Transaction(ctx, func(tx db.Store) error {
		u, err := tx.Users().GetByIDExclusive(ctx, userID)
		if err != nil {
			return err
		}
		if err := tx.Sessions().DeleteByUserID(ctx, userID); err != nil {
			return err
		}
		if u.Email != "" {
			if err := tx.ClaimedEmails().Release(ctx, strings.ToLower(strings.TrimSpace(u.Email)), userID); err != nil {
				return err
			}
		}
		return tx.Users().Delete(ctx, userID)
	})
	if err != nil {
		return err
	}

	slog.InfoContext(ctx, "audit.user_deleted", "user_id", userID.String())
	if !nilcheck.IsNil(s.auditSvc) {
		_ = s.auditSvc.Record(ctx, &db.AuditLog{
			UserID:    userID,
			EventType: "audit.user_deleted",
		})
	}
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

func normalizeAndValidateEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", autherr.New(autherr.CodeInvalidEmail, "email cannot be empty", nil)
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", autherr.New(autherr.CodeInvalidEmail, "invalid email format", err)
	}
	return trimmed, nil
}
