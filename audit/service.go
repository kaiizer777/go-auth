package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
)

const (
	// DefaultLimit is the default page size for audit log queries.
	DefaultLimit = 50
	// MaxLimit is the maximum allowed page size for audit log queries.
	MaxLimit = 100
)

// Service provides security audit log recording and bounded querying.
type Service interface {
	Record(ctx context.Context, entry *db.AuditLog) error
	List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error)
}

type service struct {
	store db.Store
}

// NewService creates an audit log Service backed by store.
func NewService(store db.Store) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
	}
	return &service{store: store}, nil
}

func (s *service) Record(ctx context.Context, entry *db.AuditLog) error {
	if entry == nil || entry.EventType == "" {
		return autherr.New(autherr.CodeValidationError, "audit log entry and event_type are required", nil)
	}
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if err := s.store.AuditLogs().Create(ctx, entry); err != nil {
		return err
	}
	slog.InfoContext(ctx, entry.EventType,
		"user_id", entry.UserID.String(),
		"event_type", entry.EventType,
		"ip", entry.IPAddress,
	)
	return nil
}

func (s *service) List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	if filter.UserID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	if filter.Limit <= 0 {
		filter.Limit = DefaultLimit
	} else if filter.Limit > MaxLimit {
		filter.Limit = MaxLimit
	}
	return s.store.AuditLogs().List(ctx, filter)
}
