package audit

import (
	"context"
	"log/slog"
	"time"
	"unicode/utf8"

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
	// MaxOffset is the maximum allowed offset for audit log queries.
	MaxOffset = MaxLimit * MaxLimit

	// MaxEventTypeBytes is the maximum byte length of an audit event type.
	MaxEventTypeBytes = 128
	// MaxIPAddressBytes is the maximum byte length of an audit IP address.
	MaxIPAddressBytes = 64
	// MaxUserAgentBytes is the maximum byte length of an audit user agent.
	MaxUserAgentBytes = 512
)

// Service provides security audit log recording and bounded querying.
type Service interface {
	Record(ctx context.Context, entry *db.AuditLog) error
	// RecordTx validates and persists entry through store, typically a
	// transactional handle, without logging. Call LogRecorded only after
	// the surrounding transaction commits.
	RecordTx(ctx context.Context, store db.AuditLogStore, entry *db.AuditLog) error
	// LogRecorded emits the success log for an entry already persisted by
	// a committed transaction.
	LogRecorded(ctx context.Context, entry *db.AuditLog)
	List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error)
}

type service struct {
	store db.AuditStore
}

// NewService creates an audit log Service backed by a db.AuditStore.
func NewService(store db.AuditStore) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeInvalidConfig, "store is required", nil)
	}
	return &service{store: store}, nil
}

func (s *service) Record(ctx context.Context, entry *db.AuditLog) error {
	if err := prepareEntry(entry); err != nil {
		return err
	}
	if err := s.store.AuditLogs().Create(ctx, entry); err != nil {
		return err
	}
	logRecorded(ctx, entry)
	return nil
}

func (s *service) RecordTx(ctx context.Context, store db.AuditLogStore, entry *db.AuditLog) error {
	if nilcheck.IsNil(store) {
		return autherr.New(autherr.CodeValidationError, "audit log store is required", nil)
	}
	if err := prepareEntry(entry); err != nil {
		return err
	}
	return store.Create(ctx, entry)
}

func (s *service) LogRecorded(ctx context.Context, entry *db.AuditLog) {
	if entry == nil {
		return
	}
	logRecorded(ctx, entry)
}

func prepareEntry(entry *db.AuditLog) error {
	if entry == nil || entry.EventType == "" {
		return autherr.New(autherr.CodeValidationError, "audit log entry and event_type are required", nil)
	}
	entry.IPAddress = truncateUTF8(entry.IPAddress, MaxIPAddressBytes)
	entry.UserAgent = truncateUTF8(entry.UserAgent, MaxUserAgentBytes)
	if len(entry.EventType) > MaxEventTypeBytes {
		return autherr.New(autherr.CodeValidationError, "event_type exceeds 128 bytes", nil)
	}
	if len(entry.IPAddress) > MaxIPAddressBytes {
		return autherr.New(autherr.CodeValidationError, "ip_address exceeds 64 bytes", nil)
	}
	if len(entry.UserAgent) > MaxUserAgentBytes {
		return autherr.New(autherr.CodeValidationError, "user_agent exceeds 512 bytes", nil)
	}
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	return nil
}

// truncateUTF8 cuts s to at most limit bytes without splitting a rune.
func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func logRecorded(ctx context.Context, entry *db.AuditLog) {
	slog.InfoContext(ctx, entry.EventType,
		"user_id", entry.UserID.String(),
		"event_type", entry.EventType,
		"ip", entry.IPAddress,
	)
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
	if filter.Offset < 0 {
		filter.Offset = 0
	} else if filter.Offset > MaxOffset {
		filter.Offset = MaxOffset
	}
	return s.store.AuditLogs().List(ctx, filter)
}
