package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/db"
)

type stubAuditStore struct {
	logs []*db.AuditLog
}

func (s *stubAuditStore) Create(_ context.Context, entry *db.AuditLog) error {
	s.logs = append(s.logs, entry)
	return nil
}

func (s *stubAuditStore) List(_ context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	var out []*db.AuditLog
	for _, l := range s.logs {
		if l.UserID == filter.UserID {
			out = append(out, l)
			if filter.Limit > 0 && len(out) >= filter.Limit {
				break
			}
		}
	}
	return out, nil
}

type stubStore struct {
	db.Store
	audits *stubAuditStore
}

func (s *stubStore) AuditLogs() db.AuditLogStore { return s.audits }

func TestAuditService_RecordAndList(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	uid := uuid.New()
	err = svc.Record(ctx, &db.AuditLog{
		UserID:    uid,
		EventType: "audit.login_succeeded",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	logs, err := svc.List(ctx, db.AuditLogFilter{UserID: uid})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(logs) != 1 || logs[0].EventType != "audit.login_succeeded" {
		t.Fatalf("unexpected logs: %+v", logs)
	}
}

func TestAuditService_ValidationAndBounds(t *testing.T) {
	t.Parallel()
	if _, err := audit.NewService(nil); err == nil {
		t.Fatal("expected error for nil store")
	}

	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	uid := uuid.New()
	if err := svc.Record(ctx, nil); err == nil {
		t.Fatal("expected error for nil entry")
	}
	if err := svc.Record(ctx, &db.AuditLog{UserID: uid}); err == nil {
		t.Fatal("expected error for empty event_type")
	}
	if _, err := svc.List(ctx, db.AuditLogFilter{}); err == nil {
		t.Fatal("expected error for empty user_id")
	}

	for i := 0; i < 5; i++ {
		_ = svc.Record(ctx, &db.AuditLog{
			UserID:    uid,
			EventType: "audit.test",
			CreatedAt: time.Now().UTC().Add(time.Duration(i) * time.Second),
		})
	}
	logs, err := svc.List(ctx, db.AuditLogFilter{UserID: uid, Limit: 500})
	if err != nil {
		t.Fatalf("List with oversized limit: %v", err)
	}
	if len(logs) != 5 {
		t.Fatalf("expected 5 logs, got %d", len(logs))
	}
}
