package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/db"
)

type stubAuditStore struct {
	logs    []*db.AuditLog
	err     error
	listErr error
}

func (s *stubAuditStore) Create(_ context.Context, entry *db.AuditLog) error {
	if s.err != nil {
		return s.err
	}
	s.logs = append(s.logs, entry)
	return nil
}

func (s *stubAuditStore) List(_ context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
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

func TestAuditService_RecordValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		entry func(uid uuid.UUID) *db.AuditLog
	}{
		{"nil user", func(uuid.UUID) *db.AuditLog {
			return &db.AuditLog{EventType: "audit.test"}
		}},
		{"event over limit", func(uid uuid.UUID) *db.AuditLog {
			return &db.AuditLog{UserID: uid, EventType: strings.Repeat("a", 129)}
		}},
		{"ip over limit", func(uid uuid.UUID) *db.AuditLog {
			return &db.AuditLog{UserID: uid, EventType: "audit.test", IPAddress: strings.Repeat("a", 65)}
		}},
		{"user agent over limit", func(uid uuid.UUID) *db.AuditLog {
			return &db.AuditLog{UserID: uid, EventType: "audit.test", UserAgent: strings.Repeat("a", 513)}
		}},
		{"ip multibyte over limit", func(uid uuid.UUID) *db.AuditLog {
			// 33 runes, 66 bytes: byte-length semantics reject it.
			return &db.AuditLog{UserID: uid, EventType: "audit.test", IPAddress: strings.Repeat("é", 33)}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := &stubStore{audits: &stubAuditStore{}}
			svc, err := audit.NewService(store)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if err := svc.Record(context.Background(), tt.entry(uuid.New())); err == nil {
				t.Fatal("expected validation error")
			}
			if len(store.audits.logs) != 0 {
				t.Fatalf("expected zero rows, got %d", len(store.audits.logs))
			}
		})
	}
}

func TestAuditService_RecordExactLimits(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	entry := &db.AuditLog{
		UserID:    uuid.New(),
		EventType: strings.Repeat("a", 128),
		IPAddress: strings.Repeat("b", 64),
		UserAgent: strings.Repeat("c", 512),
	}
	if err := svc.Record(context.Background(), entry); err != nil {
		t.Fatalf("Record at exact limits: %v", err)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 row, got %d", len(store.audits.logs))
	}

	emptyActor := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.Record(context.Background(), emptyActor); err != nil {
		t.Fatalf("Record with empty ip/user_agent: %v", err)
	}
}

func TestAuditService_RecordFailingStore(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("create failed")
	store := &stubStore{audits: &stubAuditStore{err: wantErr}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	err = svc.Record(context.Background(), &db.AuditLog{
		UserID:    uuid.New(),
		EventType: "audit.test",
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected store error, got %v", err)
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero rows, got %d", len(store.audits.logs))
	}
}

func TestAuditService_RecordIdentity(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()

	presetID := uuid.New()
	presetAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	preset := &db.AuditLog{
		ID:        presetID,
		UserID:    uuid.New(),
		EventType: "audit.test",
		CreatedAt: presetAt,
	}
	if err := svc.Record(ctx, preset); err != nil {
		t.Fatalf("Record preset: %v", err)
	}
	if preset.ID != presetID || !preset.CreatedAt.Equal(presetAt) {
		t.Fatalf("preset identity changed: %+v", preset)
	}

	auto := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.Record(ctx, auto); err != nil {
		t.Fatalf("Record auto: %v", err)
	}
	if auto.ID == uuid.Nil || auto.CreatedAt.IsZero() {
		t.Fatalf("expected auto-filled identity, got %+v", auto)
	}
}

func TestAuditService_RecordTx(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	txStore := &stubAuditStore{}

	entry := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.RecordTx(ctx, txStore, entry); err != nil {
		t.Fatalf("RecordTx: %v", err)
	}
	if len(txStore.logs) != 1 || len(store.audits.logs) != 0 {
		t.Fatalf("expected row only in tx store, tx=%d main=%d", len(txStore.logs), len(store.audits.logs))
	}
	if entry.ID == uuid.Nil || entry.CreatedAt.IsZero() {
		t.Fatalf("expected auto-filled identity, got %+v", entry)
	}

	bad := &db.AuditLog{EventType: "audit.test"}
	if err := svc.RecordTx(ctx, txStore, bad); err == nil {
		t.Fatal("expected validation error for nil user in RecordTx")
	}
	if len(txStore.logs) != 1 {
		t.Fatalf("expected no new rows after rejection, got %d", len(txStore.logs))
	}

	if err := svc.RecordTx(ctx, nil, &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}); err == nil {
		t.Fatal("expected error for nil tx store")
	}
}

func TestAuditService_Logging(t *testing.T) {
	// Not parallel: swaps the default slog handler.
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	uid := uuid.New()

	if err := svc.Record(ctx, &db.AuditLog{UserID: uid, EventType: "audit.test"}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("Record: expected 1 log line, got %d (%q)", got, buf.String())
	}

	buf.Reset()
	txStore := &stubAuditStore{}
	entry := &db.AuditLog{UserID: uid, EventType: "audit.test"}
	if err := svc.RecordTx(ctx, txStore, entry); err != nil {
		t.Fatalf("RecordTx: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("RecordTx must not log before commit, got %q", buf.String())
	}
	svc.LogRecorded(ctx, entry)
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("LogRecorded: expected 1 log line, got %d (%q)", got, buf.String())
	}
}
