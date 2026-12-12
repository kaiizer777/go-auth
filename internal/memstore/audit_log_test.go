package memstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

func TestUserStoreListBoundedPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 25 {
		err := s.Users().Create(ctx, &db.User{
			ID:        uuid.New(),
			Email:     uuid.NewString() + "@example.com",
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("create user %d: %v", i, err)
		}
	}

	gotDefault, err := s.Users().List(ctx, 0, 0)
	if err != nil {
		t.Fatalf("list default: %v", err)
	}
	if len(gotDefault) != db.DefaultPaginationLimit {
		t.Fatalf("want %d users for limit=0, got %d", db.DefaultPaginationLimit, len(gotDefault))
	}
	if !gotDefault[0].CreatedAt.After(gotDefault[1].CreatedAt) {
		t.Fatalf("expected descending created_at order")
	}

	gotOversized, err := s.Users().List(ctx, 200, 0)
	if err != nil {
		t.Fatalf("list oversized: %v", err)
	}
	if len(gotOversized) != 25 {
		t.Fatalf("want 25 users, got %d", len(gotOversized))
	}

	gotOffset, err := s.Users().List(ctx, 10, 20)
	if err != nil {
		t.Fatalf("list offset: %v", err)
	}
	if len(gotOffset) != 5 {
		t.Fatalf("want 5 users at offset 20, got %d", len(gotOffset))
	}

	gotEmpty, err := s.Users().List(ctx, 10, 100)
	if err != nil {
		t.Fatalf("list empty: %v", err)
	}
	if len(gotEmpty) != 0 {
		t.Fatalf("want 0 users past end, got %d", len(gotEmpty))
	}
}

func TestAuditLogStoreCreateAndList(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	u1 := uuid.New()
	u2 := uuid.New()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	entries := []*db.AuditLog{
		{UserID: u1, EventType: "login_success", IPAddress: "127.0.0.1", CreatedAt: base},
		{UserID: u1, EventType: "email_updated", IPAddress: "127.0.0.1", CreatedAt: base.Add(time.Minute)},
		{UserID: u2, EventType: "login_success", IPAddress: "10.0.0.1", CreatedAt: base.Add(2 * time.Minute)},
	}
	for _, e := range entries {
		if err := s.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create audit log: %v", err)
		}
	}

	byUser, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil {
		t.Fatalf("list by user: %v", err)
	}
	if len(byUser) != 2 {
		t.Fatalf("want 2 logs for u1, got %d", len(byUser))
	}
	if byUser[0].EventType != "email_updated" {
		t.Fatalf("want newest event first, got %q", byUser[0].EventType)
	}

	byUserEvent, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, EventType: "login_success"})
	if err != nil {
		t.Fatalf("list by user and event: %v", err)
	}
	if len(byUserEvent) != 1 || byUserEvent[0].UserID != u1 {
		t.Fatalf("want 1 login_success log for u1, got %v", byUserEvent)
	}
	if byUserEvent[0].ID == uuid.Nil || byUserEvent[0].CreatedAt != base {
		t.Fatalf("preset created_at and auto-filled id not preserved: %+v", byUserEvent[0])
	}
	for _, e := range entries {
		if e.ID == uuid.Nil || e.CreatedAt.IsZero() {
			t.Fatalf("caller entry not auto-filled: %+v", e)
		}
	}

	noUser, err := s.AuditLogs().List(ctx, db.AuditLogFilter{EventType: "login_success"})
	if err == nil || noUser != nil {
		t.Fatalf("nil-user list want error and no rows, got rows=%v err=%v", noUser, err)
	}
	var ae *autherr.Error
	if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
		t.Fatalf("nil-user list want validation error, got %v", err)
	}

	if err := s.AuditLogs().Create(ctx, nil); err == nil {
		t.Fatal("nil entry create want error")
	} else if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
		t.Fatalf("nil entry create want validation error, got %v", err)
	}

	dupID := uuid.New()
	dup := &db.AuditLog{ID: dupID, UserID: u1, EventType: "login_success", CreatedAt: base}
	if err := s.AuditLogs().Create(ctx, dup); err != nil {
		t.Fatalf("create preset id: %v", err)
	}
	if dup.ID != dupID || dup.CreatedAt != base {
		t.Fatalf("preset id/created_at not preserved: %+v", dup)
	}
	again := &db.AuditLog{ID: dupID, UserID: u1, EventType: "login_success"}
	if err := s.AuditLogs().Create(ctx, again); !errors.Is(err, autherr.ErrDuplicateKey) {
		t.Fatalf("duplicate id want ErrDuplicateKey, got %v", err)
	}
	afterDup, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil {
		t.Fatalf("list after duplicate: %v", err)
	}
	if len(afterDup) != 3 {
		t.Fatalf("want 3 logs for u1 after duplicate rejection, got %d", len(afterDup))
	}

	emptyAtOffset, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Offset: 100})
	if err != nil {
		t.Fatalf("list offset past end: %v", err)
	}
	if emptyAtOffset == nil || len(emptyAtOffset) != 0 {
		t.Fatalf("want empty non-nil page past end, got %v", emptyAtOffset)
	}
	window, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("list offset window: %v", err)
	}
	if len(window) != 1 {
		t.Fatalf("want offset window of 1, got %d", len(window))
	}
}

func TestAuditLogStoreTieBreakByIDDescending(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()
	uid := uuid.New()
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	low := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	high := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	for _, id := range []uuid.UUID{low, high} {
		e := &db.AuditLog{ID: id, UserID: uid, EventType: "login_success", CreatedAt: ts}
		if err := s.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	got, err := s.AuditLogs().List(ctx, db.AuditLogFilter{UserID: uid})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 || got[0].ID != high || got[1].ID != low {
		t.Fatalf("want id-descending tie-break, got %v", got)
	}
}
