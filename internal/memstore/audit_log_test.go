package memstore

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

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

	byEvent, err := s.AuditLogs().List(ctx, db.AuditLogFilter{EventType: "login_success"})
	if err != nil {
		t.Fatalf("list by event: %v", err)
	}
	if len(byEvent) != 2 {
		t.Fatalf("want 2 login_success logs, got %d", len(byEvent))
	}
}
