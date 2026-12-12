package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/user"
)

type stubUserSvc struct {
	view *db.UserView
	err  error
}

func (s *stubUserSvc) GetProfile(_ context.Context, _ uuid.UUID) (*db.UserView, error) {
	return s.view, s.err
}

func (s *stubUserSvc) UpdateProfile(_ context.Context, _ uuid.UUID, req user.UpdateProfileRequest) (*db.UserView, error) {
	if s.err != nil {
		return nil, s.err
	}
	v := *s.view
	if req.Email != nil {
		v.Email = *req.Email
	}
	return &v, nil
}

func (s *stubUserSvc) DeleteAccount(_ context.Context, _ uuid.UUID) error {
	return s.err
}

type stubAuditSvc struct {
	logs []*db.AuditLog
	err  error
}

func (s *stubAuditSvc) Record(_ context.Context, _ *db.AuditLog) error { return s.err }

func (s *stubAuditSvc) List(_ context.Context, _ db.AuditLogFilter) ([]*db.AuditLog, error) {
	return s.logs, s.err
}

func TestUserHandler_Unauthenticated(t *testing.T) {
	t.Parallel()
	uh := NewUserHandler(&stubUserSvc{}, &config.Config{})
	req := httptest.NewRequest(http.MethodGet, "/auth/user", nil)
	rec := httptest.NewRecorder()
	uh.GetProfile(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestUserHandler_ProfileLifecycle(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	uh := NewUserHandler(&stubUserSvc{
		view: &db.UserView{ID: uid, Email: "alice@example.com"},
	}, &config.Config{})

	ctx := context.WithValue(context.Background(), contextKeyUserID, uid)

	// GetProfile
	req := httptest.NewRequest(http.MethodGet, "/auth/user", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	uh.GetProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GetProfile expected 200, got %d", rec.Code)
	}

	// UpdateProfile with invalid JSON
	req = httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString("{bad")).WithContext(ctx)
	rec = httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("UpdateProfile bad JSON expected 400, got %d", rec.Code)
	}

	// UpdateProfile valid
	req = httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{"email":"new@example.com"}`)).WithContext(ctx)
	rec = httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateProfile expected 200, got %d", rec.Code)
	}
	var got db.UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Email != "new@example.com" {
		t.Fatalf("expected new@example.com, got %q", got.Email)
	}

	// DeleteAccount
	req = httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	uh.DeleteAccount(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAccount expected 200, got %d", rec.Code)
	}
}

func TestAuditHandler_ListAndValidation(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	ah := NewAuditHandler(&stubAuditSvc{
		logs: []*db.AuditLog{
			{ID: uuid.New(), UserID: uid, EventType: "audit.login_succeeded", CreatedAt: time.Now().UTC()},
		},
	}, &config.Config{})

	// Unauthenticated
	req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil)
	rec := httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	ctx := context.WithValue(context.Background(), contextKeyUserID, uid)

	// Oversized limit
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs?limit=999", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized limit, got %d", rec.Code)
	}

	// Invalid limit
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs?limit=abc", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric limit, got %d", rec.Code)
	}

	// Valid request
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs?limit=10", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	_ = audit.DefaultLimit
}
