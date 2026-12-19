package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/user"
)

type stubUserSvc struct {
	view *db.UserView
	err  error

	getCalls    int
	updateCalls int
	updateIP    string
	updateUA    string
	deleteCalls int
	deleteIP    string
	deleteUA    string
}

func (s *stubUserSvc) GetProfile(_ context.Context, _ uuid.UUID) (*db.UserView, error) {
	s.getCalls++
	return s.view, s.err
}

func (s *stubUserSvc) UpdateProfile(_ context.Context, _ uuid.UUID, req user.UpdateProfileRequest, clientIP string, userAgent string) (*db.UserView, error) {
	s.updateCalls++
	s.updateIP = clientIP
	s.updateUA = userAgent
	if s.err != nil {
		return nil, s.err
	}
	v := *s.view
	if req.Email != nil {
		v.Email = *req.Email
	}
	return &v, nil
}

func (s *stubUserSvc) DeleteAccount(_ context.Context, _ uuid.UUID, clientIP string, userAgent string) error {
	s.deleteCalls++
	s.deleteIP = clientIP
	s.deleteUA = userAgent
	return s.err
}

type stubAuditSvc struct {
	logs   []*db.AuditLog
	err    error
	filter db.AuditLogFilter
	calls  int
}

func (s *stubAuditSvc) Record(_ context.Context, _ *db.AuditLog) error { return s.err }

func (s *stubAuditSvc) RecordTx(_ context.Context, _ db.AuditLogStore, _ *db.AuditLog) error {
	return s.err
}

func (s *stubAuditSvc) LogRecorded(_ context.Context, _ *db.AuditLog) {}

func (s *stubAuditSvc) List(_ context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	s.filter = filter
	s.calls++
	return s.logs, s.err
}

func userContext(uid uuid.UUID) context.Context {
	return context.WithValue(context.Background(), contextKeyUserID, uid)
}

func decodeErrorResponse(t *testing.T, body []byte) autherr.Response {
	t.Helper()
	var decoded map[string]string
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal error body %q: %v", body, err)
	}
	code, hasCode := decoded["code"]
	message, hasMessage := decoded["message"]
	if len(decoded) != 2 || !hasCode || !hasMessage {
		t.Fatalf("error body = %s, want exactly code and message keys", body)
	}
	return autherr.Response{Code: autherr.Code(code), Message: message}
}

func TestUserHandler_Unauthenticated(t *testing.T) {
	t.Parallel()
	uh := NewUserHandler(&stubUserSvc{}, nil)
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
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updatedAt := time.Date(2026, 1, 3, 3, 4, 5, 0, time.UTC)
	uh := NewUserHandler(&stubUserSvc{
		view: &db.UserView{
			ID: uid, Email: "alice@example.com", CredentialVersion: 3,
			EmailVerified: true, CreatedAt: createdAt, UpdatedAt: updatedAt,
		},
	}, nil)

	ctx := userContext(uid)

	// GetProfile
	req := httptest.NewRequest(http.MethodGet, "/auth/user", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	uh.GetProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GetProfile expected 200, got %d", rec.Code)
	}
	var profile db.UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &profile); err != nil {
		t.Fatalf("unmarshal GetProfile: %v", err)
	}
	if profile.ID != uid || profile.Email != "alice@example.com" ||
		profile.CredentialVersion != 3 || !profile.EmailVerified ||
		!profile.CreatedAt.Equal(createdAt) || !profile.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("GetProfile body mismatch: %+v", profile)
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
	if got.Email != "new@example.com" || got.ID != uid {
		t.Fatalf("expected new@example.com for %s, got %q", uid, got.Email)
	}

	// DeleteAccount
	req = httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	uh.DeleteAccount(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAccount expected 200, got %d", rec.Code)
	}
	var deleted map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &deleted); err != nil {
		t.Fatalf("unmarshal DeleteAccount: %v", err)
	}
	if deleted["status"] != "deleted" {
		t.Fatalf("DeleteAccount body mismatch: %v", deleted)
	}
}

func TestUserHandler_CacheControlNoStore(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	okCfg := func() *stubUserSvc {
		return &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
	}
	ctx := userContext(uid)
	cases := []struct {
		name string
		call func(t *testing.T) *httptest.ResponseRecorder
	}{
		{"get success", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			uh.GetProfile(rec, httptest.NewRequest(http.MethodGet, "/auth/user", nil).WithContext(ctx))
			return rec
		}},
		{"get unauthenticated", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			uh.GetProfile(rec, httptest.NewRequest(http.MethodGet, "/auth/user", nil))
			return rec
		}},
		{"update success", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPatch, "/auth/user",
				bytes.NewBufferString(`{"email":"new@example.com"}`)).WithContext(ctx)
			uh.UpdateProfile(rec, req)
			return rec
		}},
		{"update invalid json", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPatch, "/auth/user",
				bytes.NewBufferString("{bad")).WithContext(ctx)
			uh.UpdateProfile(rec, req)
			return rec
		}},
		{"update unauthenticated", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPatch, "/auth/user",
				bytes.NewBufferString(`{}`))
			uh.UpdateProfile(rec, req)
			return rec
		}},
		{"get service error", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(&stubUserSvc{err: errors.New("boom")}, nil)
			rec := httptest.NewRecorder()
			uh.GetProfile(rec, httptest.NewRequest(http.MethodGet, "/auth/user", nil).WithContext(ctx))
			return rec
		}},
		{"update service error", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(&stubUserSvc{err: errors.New("boom")}, nil)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPatch, "/auth/user",
				bytes.NewBufferString(`{}`)).WithContext(ctx)
			uh.UpdateProfile(rec, req)
			return rec
		}},
		{"delete success", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			uh.DeleteAccount(rec, httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx))
			return rec
		}},
		{"delete service error", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(&stubUserSvc{err: errors.New("boom")}, nil)
			rec := httptest.NewRecorder()
			uh.DeleteAccount(rec, httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx))
			return rec
		}},
		{"delete unauthenticated", func(t *testing.T) *httptest.ResponseRecorder {
			uh := NewUserHandler(okCfg(), nil)
			rec := httptest.NewRecorder()
			uh.DeleteAccount(rec, httptest.NewRequest(http.MethodDelete, "/auth/user", nil))
			return rec
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := tc.call(t)
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want %q (status %d)", got, "no-store", rec.Code)
			}
		})
	}
}

func TestUserHandler_UpdateProfileBodyGuards(t *testing.T) {
	t.Parallel()
	uid := uuid.New()

	tests := []struct {
		name      string
		body      string
		nilBody   bool
		wantCode  int
		wantCalls int
	}{
		{"valid", `{"email":"new@example.com"}`, false, http.StatusOK, 1},
		{"valid trailing whitespace", "{\"email\":\"new@example.com\"}\n  ", false, http.StatusOK, 1},
		{"null email is no-op", `{"email":null}`, false, http.StatusOK, 1},
		{"empty object", `{}`, false, http.StatusOK, 1},
		{"empty body", ``, false, http.StatusBadRequest, 0},
		{"whitespace only", "  \n\t", false, http.StatusBadRequest, 0},
		{"unknown field", `{"email":"new@example.com","id":"x"}`, false, http.StatusBadRequest, 0},
		{"mass assignment fields", `{"credential_version":99,"email_verified":true}`, false, http.StatusBadRequest, 0},
		{"bad json", `{bad`, false, http.StatusBadRequest, 0},
		{"trailing second json", `{"email":"new@example.com"}{"email":"evil@example.com"}`, false, http.StatusBadRequest, 0},
		{"trailing garbage", `{"email":"new@example.com"} garbage`, false, http.StatusBadRequest, 0},
		{"oversized", `{"email":"` + strings.Repeat("a", 1<<20) + `"}`, false, http.StatusBadRequest, 0},
		{"nil body", ``, true, http.StatusBadRequest, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
			uh := NewUserHandler(stub, nil)
			req := httptest.NewRequest(http.MethodPatch, "/auth/user",
				bytes.NewBufferString(tt.body)).WithContext(userContext(uid))
			if tt.nilBody {
				req.Body = nil
			}
			rec := httptest.NewRecorder()
			uh.UpdateProfile(rec, req)
			if rec.Code != tt.wantCode {
				t.Fatalf("expected %d, got %d (%s)", tt.wantCode, rec.Code, rec.Body.String())
			}
			if stub.updateCalls != tt.wantCalls {
				t.Fatalf("updateCalls=%d, want %d", stub.updateCalls, tt.wantCalls)
			}
			if tt.wantCode == http.StatusBadRequest {
				got := decodeErrorResponse(t, rec.Body.Bytes())
				want := autherr.Response{
					Code:    autherr.CodeValidationError,
					Message: "bad request",
				}
				if got != want {
					t.Fatalf("error = %+v, want %+v", got, want)
				}
			}
		})
	}
}

func clearedCookies(rec *httptest.ResponseRecorder) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		out[c.Name] = c
	}
	return out
}

// Both cookies expire on a successful delete, using the configured
// names. The request carries no cookies (bearer-shaped), which must
// not change the outcome.
func TestUserHandler_DeleteAccountClearsCookies(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig()
	cfg.Session.CookieName = "sid"
	cfg.CSRF.CookieName = "csrf_token"
	uh := NewUserHandler(&stubUserSvc{}, nil, WithUserConfig(&cfg))

	req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).
		WithContext(userContext(uuid.New()))
	rec := httptest.NewRecorder()
	uh.DeleteAccount(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	cleared := clearedCookies(rec)
	for _, name := range []string{"sid", "csrf_token"} {
		c, ok := cleared[name]
		if !ok {
			t.Errorf("cookie %q not cleared", name)
			continue
		}
		if c.MaxAge != -1 {
			t.Errorf("cookie %q MaxAge = %d, want -1", name, c.MaxAge)
		}
	}
}

// No config option: the defaulted config must clear the default-named
// cookies instead of panicking on a nil config.
func TestUserHandler_DeleteAccountNilConfigClearsDefaultCookies(t *testing.T) {
	t.Parallel()
	uh := NewUserHandler(&stubUserSvc{}, nil)
	def := config.DefaultConfig()

	req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).
		WithContext(userContext(uuid.New()))
	rec := httptest.NewRecorder()
	uh.DeleteAccount(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	cleared := clearedCookies(rec)
	for _, name := range []string{
		def.Session.CookieName, def.CSRF.CookieName,
	} {
		c, ok := cleared[name]
		if !ok {
			t.Errorf("cookie %q not cleared", name)
			continue
		}
		if c.MaxAge != -1 {
			t.Errorf("cookie %q MaxAge = %d, want -1", name, c.MaxAge)
		}
	}
}

// A failed delete leaves the live session alone: no cookie clearing.
func TestUserHandler_DeleteAccountErrorKeepsCookies(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig()
	cfg.Session.CookieName = "sid"
	cfg.CSRF.CookieName = "csrf_token"
	stub := &stubUserSvc{err: errors.New("boom")}
	uh := NewUserHandler(stub, nil, WithUserConfig(&cfg))

	req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).
		WithContext(userContext(uuid.New()))
	rec := httptest.NewRecorder()
	uh.DeleteAccount(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatal("expected error status on failed delete")
	}
	cleared := clearedCookies(rec)
	for _, name := range []string{"sid", "csrf_token"} {
		if _, ok := cleared[name]; ok {
			t.Errorf("cookie %q cleared on failed delete", name)
		}
	}
}

func TestUserAuditHandlers_ServiceErrorMapping(t *testing.T) {
	t.Parallel()
	const marker = "marker-secret-driver-text-xyz"
	cause := errors.New(marker)

	tests := []struct {
		name        string
		err         error
		wantStatus  int
		wantCode    autherr.Code
		wantMessage string
	}{
		{"plain error", errors.New(marker), http.StatusInternalServerError, autherr.CodeInternalError, "internal server error"},
		{"email claimed", autherr.ErrEmailClaimed, http.StatusConflict, autherr.CodeEmailAlreadyExists, "conflict"},
		{"wrapped email claimed", fmt.Errorf("wrap: %w", autherr.ErrEmailClaimed), http.StatusConflict, autherr.CodeEmailAlreadyExists, "conflict"},
		{"user not found", autherr.ErrUserNotFound, http.StatusNotFound, autherr.CodeUserNotFound, "not found"},
		{"code not found", autherr.New(autherr.CodeNotFound, "record not found", nil), http.StatusNotFound, autherr.CodeNotFound, "not found"},
		{"unauthenticated", autherr.New(autherr.CodeUnauthenticated, "authentication required", nil), http.StatusUnauthorized, autherr.CodeUnauthenticated, "unauthorized"},
		{"validation", autherr.New(autherr.CodeValidationError, "validation failed", nil), http.StatusBadRequest, autherr.CodeValidationError, "bad request"},
		{"invalid email", autherr.New(autherr.CodeInvalidEmail, "invalid email address", nil), http.StatusBadRequest, autherr.CodeInvalidEmail, "bad request"},
		{"cause at 4xx", autherr.New(autherr.CodeValidationError, "validation failed", cause), http.StatusBadRequest, autherr.CodeValidationError, "bad request"},
		{"cause at 5xx", autherr.New(autherr.CodeDatabaseError, "database exploded", cause), http.StatusInternalServerError, autherr.CodeDatabaseError, "internal server error"},
		{"empty message at 4xx", autherr.New(autherr.CodeNotFound, "", nil), http.StatusNotFound, autherr.CodeNotFound, "not found"},
		{"not implemented", autherr.ErrTransactionUnsupported, http.StatusNotImplemented, autherr.CodeTransactionUnsupported, "not implemented"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			uid := uuid.New()
			ctx := userContext(uid)
			userSvc := &stubUserSvc{err: tt.err}
			auditSvc := &stubAuditSvc{err: tt.err}
			uh := NewUserHandler(userSvc, nil)
			ah := NewAuditHandler(auditSvc)

			endpoints := []struct {
				name string
				call func() (int, []byte)
			}{
				{"get_profile", func() (int, []byte) {
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodGet, "/auth/user", nil).WithContext(ctx)
					uh.GetProfile(rec, req)
					return rec.Code, rec.Body.Bytes()
				}},
				{"update_profile", func() (int, []byte) {
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{"email":"new@example.com"}`)).WithContext(ctx)
					uh.UpdateProfile(rec, req)
					return rec.Code, rec.Body.Bytes()
				}},
				{"delete_account", func() (int, []byte) {
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx)
					uh.DeleteAccount(rec, req)
					return rec.Code, rec.Body.Bytes()
				}},
				{"list_audit_logs", func() (int, []byte) {
					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil).WithContext(ctx)
					ah.ListAuditLogs(rec, req)
					return rec.Code, rec.Body.Bytes()
				}},
			}

			for _, ep := range endpoints {
				status, body := ep.call()
				if status != tt.wantStatus {
					t.Errorf("%s: expected status %d, got %d (body %s)", ep.name, tt.wantStatus, status, body)
				}
				want := autherr.Response{Code: tt.wantCode, Message: tt.wantMessage}
				if got := decodeErrorResponse(t, body); got != want {
					t.Errorf("%s: expected error %+v, got %+v (body %s)", ep.name, want, got, body)
				}
				if strings.Contains(string(body), marker) {
					t.Errorf("%s: body leaked marker text: %s", ep.name, body)
				}
			}
		})
	}
}

func TestAuditHandler_ListAndValidation(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	ah := NewAuditHandler(&stubAuditSvc{
		logs: []*db.AuditLog{
			{ID: uuid.New(), UserID: uid, EventType: "audit.login_succeeded", CreatedAt: time.Now().UTC()},
		},
	})

	// Unauthenticated
	req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil)
	rec := httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	ctx := userContext(uid)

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
}

func TestAuditHandler_FilterForwarding(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	other := uuid.New()
	svc := &stubAuditSvc{logs: []*db.AuditLog{}}
	ah := NewAuditHandler(svc)

	req := httptest.NewRequest(
		http.MethodGet,
		"/auth/audit-logs?event_type=login&limit=10&offset=20&user_id="+other.String(),
		nil,
	).WithContext(userContext(uid))
	rec := httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if svc.calls != 1 {
		t.Fatalf("expected 1 service call, got %d", svc.calls)
	}
	want := db.AuditLogFilter{UserID: uid, EventType: "login", Limit: 10, Offset: 20}
	if svc.filter != want {
		t.Fatalf("filter mismatch: got %+v, want %+v", svc.filter, want)
	}

	// Absent parameters forward defaults.
	svc.calls = 0
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil).WithContext(userContext(uid))
	rec = httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("absent params: expected 200, got %d", rec.Code)
	}
	want = db.AuditLogFilter{UserID: uid, Limit: audit.DefaultLimit, Offset: 0}
	if svc.filter != want {
		t.Fatalf("absent-params filter mismatch: got %+v, want %+v", svc.filter, want)
	}
}

func TestAuditHandler_LimitOffsetBoundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantLimit  int
		wantOffset int
	}{
		{"absent", "", http.StatusOK, audit.DefaultLimit, 0},
		{"limit 1", "?limit=1", http.StatusOK, 1, 0},
		{"limit 100", "?limit=100", http.StatusOK, 100, 0},
		{"offset 0", "?offset=0", http.StatusOK, audit.DefaultLimit, 0},
		{"offset 10", "?offset=10", http.StatusOK, audit.DefaultLimit, 10},
		{"limit 0", "?limit=0", http.StatusBadRequest, 0, 0},
		{"limit -1", "?limit=-1", http.StatusBadRequest, 0, 0},
		{"limit 101", "?limit=101", http.StatusBadRequest, 0, 0},
		{"limit 999", "?limit=999", http.StatusBadRequest, 0, 0},
		{"limit abc", "?limit=abc", http.StatusBadRequest, 0, 0},
		{"offset -1", "?offset=-1", http.StatusBadRequest, 0, 0},
		{"offset -999", "?offset=-999", http.StatusBadRequest, 0, 0},
		{"offset abc", "?offset=abc", http.StatusBadRequest, 0, 0},
		{"offset 1.5", "?offset=1.5", http.StatusBadRequest, 0, 0},
		{"offset overflow", "?offset=99999999999999999999", http.StatusBadRequest, 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			uid := uuid.New()
			svc := &stubAuditSvc{logs: []*db.AuditLog{}}
			ah := NewAuditHandler(svc)
			req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs"+tt.query, nil).WithContext(userContext(uid))
			rec := httptest.NewRecorder()
			ah.ListAuditLogs(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("expected status %d, got %d (body %s)", tt.wantStatus, rec.Code, rec.Body.String())
			}
			if tt.wantStatus == http.StatusOK {
				if svc.calls != 1 {
					t.Fatalf("expected 1 service call, got %d", svc.calls)
				}
				if svc.filter.UserID != uid || svc.filter.Limit != tt.wantLimit || svc.filter.Offset != tt.wantOffset {
					t.Fatalf("filter mismatch: got %+v, want user %s limit %d offset %d", svc.filter, uid, tt.wantLimit, tt.wantOffset)
				}
				return
			}
			if svc.calls != 0 {
				t.Fatalf("service must not be called on rejected input, got %d calls", svc.calls)
			}
			want := autherr.Response{
				Code:    autherr.CodeValidationError,
				Message: "bad request",
			}
			if got := decodeErrorResponse(t, rec.Body.Bytes()); got != want {
				t.Fatalf("expected error %+v, got %+v", want, got)
			}
		})
	}
}

func TestAuditHandler_EmptyListAndHappyPathBody(t *testing.T) {
	t.Parallel()
	uid := uuid.New()

	// Nil service result serializes as [].
	svc := &stubAuditSvc{logs: nil}
	ah := NewAuditHandler(svc)
	req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil).WithContext(userContext(uid))
	rec := httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty list: expected 200, got %d", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Fatalf("empty list: expected [] body, got %q", got)
	}

	// Rows round-trip.
	id := uuid.New()
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc = &stubAuditSvc{logs: []*db.AuditLog{{
		ID: id, UserID: uid, EventType: "login", IPAddress: "127.0.0.1",
		UserAgent: "test-agent", Metadata: `{"k":"v"}`, CreatedAt: createdAt,
	}}}
	ah = NewAuditHandler(svc)
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs?limit=10", nil).WithContext(userContext(uid))
	rec = httptest.NewRecorder()
	ah.ListAuditLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("happy path: expected 200, got %d", rec.Code)
	}
	var rows []*db.AuditLog
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal audit rows: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	row := rows[0]
	if row.ID != id || row.UserID != uid || row.EventType != "login" ||
		row.IPAddress != "127.0.0.1" || row.UserAgent != "test-agent" ||
		row.Metadata != `{"k":"v"}` || !row.CreatedAt.Equal(createdAt) {
		t.Fatalf("audit row mismatch: %+v", row)
	}
}

func TestUserHandler_ActorContextForwarded(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
	uh := NewUserHandler(stub, nil)
	ctx := userContext(uid)

	req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{"email":"new@example.com"}`)).WithContext(ctx)
	req.RemoteAddr = "203.0.113.9:5432"
	req.Header.Set("User-Agent", "test-agent")
	rec := httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateProfile expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if stub.updateIP != "203.0.113.9" || stub.updateUA != "test-agent" {
		t.Fatalf("update actor context = %q/%q, want 203.0.113.9/test-agent", stub.updateIP, stub.updateUA)
	}

	req = httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(ctx)
	req.RemoteAddr = "203.0.113.9:5432"
	req.Header.Set("User-Agent", "test-agent")
	rec = httptest.NewRecorder()
	uh.DeleteAccount(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAccount expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if stub.deleteIP != "203.0.113.9" || stub.deleteUA != "test-agent" {
		t.Fatalf("delete actor context = %q/%q, want 203.0.113.9/test-agent", stub.deleteIP, stub.deleteUA)
	}
}

func TestUserHandler_TrustedProxyIP(t *testing.T) {
	t.Parallel()
	uid := uuid.New()

	trusted, err := ratelimit.NewIPResolver([]string{"203.0.113.9"})
	if err != nil {
		t.Fatalf("NewIPResolver trusted: %v", err)
	}
	stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
	uh := NewUserHandler(stub, trusted)

	req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{}`)).WithContext(userContext(uid))
	req.RemoteAddr = "203.0.113.9:5432"
	req.Header.Set("X-Forwarded-For", "198.51.100.2")
	rec := httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted proxy UpdateProfile expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if stub.updateIP != "198.51.100.2" {
		t.Fatalf("trusted proxy: expected forwarded IP 198.51.100.2, got %q", stub.updateIP)
	}

	untrusted, err := ratelimit.NewIPResolver([]string{"10.0.0.1"})
	if err != nil {
		t.Fatalf("NewIPResolver untrusted: %v", err)
	}
	uh = NewUserHandler(stub, untrusted)
	req = httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{}`)).WithContext(userContext(uid))
	req.RemoteAddr = "203.0.113.9:5432"
	req.Header.Set("X-Forwarded-For", "198.51.100.2")
	rec = httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("untrusted proxy UpdateProfile expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if stub.updateIP != "203.0.113.9" {
		t.Fatalf("untrusted proxy: expected socket peer 203.0.113.9, got %q", stub.updateIP)
	}
}

func TestUserHandler_OverLengthUserAgentPassedThrough(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	longUA := strings.Repeat("a", 1024)
	stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
	uh := NewUserHandler(stub, nil)

	req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{}`)).WithContext(userContext(uid))
	req.Header.Set("User-Agent", longUA)
	rec := httptest.NewRecorder()
	uh.UpdateProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if stub.updateUA != longUA {
		t.Fatalf("expected stub to receive the over-length UA, got %d bytes", len(stub.updateUA))
	}
}

func TestUserHandler_UpdateProfileDualTierRateLimit(t *testing.T) {
	t.Parallel()

	doUpdate := func(uh *UserHandler, uid uuid.UUID, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{"email":"new@example.com"}`)).WithContext(userContext(uid))
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		uh.UpdateProfile(rec, req)
		return rec
	}

	t.Run("user tier blocks after limit", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
		uh := NewUserHandler(stub, nil, WithUserRateLimiters(ratelimit.RateLimiters{Profile: ratelimit.NewLimiter(time.Minute, 2)}))

		for i := 1; i <= 2; i++ {
			if rec := doUpdate(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		rec := doUpdate(uh, uid, "203.0.113.9:5432")
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("over-limit request: expected 429, got %d (%s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429")
		}
		if stub.updateCalls != 2 {
			t.Fatalf("blocked request reached service: updateCalls=%d; want 2", stub.updateCalls)
		}
	})

	t.Run("ip tier blocks after limit across users", func(t *testing.T) {
		t.Parallel()
		stub := &stubUserSvc{view: &db.UserView{Email: "alice@example.com"}}
		uh := NewUserHandler(stub, nil, WithUserRateLimiters(ratelimit.RateLimiters{ProfileIP: ratelimit.NewLimiter(time.Minute, 2)}))

		for i := 1; i <= 2; i++ {
			uid := uuid.New()
			if rec := doUpdate(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		rec := doUpdate(uh, uuid.New(), "203.0.113.9:5432")
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("over-limit request: expected 429, got %d (%s)", rec.Code, rec.Body.String())
		}
		if stub.updateCalls != 2 {
			t.Fatalf("blocked request reached service: updateCalls=%d; want 2", stub.updateCalls)
		}
		// A different IP is not blocked by the IP tier.
		if rec := doUpdate(uh, uuid.New(), "198.51.100.7:5432"); rec.Code != http.StatusOK {
			t.Fatalf("different-IP request: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("nil limiters stay unthrottled", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
		uh := NewUserHandler(stub, nil)
		for i := 0; i < 5; i++ {
			if rec := doUpdate(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		if stub.updateCalls != 5 {
			t.Fatalf("updateCalls=%d; want 5", stub.updateCalls)
		}
	})

	t.Run("typed-nil limiters stay unthrottled", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
		var typedNil *ratelimit.Limiter
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{Profile: typedNil, ProfileIP: typedNil}),
		)
		for i := 0; i < 3; i++ {
			if rec := doUpdate(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("delete account is not throttled by profile limiters", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{Profile: ratelimit.NewLimiter(time.Minute, 1), ProfileIP: ratelimit.NewLimiter(time.Minute, 1)}),
		)
		if rec := doUpdate(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
			t.Fatalf("update: expected 200, got %d", rec.Code)
		}
		req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(userContext(uid))
		req.RemoteAddr = "203.0.113.9:5432"
		rec := httptest.NewRecorder()
		uh.DeleteAccount(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("delete after profile limit: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}

func TestUserHandler_DeleteAccountDualTierRateLimit(t *testing.T) {
	t.Parallel()

	doDelete := func(uh *UserHandler, uid uuid.UUID, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/auth/user", nil).WithContext(userContext(uid))
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		uh.DeleteAccount(rec, req)
		return rec
	}

	t.Run("user tier blocks same uid from a new IP", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{}
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{Delete: ratelimit.NewLimiter(time.Minute, 2)}),
		)
		for i := 1; i <= 2; i++ {
			if rec := doDelete(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		rec := doDelete(uh, uid, "198.51.100.7:5432")
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("over-limit request: expected 429, got %d (%s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429")
		}
		if stub.deleteCalls != 2 {
			t.Fatalf("blocked request reached service: deleteCalls=%d; want 2", stub.deleteCalls)
		}
	})

	t.Run("ip tier blocks across uids", func(t *testing.T) {
		t.Parallel()
		stub := &stubUserSvc{}
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{DeleteIP: ratelimit.NewLimiter(time.Minute, 2)}),
		)
		for i := 1; i <= 2; i++ {
			if rec := doDelete(uh, uuid.New(), "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		rec := doDelete(uh, uuid.New(), "203.0.113.9:5432")
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("over-limit request: expected 429, got %d (%s)", rec.Code, rec.Body.String())
		}
		if stub.deleteCalls != 2 {
			t.Fatalf("blocked request reached service: deleteCalls=%d; want 2", stub.deleteCalls)
		}
		// A different IP is not blocked by the IP tier.
		if rec := doDelete(uh, uuid.New(), "198.51.100.7:5432"); rec.Code != http.StatusOK {
			t.Fatalf("different-IP request: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("typed-nil limiters stay unthrottled", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{}
		var typedNil *ratelimit.Limiter
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{Delete: typedNil, DeleteIP: typedNil}),
		)
		for i := 0; i < 3; i++ {
			if rec := doDelete(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		if stub.deleteCalls != 3 {
			t.Fatalf("deleteCalls=%d; want 3", stub.deleteCalls)
		}
	})

	t.Run("delete limiters do not throttle profile updates", func(t *testing.T) {
		t.Parallel()
		uid := uuid.New()
		stub := &stubUserSvc{view: &db.UserView{ID: uid, Email: "alice@example.com"}}
		uh := NewUserHandler(stub, nil,
			WithUserRateLimiters(ratelimit.RateLimiters{Delete: ratelimit.NewLimiter(time.Minute, 1), DeleteIP: ratelimit.NewLimiter(time.Minute, 1)}),
		)
		if rec := doDelete(uh, uid, "203.0.113.9:5432"); rec.Code != http.StatusOK {
			t.Fatalf("delete: expected 200, got %d", rec.Code)
		}
		req := httptest.NewRequest(http.MethodPatch, "/auth/user", bytes.NewBufferString(`{}`)).WithContext(userContext(uid))
		req.RemoteAddr = "203.0.113.9:5432"
		rec := httptest.NewRecorder()
		uh.UpdateProfile(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("update after delete limit: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}
