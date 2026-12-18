package handler

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/ratelimit"
)

type auditStubLimiter struct {
	mu      sync.Mutex
	allow   bool
	retry   time.Duration
	keys    []string
	retries []string
}

func (s *auditStubLimiter) Allow(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, key)
	return s.allow
}

func (s *auditStubLimiter) Reset(string) {}

func (s *auditStubLimiter) RetryAfter(key string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retries = append(s.retries, key)
	return s.retry
}

func auditRequest(uid uuid.UUID, target string, authed bool) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if authed {
		req = req.WithContext(userContext(uid))
	}
	return req
}

func TestAuditHandler_NoStoreAllExits(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	deny := &auditStubLimiter{allow: false, retry: time.Second}

	tests := []struct {
		name       string
		handler    *AuditHandler
		target     string
		authed     bool
		wantStatus int
	}{
		{
			name:       "unauthenticated",
			handler:    NewAuditHandler(&stubAuditSvc{}),
			target:     "/auth/audit-logs",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "validation limit",
			handler:    NewAuditHandler(&stubAuditSvc{}),
			target:     "/auth/audit-logs?limit=999",
			authed:     true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "validation offset",
			handler:    NewAuditHandler(&stubAuditSvc{}),
			target:     fmt.Sprintf("/auth/audit-logs?offset=%d", audit.MaxOffset+1),
			authed:     true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "ip denial",
			handler: NewAuditHandler(&stubAuditSvc{},
				WithAuditHandlerRateLimiters(ratelimit.RateLimiters{AuditIP: deny})),
			target:     "/auth/audit-logs",
			authed:     true,
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name: "user denial",
			handler: NewAuditHandler(&stubAuditSvc{},
				WithAuditHandlerRateLimiters(ratelimit.RateLimiters{Audit: deny})),
			target:     "/auth/audit-logs",
			authed:     true,
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name:       "service error",
			handler:    NewAuditHandler(&stubAuditSvc{err: errors.New("boom")}),
			target:     "/auth/audit-logs",
			authed:     true,
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "success",
			handler:    NewAuditHandler(&stubAuditSvc{logs: []*db.AuditLog{}}),
			target:     "/auth/audit-logs",
			authed:     true,
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			tt.handler.ListAuditLogs(rec, auditRequest(uid, tt.target, tt.authed))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

func TestAuditHandler_RateLimitDenials(t *testing.T) {
	t.Parallel()
	uid := uuid.New()

	t.Run("ip tier", func(t *testing.T) {
		t.Parallel()
		svc := &stubAuditSvc{}
		ipLim := &auditStubLimiter{allow: false, retry: 2 * time.Second}
		userLim := &auditStubLimiter{allow: true}
		ah := NewAuditHandler(svc,
			WithAuditHandlerRateLimiters(ratelimit.RateLimiters{Audit: userLim, AuditIP: ipLim}))

		rec := httptest.NewRecorder()
		ah.ListAuditLogs(rec, auditRequest(uid, "/auth/audit-logs?limit=abc", true))

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429 before query validation (body %s)", rec.Code, rec.Body)
		}
		if svc.calls != 0 {
			t.Fatalf("service calls = %d, want 0", svc.calls)
		}
		wantKey := ratelimit.IPKey("192.0.2.1")
		if len(ipLim.keys) != 1 || ipLim.keys[0] != wantKey {
			t.Fatalf("ip limiter keys = %v, want [%s]", ipLim.keys, wantKey)
		}
		if len(userLim.keys) != 0 {
			t.Fatalf("user limiter must not run after IP denial, keys = %v", userLim.keys)
		}
		if got := rec.Header().Get("Retry-After"); got != "2" {
			t.Fatalf("Retry-After = %q, want 2", got)
		}
		want := autherr.Response{Code: autherr.CodeRateLimitExceeded, Message: "Too many requests, try again later"}
		if got := decodeErrorResponse(t, rec.Body.Bytes()); got != want {
			t.Fatalf("error = %+v, want %+v", got, want)
		}
	})

	t.Run("user tier", func(t *testing.T) {
		t.Parallel()
		svc := &stubAuditSvc{}
		ipLim := &auditStubLimiter{allow: true}
		userLim := &auditStubLimiter{allow: false, retry: time.Second}
		ah := NewAuditHandler(svc,
			WithAuditHandlerRateLimiters(ratelimit.RateLimiters{Audit: userLim, AuditIP: ipLim}))

		rec := httptest.NewRecorder()
		ah.ListAuditLogs(rec, auditRequest(uid, "/auth/audit-logs", true))

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429 (body %s)", rec.Code, rec.Body)
		}
		if svc.calls != 0 {
			t.Fatalf("service calls = %d, want 0", svc.calls)
		}
		wantKey := "audit:user:" + uid.String()
		if len(userLim.keys) != 1 || userLim.keys[0] != wantKey {
			t.Fatalf("user limiter keys = %v, want [%s]", userLim.keys, wantKey)
		}
		if got := rec.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("Retry-After = %q, want 1", got)
		}
		want := autherr.Response{Code: autherr.CodeRateLimitExceeded, Message: "Too many requests, try again later"}
		if got := decodeErrorResponse(t, rec.Body.Bytes()); got != want {
			t.Fatalf("error = %+v, want %+v", got, want)
		}
	})
}

func TestAuditHandler_OffsetBoundAndNilLimiters(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	svc := &stubAuditSvc{logs: []*db.AuditLog{}}
	ah := NewAuditHandler(svc)

	rec := httptest.NewRecorder()
	target := fmt.Sprintf("/auth/audit-logs?offset=%d", audit.MaxOffset)
	ah.ListAuditLogs(rec, auditRequest(uid, target, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("at MaxOffset: status = %d, want 200 (body %s)", rec.Code, rec.Body)
	}
	if svc.filter.Offset != audit.MaxOffset {
		t.Fatalf("forwarded offset = %d, want %d", svc.filter.Offset, audit.MaxOffset)
	}

	svc.calls = 0
	rec = httptest.NewRecorder()
	target = fmt.Sprintf("/auth/audit-logs?offset=%d", audit.MaxOffset+1)
	ah.ListAuditLogs(rec, auditRequest(uid, target, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over MaxOffset: status = %d, want 400 (body %s)", rec.Code, rec.Body)
	}
	if svc.calls != 0 {
		t.Fatalf("service calls = %d, want 0", svc.calls)
	}
	want := autherr.Response{Code: autherr.CodeValidationError, Message: "bad request"}
	if got := decodeErrorResponse(t, rec.Body.Bytes()); got != want {
		t.Fatalf("error = %+v, want %+v", got, want)
	}
}

func TestAuditLogsMux_NoStoreUnauthAndAuthed(t *testing.T) {
	t.Parallel()
	f := newUserMuxFixture(t, false, true, true, true)

	assertOneNoStore := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		values := rec.Header().Values("Cache-Control")
		if len(values) != 1 || values[0] != "no-store" {
			t.Fatalf(
				"Cache-Control = %v, want exactly [no-store]",
				values,
			)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401 (%s)",
			rec.Code, rec.Body.String())
	}
	assertOneNoStore(rec)
	if f.auditSvc.calls != 0 {
		t.Fatalf("audit calls = %d, want 0", f.auditSvc.calls)
	}

	f.reset()
	req = httptest.NewRequest(http.MethodGet, "/auth/audit-logs", nil)
	f.addSessionCookie(req)
	rec = httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authed status = %d, want 200 (%s)",
			rec.Code, rec.Body.String())
	}
	assertOneNoStore(rec)
	if f.auditSvc.filter.UserID != f.userID {
		t.Fatalf("filter UserID = %s, want %s",
			f.auditSvc.filter.UserID, f.userID)
	}
}

func TestAuditHandler_TypedNilLimitersPassThrough(t *testing.T) {
	t.Parallel()
	uid := uuid.New()
	var typedNil *ratelimit.Limiter
	svc := &stubAuditSvc{logs: []*db.AuditLog{}}
	ah := NewAuditHandler(svc,
		WithAuditHandlerRateLimiters(ratelimit.RateLimiters{Audit: typedNil, AuditIP: typedNil}),
		WithAuditHandlerIPResolver(nil))

	rec := httptest.NewRecorder()
	ah.ListAuditLogs(rec, auditRequest(uid, "/auth/audit-logs", true))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body)
	}
	if svc.calls != 1 {
		t.Fatalf("service calls = %d, want 1", svc.calls)
	}
}
