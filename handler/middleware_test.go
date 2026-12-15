package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/session"
)

type mockSessionService struct {
	getSessionFn func(ctx context.Context, rawID string) (*session.Session, error)
	createSessFn func(ctx context.Context, userID uuid.UUID, credentialVersion uint32, sessionType db.SessionType, ip, userAgent string) (*session.Session, string, error)
}

func (m *mockSessionService) CreateSession(ctx context.Context, userID uuid.UUID, credentialVersion uint32, sessionType db.SessionType, ip, userAgent string) (*session.Session, string, error) {
	if m.createSessFn != nil {
		return m.createSessFn(ctx, userID, credentialVersion, sessionType, ip, userAgent)
	}
	return nil, "", nil
}

func (m *mockSessionService) GetSession(ctx context.Context, rawID string) (*session.Session, error) {
	if m.getSessionFn != nil {
		return m.getSessionFn(ctx, rawID)
	}
	return nil, nil
}

func (m *mockSessionService) InvalidateSession(ctx context.Context, rawID string) error {
	return nil
}

func (m *mockSessionService) InvalidateAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	return nil
}

func (m *mockSessionService) RotateSession(ctx context.Context, oldRawID string, ip, userAgent string) (*session.Session, string, error) {
	return nil, "", nil
}

func (m *mockSessionService) ListSessions(ctx context.Context, userID uuid.UUID) ([]*session.Session, error) {
	return nil, nil
}

func (m *mockSessionService) PurgeExpired(ctx context.Context) (int64, error) {
	return 0, nil
}

const validTestToken = "0123456789abcdef0123456789abcdef"

func TestRequireAuth_CookieSession_Valid(t *testing.T) {
	cfg := config.DefaultConfig()
	expectedUserID := uuid.New()
	expectedSessionID := uuid.New()
	expectedSession := &session.Session{
		ID:                expectedSessionID,
		UserID:            expectedUserID,
		IDHash:            "dummyhash",
		Type:              db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			if rawID != validTestToken {
				t.Fatalf("expected rawID %q, got %q", validTestToken, rawID)
			}
			return expectedSession, nil
		},
	}

	var handlerCalled bool
	var capturedUserID uuid.UUID
	var capturedSessionID uuid.UUID
	var capturedSession *session.Session
	var capturedRawID string

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		capturedUserID = userIDFromContext(r.Context())
		capturedSessionID = sessionIDFromContext(r.Context())
		capturedSession = sessionFromContext(r.Context())
		capturedRawID = rawIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if !handlerCalled {
		t.Fatalf("expected next handler to be called")
	}
	if capturedUserID != expectedUserID {
		t.Errorf("expected UserID %v, got %v", expectedUserID, capturedUserID)
	}
	if capturedSessionID != expectedSessionID {
		t.Errorf("expected SessionID %v, got %v", expectedSessionID, capturedSessionID)
	}
	if capturedSession != expectedSession {
		t.Errorf("expected Session %v, got %v", expectedSession, capturedSession)
	}
	if capturedRawID != validTestToken {
		t.Errorf("expected rawID %q, got %q", validTestToken, capturedRawID)
	}
}

func TestRequireAuth_BearerSession_Valid(t *testing.T) {
	cfg := config.DefaultConfig()
	expectedUserID := uuid.New()
	expectedSessionID := uuid.New()
	expectedSession := &session.Session{
		ID:                expectedSessionID,
		UserID:            expectedUserID,
		IDHash:            "dummyhash",
		Type:              db.SessionTypeBearer,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			if rawID != validTestToken {
				t.Fatalf("expected rawID %q, got %q", validTestToken, rawID)
			}
			return expectedSession, nil
		},
	}

	var handlerCalled bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		uID, ok := UserIDFromContext(r.Context())
		if !ok || uID != expectedUserID {
			t.Errorf("UserIDFromContext returned (%v, %v), want (%v, true)", uID, ok, expectedUserID)
		}
		w.WriteHeader(http.StatusOK)
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+validTestToken)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if !handlerCalled {
		t.Fatalf("expected next handler to be called")
	}
}

func TestRequireAuth_NoCookieNoBearer(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler should not be called")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}

	var errResp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	if errResp.Code != autherr.CodeSessionInvalid {
		t.Fatalf("expected Code=%s, got %s", autherr.CodeSessionInvalid, errResp.Code)
	}
}

func TestRequireAuth_ExpiredSession(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return nil, autherr.ErrSessionExpired
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler should not be called")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}

	var errResp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	if errResp.Code != autherr.CodeSessionInvalid {
		t.Fatalf("expected Code=%s, got %s", autherr.CodeSessionInvalid, errResp.Code)
	}
}

func TestRequireAuth_ContextKeys(t *testing.T) {
	expectedUserID := uuid.New()
	expectedSessionID := uuid.New()
	expectedSession := &session.Session{
		ID:     expectedSessionID,
		UserID: expectedUserID,
	}
	rawID := validTestToken

	ctx := context.Background()
	ctx = context.WithValue(ctx, contextKeyUserID, expectedUserID)
	ctx = context.WithValue(ctx, contextKeySessionID, expectedSessionID)
	ctx = context.WithValue(ctx, contextKeySession, expectedSession)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)

	// Test unexported getters
	if got := userIDFromContext(ctx); got != expectedUserID {
		t.Errorf("userIDFromContext = %v, want %v", got, expectedUserID)
	}
	if got := sessionIDFromContext(ctx); got != expectedSessionID {
		t.Errorf("sessionIDFromContext = %v, want %v", got, expectedSessionID)
	}
	if got := sessionFromContext(ctx); got != expectedSession {
		t.Errorf("sessionFromContext = %v, want %v", got, expectedSession)
	}
	if got := rawIDFromContext(ctx); got != rawID {
		t.Errorf("rawIDFromContext = %q, want %q", got, rawID)
	}

	// Test exported getters
	uID, ok := UserIDFromContext(ctx)
	if !ok || uID != expectedUserID {
		t.Errorf("UserIDFromContext = (%v, %v), want (%v, true)", uID, ok, expectedUserID)
	}
	sID, ok := SessionIDFromContext(ctx)
	if !ok || sID != expectedSessionID {
		t.Errorf("SessionIDFromContext = (%v, %v), want (%v, true)", sID, ok, expectedSessionID)
	}
	if sess := SessionFromContext(ctx); sess != expectedSession {
		t.Errorf("SessionFromContext = %v, want %v", sess, expectedSession)
	}
	rID, ok := RawSessionIDFromContext(ctx)
	if !ok || rID != rawID {
		t.Errorf("RawSessionIDFromContext = (%q, %v), want (%q, true)", rID, ok, rawID)
	}

	// Test empty context
	emptyCtx := context.Background()
	if _, ok := UserIDFromContext(emptyCtx); ok {
		t.Errorf("UserIDFromContext on empty context returned ok=true")
	}
	if _, ok := SessionIDFromContext(emptyCtx); ok {
		t.Errorf("SessionIDFromContext on empty context returned ok=true")
	}
	if sess := SessionFromContext(emptyCtx); sess != nil {
		t.Errorf("SessionFromContext on empty context returned non-nil")
	}
	if _, ok := RawSessionIDFromContext(emptyCtx); ok {
		t.Errorf("RawSessionIDFromContext on empty context returned ok=true")
	}
}

func TestRequireAuth_NilSession_Returns401(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return nil, nil
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler should not be called when session is nil")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
}

func TestRequireAuth_AuthorizationHeaderSpoof_DoesNotFallbackToCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			t.Fatalf("session service should not be called with spoofed bearer header")
			return nil, nil
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler must not be called when Authorization header is invalid")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodPost, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	req.Header.Set("Authorization", "Bearer invalid-dummy-token")
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized, got %d", rec.Code)
	}
}

func TestRequireAuth_TransportBinding_CookiePresentedViaBearer(t *testing.T) {
	cfg := config.DefaultConfig()
	cookieSession := &session.Session{
		ID:                uuid.New(),
		UserID:            uuid.New(),
		IDHash:            "cookiehash",
		Type:              db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return cookieSession, nil
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler must not be called on transport mismatch")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+validTestToken)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Code != autherr.CodeSessionInvalid {
		t.Errorf("expected code %s, got %s", autherr.CodeSessionInvalid, resp.Code)
	}
}

func TestRequireAuth_TransportBinding_BearerPresentedViaCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	bearerSession := &session.Session{
		ID:                uuid.New(),
		UserID:            uuid.New(),
		IDHash:            "bearerhash",
		Type:              db.SessionTypeBearer,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return bearerSession, nil
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler must not be called on transport mismatch")
	})

	mw := RequireAuth(mockSvc, &cfg)(next)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Code != autherr.CodeSessionInvalid {
		t.Errorf("expected code %s, got %s", autherr.CodeSessionInvalid, resp.Code)
	}
}

func TestRequireAuth_NilConfig_DefaultsSafely(t *testing.T) {
	mockSvc := &mockSessionService{}
	mw := RequireAuth(mockSvc, nil)
	if mw == nil {
		t.Fatal("expected non-nil middleware")
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestRequireAuth_NilSessionService_ReturnsInternalError(t *testing.T) {
	cfg := config.DefaultConfig()
	mw := RequireAuth(nil, &cfg)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on nil session service, got %d", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Code != autherr.CodeInternalError {
		t.Errorf("expected code %s, got %s", autherr.CodeInternalError, resp.Code)
	}
}

func TestSecurityHeaders_Middleware(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieSecure = true

	mw := SecurityHeaders(&cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Errorf("Referrer-Policy = %q, want strict-origin-when-cross-origin", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'self'; frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy = %q, want default-src 'self'; frame-ancestors 'none'", got)
	}
	// Cleartext must never carry HSTS even with SessionCookieSecure=true (RFC 6797 7.2).
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("Strict-Transport-Security = %q, want empty on cleartext", got)
	}
}

func TestRecovery_Middleware(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	secretPanicValue := "secret-panic-token-12345"
	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(secretPanicValue)
	}))

	req := httptest.NewRequest(http.MethodGet, "/panic", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}

	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	if resp.Code != autherr.CodeInternalError {
		t.Errorf("expected INTERNAL_ERROR, got %s", resp.Code)
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "panic recovered in http handler") {
		t.Errorf("expected recovery message in log, got: %s", logOutput)
	}
	if strings.Contains(logOutput, secretPanicValue) {
		t.Fatalf("secret panic value leaked into log: %s", logOutput)
	}
}

func TestRecovery_RePanicsErrAbortHandler(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))

	req := httptest.NewRequest(http.MethodGet, "/abort", nil)
	rec := httptest.NewRecorder()

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}

	if strings.Contains(logBuf.String(), "panic recovered in http handler") {
		t.Errorf("expected no recovery log for http.ErrAbortHandler, got: %s", logBuf.String())
	}
}

func TestRecovery_DefaultLogger(t *testing.T) {
	mw := Recovery(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("testing default recover")
	}))

	req := httptest.NewRequest(http.MethodGet, "/recover-test", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from Recovery(nil), got %d", rec.Code)
	}
}

func TestRecovery_RePanicsWhenResponseCommitted_WriteHeader(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		panic("panic after WriteHeader")
	}))

	req := httptest.NewRequest(http.MethodGet, "/committed-header", nil)
	rec := httptest.NewRecorder()

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("expected original status code 200, got %d", rec.Code)
	}

	if !strings.Contains(logBuf.String(), "panic recovered in http handler") {
		t.Errorf("expected recovery message in log, got: %s", logBuf.String())
	}
}

func TestRecovery_RePanicsWhenResponseCommitted_Write(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("early payload"))
		panic("panic after Write")
	}))

	req := httptest.NewRequest(http.MethodGet, "/committed-body", nil)
	rec := httptest.NewRecorder()

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}

	if rec.Body.String() != "early payload" {
		t.Fatalf("expected body %q, got %q", "early payload", rec.Body.String())
	}

	if !strings.Contains(logBuf.String(), "panic recovered in http handler") {
		t.Errorf("expected recovery message in log, got: %s", logBuf.String())
	}
}

func TestRecovery_RePanicsWhenResponseCommitted_Interceptor(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		panic("panic after interceptor write")
	}))

	req := httptest.NewRequest(http.MethodPost, "/interceptor", nil)
	rec := httptest.NewRecorder()
	interceptor := &responseInterceptor{ResponseWriter: rec}

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(interceptor, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}

	if !interceptor.headerWritten {
		t.Fatal("expected interceptor.headerWritten to be true")
	}

	if !strings.Contains(logBuf.String(), "panic recovered in http handler") {
		t.Errorf("expected recovery message in log, got: %s", logBuf.String())
	}
}

func TestRecovery_Flush_NonFlusherDoesNotCommit(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic("panic after flush attempt on non-flusher")
	}))

	req := httptest.NewRequest(http.MethodGet, "/flush-nonflusher", nil)
	rec := &nonFlusherRecorder{}

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if panickedVal != nil {
		t.Fatalf("expected panic to be recovered without re-panic, got: %v", panickedVal)
	}

	if rec.code != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error, got: %d", rec.code)
	}

	var resp autherr.Response
	if err := json.Unmarshal(rec.body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode json error response: %v", err)
	}
	if resp.Code != autherr.CodeInternalError {
		t.Fatalf("expected CodeInternalError, got: %s", resp.Code)
	}
}

func TestRecovery_Flush_FlusherCommitsAndRePanics(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic("panic after flush on flusher")
	}))

	req := httptest.NewRequest(http.MethodGet, "/flush-flusher", nil)
	rec := &mockFlusherRecorder{ResponseRecorder: httptest.NewRecorder()}

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}
	if !rec.flushed {
		t.Fatal("expected flusher to have flushed")
	}
}

type test1xxRecorder struct {
	*httptest.ResponseRecorder
	informationalCodes []int
	finalCode          int
}

func (r *test1xxRecorder) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		r.informationalCodes = append(r.informationalCodes, code)
		return
	}
	r.finalCode = code
	r.ResponseRecorder.WriteHeader(code)
}

func TestRecovery_Informational1xx_DoesNotCommit(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		panic("panic after 103 Early Hints")
	}))

	req := httptest.NewRequest(http.MethodGet, "/early-hints", nil)
	rec := &test1xxRecorder{ResponseRecorder: httptest.NewRecorder()}

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if panickedVal != nil {
		t.Fatalf("unexpected panic propagation: %v", panickedVal)
	}

	if rec.finalCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error, got: %d", rec.finalCode)
	}
	if !strings.Contains(rec.Body.String(), "INTERNAL_ERROR") {
		t.Fatalf("expected INTERNAL_ERROR in body, got: %s", rec.Body.String())
	}
}

func TestRecovery_SwitchingProtocols101_CommitsAndRePanics(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
		panic("panic after 101 Switching Protocols")
	}))

	req := httptest.NewRequest(http.MethodGet, "/ws-upgrade", nil)
	rec := httptest.NewRecorder()

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic with http.ErrAbortHandler, got: %v", panickedVal)
	}
}

func TestRecovery_RePanicsOnWrappedErrAbortHandler(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	wrapped := fmt.Errorf("wrapped abort: %w", http.ErrAbortHandler)

	mw := Recovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(wrapped)
	}))

	req := httptest.NewRequest(http.MethodGet, "/wrapped-abort", nil)
	rec := httptest.NewRecorder()

	var panickedVal any
	func() {
		defer func() {
			panickedVal = recover()
		}()
		mw.ServeHTTP(rec, req)
	}()

	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected re-panic wrapping http.ErrAbortHandler, got: %v", panickedVal)
	}
	if strings.Contains(logBuf.String(), "panic recovered in http handler") {
		t.Errorf("expected no recovery log for wrapped http.ErrAbortHandler, got: %s", logBuf.String())
	}
}

func TestNormalizeRequestTimeout(t *testing.T) {
	tests := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{name: "zero uses default", in: 0, want: config.DefaultRequestTimeout},
		{name: "negative uses default", in: -time.Second, want: config.DefaultRequestTimeout},
		{name: "sub-minimum unchanged", in: 500 * time.Millisecond, want: 500 * time.Millisecond},
		{name: "minimum unchanged", in: config.MinRequestTimeout, want: config.MinRequestTimeout},
		{name: "in-range unchanged", in: 30 * time.Second, want: 30 * time.Second},
		{name: "maximum unchanged", in: config.MaxRequestTimeout, want: config.MaxRequestTimeout},
		{name: "over-maximum clamps", in: 61 * time.Second, want: config.MaxRequestTimeout},
		{name: "huge clamps", in: 24 * time.Hour, want: config.MaxRequestTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeRequestTimeout(tt.in); got != tt.want {
				t.Fatalf("normalizeRequestTimeout(%v) = %v; want %v", tt.in, got, tt.want)
			}
		})
	}
}

// timeoutRelease gates a timeout-test worker on a test-owned channel,
// independent of ctx cancellation, so the worker cannot race
// http.TimeoutHandler's select. Release is idempotent and also
// fires on test cleanup so a failed assertion strands nothing.
func timeoutRelease(t *testing.T) (chan struct{}, func()) {
	t.Helper()
	release := make(chan struct{})
	var once sync.Once
	releaseFn := func() {
		once.Do(func() { close(release) })
	}
	t.Cleanup(releaseFn)
	return release, releaseFn
}

func TestRequestTimeout_ExpiresBlockingHandler(t *testing.T) {
	release, releaseFn := timeoutRelease(t)
	exited := make(chan struct{})
	hasDeadline := make(chan bool, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		_, ok := r.Context().Deadline()
		hasDeadline <- ok
		<-release
	})
	mw := RequestTimeout(50 * time.Millisecond)(handler)

	req := httptest.NewRequest(http.MethodGet, "/slow", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d; want 503", rec.Code)
	}
	wantBody := `{"code":"INTERNAL_ERROR","message":"request timed out"}`
	if rec.Body.String() != wantBody {
		t.Fatalf("body = %q; want %q", rec.Body.String(), wantBody)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q; want application/json", got)
	}
	if !<-hasDeadline {
		t.Fatal("request context has no deadline")
	}
	releaseFn()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking handler did not exit after timeout")
	}
}

func TestRequestTimeout_FastHandlerPassthrough(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	})
	mw := RequestTimeout(5 * time.Second)(handler)

	req := httptest.NewRequest(http.MethodGet, "/fast", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("code = %d; want 201", rec.Code)
	}
	if got := rec.Header().Get("X-Test"); got != "yes" {
		t.Fatalf("X-Test = %q; want yes", got)
	}
	if rec.Body.String() != "ok" {
		t.Fatalf("body = %q; want ok", rec.Body.String())
	}
}

func TestRequestTimeout_PreservesExplicitContentType(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		contentTyp string
		body       string
	}{
		{
			name:       "explicit html 200",
			status:     http.StatusOK,
			contentTyp: "text/html; charset=utf-8",
			body:       "<p>ok</p>",
		},
		{
			name:       "explicit javascript 201",
			status:     http.StatusCreated,
			contentTyp: "text/javascript; charset=utf-8",
			body:       "ok()",
		},
		{
			name:       "explicit type on inner 503 kept",
			status:     http.StatusServiceUnavailable,
			contentTyp: "text/plain; charset=utf-8",
			body:       "busy",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if tt.contentTyp != "" {
						w.Header().Set(
							"Content-Type", tt.contentTyp)
					}
					w.WriteHeader(tt.status)
					_, _ = w.Write([]byte(tt.body))
				})
			mw := RequestTimeout(5 * time.Second)(handler)

			req := httptest.NewRequest(
				http.MethodGet, "/fast", nil)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != tt.status {
				t.Fatalf("code = %d; want %d",
					rec.Code, tt.status)
			}
			wantCT := tt.contentTyp
			if got := rec.Result().Header.Get(
				"Content-Type"); got != wantCT {
				t.Fatalf("Content-Type = %q; want %q",
					got, wantCT)
			}
			if rec.Body.String() != tt.body {
				t.Fatalf("body = %q; want %q",
					rec.Body.String(), tt.body)
			}
		})
	}
}

// A recorder cannot exhibit server sniffing (it only sniffs when
// Write precedes WriteHeader), so the type-less case runs over a
// real connection: http.Server sniffs "ok" as text/plain only if
// the wrapper left Content-Type unset for a non-503 status.
func TestRequestTimeout_TypeLess201KeepsSniffedType(t *testing.T) {
	handler := http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok"))
		})
	srv := httptest.NewServer(
		RequestTimeout(5 * time.Second)(handler))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("code = %d; want 201", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got !=
		"text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q; want sniffed text/plain", got)
	}
}

// Real-connection test through SecurityHeaders -> RequestTimeout:
// a stalled partial body must not retain the worker or delay the
// 503 past the configured deadline. The handler mirrors the shared
// decoder shape (MaxBytesReader + Decode, handler/auth.go).
func TestRequestTimeout_StalledBodyTimesOut(t *testing.T) {
	cfg := config.DefaultConfig()
	logger := slog.New(
		slog.NewTextHandler(&bytes.Buffer{}, nil))
	exited := make(chan struct{})
	decodeHandler := http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			defer close(exited)
			var v map[string]any
			dec := json.NewDecoder(http.MaxBytesReader(
				w, r.Body, 1<<20))
			if err := dec.Decode(&v); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
	chain := SecurityHeaders(&cfg)(
		RequestTimeout(250 * time.Millisecond)(
			Recovery(logger)(decodeHandler)))
	srv := httptest.NewServer(chain)
	defer srv.Close()

	conn, err := net.Dial(
		"tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	_, err = io.WriteString(conn,
		"POST /auth/signup HTTP/1.1\r\n"+
			"Host: example.com\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: 1024\r\n\r\n"+
			`{"email":"a@example.com"`)
	if err != nil {
		t.Fatalf("write partial body: %v", err)
	}
	if err := conn.SetReadDeadline(
		time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	resp, err := http.ReadResponse(
		bufio.NewReader(conn),
		&http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("code = %d; want 503; body %s",
			resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got !=
		"application/json" {
		t.Fatalf("Content-Type = %q; want application/json", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got !=
		"nosniff" {
		t.Fatalf("X-Content-Type-Options = %q; want nosniff", got)
	}
	// At simultaneous read/ctx deadlines stdlib may take either
	// 503 branch (envelope on DeadlineExceeded, empty on parent
	// cancel); the contract here is 503 + JSON CT, promptly.
	wantBody := `{"code":"INTERNAL_ERROR","message":"request timed out"}`
	if string(body) != "" && string(body) != wantBody {
		t.Fatalf("body = %q; want empty or %q", body, wantBody)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("503 arrived after %v; want within bounded "+
			"window of the 250ms deadline", elapsed)
	}
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("worker blocked on stalled body past deadline")
	}
}

// Fast complete-body requests through the full Handler chain must
// keep working after the read-deadline change, including reuse of
// the same keep-alive connection.
func TestHandlerChain_FastCompleteBodyKeepAliveReuse(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RequestTimeout = 2 * time.Second
	h := New(cfg, &mockAuthService{})
	srv := httptest.NewServer(h)
	defer srv.Close()
	client := srv.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	client.Jar = jar
	csrfResp, err := client.Get(srv.URL + "/auth/csrf")
	if err != nil {
		t.Fatalf("get csrf: %v", err)
	}
	csrfBody, err := io.ReadAll(csrfResp.Body)
	_ = csrfResp.Body.Close()
	if err != nil {
		t.Fatalf("read csrf body: %v", err)
	}
	var csrfParsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(csrfBody, &csrfParsed); err != nil {
		t.Fatalf("decode csrf: %v", err)
	}
	if csrfParsed.CSRFToken == "" {
		t.Fatalf("empty csrf token in %s", csrfBody)
	}

	doSignup := func(email string, reused *atomic.Bool) {
		t.Helper()
		payload := fmt.Sprintf(
			`{"email":%q,"password":"validpassword123"}`,
			email)
		req, err := http.NewRequest(http.MethodPost,
			srv.URL+"/auth/signup", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.CSRFHeaderName, csrfParsed.CSRFToken)
		if reused != nil {
			trace := &httptrace.ClientTrace{
				GotConn: func(
					info httptrace.GotConnInfo) {
					reused.Store(info.Reused)
				},
			}
			req = req.WithContext(httptrace.
				WithClientTrace(req.Context(), trace))
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("post signup: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("code = %d; want 200; body %s",
				resp.StatusCode, body)
		}
	}

	doSignup("first@example.com", nil)
	var reused atomic.Bool
	doSignup("second@example.com", &reused)
	if !reused.Load() {
		t.Fatal("second request did not reuse keep-alive conn")
	}
}

func TestRequestTimeoutRecovery_PreCommitPanic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	mw := RequestTimeout(5 * time.Second)(Recovery(logger)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("boom")
		})))

	req := httptest.NewRequest(http.MethodGet, "/panic", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d; want 500", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Code != autherr.CodeInternalError || resp.Message != "internal server error" {
		t.Fatalf("body = %+v; want INTERNAL_ERROR internal server error", resp)
	}
}

// TestRequestTimeoutRecovery_CommittedPanic pins the probe result: a
// committed-response panic re-panics ErrAbortHandler in Recovery, and
// http.TimeoutHandler forwards it to the calling goroutine. Under a real
// http.Server that goroutine's ErrAbortHandler handling aborts the
// connection; a direct ServeHTTP caller observes the panic.
func TestRequestTimeoutRecovery_CommittedPanic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	mw := RequestTimeout(5 * time.Second)(Recovery(logger)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			panic("panic after commit")
		})))

	req := httptest.NewRequest(http.MethodGet, "/committed", nil)
	rec := httptest.NewRecorder()
	var panickedVal any
	func() {
		defer func() { panickedVal = recover() }()
		mw.ServeHTTP(rec, req)
	}()
	if err, ok := panickedVal.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("panic = %v; want ErrAbortHandler", panickedVal)
	}
}

func TestRequestTimeout_TimeoutThenPanic(t *testing.T) {
	release, releaseFn := timeoutRelease(t)
	exited := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		<-release
		panic("panic after timeout")
	})
	mw := RequestTimeout(50 * time.Millisecond)(handler)

	req := httptest.NewRequest(http.MethodGet, "/slow-panic", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d; want 503", rec.Code)
	}
	releaseFn()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking handler did not exit after timeout")
	}
}

func TestHandlerChain_UnknownPath404WithSecurityHeaders(t *testing.T) {
	h := New(config.DefaultConfig(), &mockAuthService{})
	if h.logger == nil {
		t.Fatal("logger = nil; want slog.Default() resolved in New")
	}
	rec := executeRequest(t, h, http.MethodGet, "/no-such-path", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d; want 404", rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q; want nosniff", got)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Code == "" {
		t.Fatalf("404 body = %+v; want error envelope code", resp)
	}
}

func TestHandlerChain_LoggerResolution(t *testing.T) {
	custom := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	h := New(config.DefaultConfig(), &mockAuthService{}, WithLogger(custom))
	if h.logger != custom {
		t.Fatal("logger = custom not retained")
	}
	h = New(config.DefaultConfig(), &mockAuthService{}, WithLogger(nil))
	if h.logger != slog.Default() {
		t.Fatal("WithLogger(nil) did not resolve to slog.Default()")
	}
}

func TestHandlerChain_PanickingSignupRecovers500(t *testing.T) {
	const secret = "signup-panic-secret-token"
	mockSvc := &mockAuthService{
		signupFn: func(ctx context.Context, req auth.SignupRequest) (*db.UserView, error) {
			panic(secret)
		},
	}
	h := New(config.DefaultConfig(), mockSvc)
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup",
		auth.SignupRequest{
			Email:    "panic@example.com",
			Password: "validpassword123",
		})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d; want 500", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Code != autherr.CodeInternalError ||
		resp.Message != "internal server error" {
		t.Fatalf("body = %+v; want INTERNAL_ERROR internal server error", resp)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("panic value leaked into body: %s", rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q; want nosniff", got)
	}
}

func TestHandlerChain_Timeout503WithSecurityHeaders(t *testing.T) {
	release, releaseFn := timeoutRelease(t)
	cfg := config.DefaultConfig()
	cfg.RequestTimeout = 50 * time.Millisecond
	exited := make(chan struct{})
	mockSvc := &mockAuthService{
		signupFn: func(ctx context.Context, req auth.SignupRequest) (*db.UserView, error) {
			defer close(exited)
			<-release
			return nil, ctx.Err()
		},
	}
	h := New(cfg, mockSvc)
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup",
		auth.SignupRequest{
			Email:    "slow@example.com",
			Password: "validpassword123",
		})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d; want 503", rec.Code)
	}
	wantBody := `{"code":"INTERNAL_ERROR","message":"request timed out"}`
	if rec.Body.String() != wantBody {
		t.Fatalf("body = %q; want %q", rec.Body.String(), wantBody)
	}
	wantHeaders := map[string]string{
		"Content-Type":           "application/json",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        cfg.SecurityHeaders.FrameOptions,
		"Referrer-Policy":        cfg.SecurityHeaders.ReferrerPolicy,
		"Content-Security-Policy": cfg.SecurityHeaders.
			ContentSecurityPolicy,
	}
	for name, want := range wantHeaders {
		if got := rec.Header().Get(name); got != want {
			t.Fatalf("%s = %q; want %q", name, got, want)
		}
	}
	releaseFn()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking signup did not exit after timeout")
	}
}

func TestRequireAuth_PreservesTypedCookieError(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{}

	mw := RequireAuth(mockSvc, &cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	// Cookie is present but invalid hex
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: "invalid-token-not-hex",
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	if resp.Code != autherr.CodeSessionInvalid {
		t.Fatalf("expected CodeSessionInvalid, got %s", resp.Code)
	}
}

func TestRequireAuth_ContextSecretRedacted(t *testing.T) {
	cfg := config.DefaultConfig()
	secretToken := validTestToken
	expectedUserID := uuid.New()
	expectedSession := &session.Session{
		ID:     uuid.New(),
		UserID: expectedUserID,
		Type:   db.SessionTypeCookie,
	}

	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return expectedSession, nil
		},
	}

	var dumpedContext string
	mw := RequireAuth(mockSvc, &cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dumpedContext = fmt.Sprintf("%+v", r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: secretToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if strings.Contains(dumpedContext, secretToken) {
		t.Fatalf("raw secret token leaked in context dump: %s", dumpedContext)
	}
	if !strings.Contains(dumpedContext, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in context dump, got: %s", dumpedContext)
	}
}

func TestRequireAuth_DatabaseError(t *testing.T) {
	cfg := config.DefaultConfig()
	mockSvc := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return nil, autherr.New(autherr.CodeInternalError, "database connection lost", nil)
		},
	}

	mw := RequireAuth(mockSvc, &cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.SessionCookieName,
		Value: validTestToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on db error, got %d", rec.Code)
	}
}

type stubSessionGetter struct {
	fn func(ctx context.Context, rawID string) (*session.Session, error)
}

var _ SessionGetter = (*stubSessionGetter)(nil)

func (s *stubSessionGetter) GetSession(ctx context.Context, rawID string) (*session.Session, error) {
	return s.fn(ctx, rawID)
}

func TestRequireAuth_NarrowSessionGetter_AndTypedNil(t *testing.T) {
	t.Run("accepts 1-method SessionGetter", func(t *testing.T) {
		cfg := config.DefaultConfig()
		userID := uuid.New()
		getter := &stubSessionGetter{
			fn: func(ctx context.Context, rawID string) (*session.Session, error) {
				return &session.Session{UserID: userID, Type: db.SessionTypeCookie}, nil
			},
		}
		var gotUserID uuid.UUID
		mw := RequireAuth(getter, &cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := UserIDFromContext(r.Context())
			if !ok {
				t.Fatal("expected user ID in context")
			}
			gotUserID = u
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cfg.SessionCookieName, Value: validTestToken})
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || gotUserID != userID {
			t.Fatalf("status=%d user=%v; want 200 %v", rec.Code, gotUserID, userID)
		}
	})

	t.Run("typed-nil SessionGetter fails closed without panic", func(t *testing.T) {
		cfg := config.DefaultConfig()
		var typedNil *stubSessionGetter
		mw := RequireAuth(typedNil, &cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("next handler should not be called")
		}))

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cfg.SessionCookieName, Value: validTestToken})
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d; want 500", rec.Code)
		}
	})
}
