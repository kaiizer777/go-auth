package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

func setupSessionTestStore(t *testing.T) *memstore.Store {
	t.Helper()
	return memstore.New()
}

func mustNewSessionService(t *testing.T, store db.Store, cfg *config.Config) session.Service {
	t.Helper()
	svc, err := session.NewServiceWithStore(store, cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	return svc
}

func testSessionConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Session.IdleTimeout = 30 * time.Minute
	cfg.Session.AbsoluteMaxAge = 24 * time.Hour
	return &cfg
}

func seedSessionTestUser(t *testing.T, store db.Store, userID uuid.UUID) {
	t.Helper()
	if err := store.Users().Create(context.Background(), &db.User{
		ID:                userID,
		Email:             userID.String() + "@seed.example",
		PasswordHash:      "hash",
		CredentialVersion: 0,
	}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}
}

func TestSessionHandler_GetCurrentSession(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess, rawID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "test-ua")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	ctx := context.WithValue(req.Context(), contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.GetCurrentSession(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var res struct {
		Session struct {
			SessionID   string `json:"session_id"`
			SessionType string `json:"session_type"`
		} `json:"session"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("failed to parse JSON response: %v", err)
	}

	if res.Session.SessionID != sess.IDHash {
		t.Errorf("expected session_id to be IDHash %q, got %q", sess.IDHash, res.Session.SessionID)
	}
	if len(res.Session.SessionID) != 64 {
		t.Errorf("expected 64-char SHA-256 hex session_id, got %d chars", len(res.Session.SessionID))
	}
	if res.Session.SessionType != "cookie" {
		t.Errorf("expected session_type 'cookie', got %q", res.Session.SessionType)
	}
}

func TestSessionHandler_GetCurrentSession_MissingContext(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	rec := httptest.NewRecorder()
	h.GetCurrentSession(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestSessionHandler_Logout(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess, rawID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "test-ua")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/auth/session", nil)
	ctx := context.WithValue(req.Context(), contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.Logout(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	// Verify server-side invalidation
	_, err = sessSvc.GetSession(context.Background(), rawID)
	if err == nil {
		t.Fatal("expected session to be invalidated from database")
	}

	// Verify cookie clearing
	cookies := rec.Result().Cookies()
	var clearedCookie, clearedCSRFCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.Session.CookieName {
			clearedCookie = c
		}
		if c.Name == cfg.CSRF.CookieName {
			clearedCSRFCookie = c
		}
	}
	if clearedCookie == nil {
		t.Fatalf("expected cookie %q in response", cfg.Session.CookieName)
	}
	if clearedCookie.MaxAge != -1 {
		t.Errorf("expected cookie MaxAge -1, got %d", clearedCookie.MaxAge)
	}
	if clearedCSRFCookie == nil {
		t.Fatalf("expected CSRF cookie %q in response", cfg.CSRF.CookieName)
	}
	if clearedCSRFCookie.MaxAge != -1 {
		t.Errorf("expected CSRF cookie MaxAge -1, got %d", clearedCSRFCookie.MaxAge)
	}
}

func TestSessionHandler_Logout_NoContext(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	h := NewSessionHandler(mustNewSessionService(t, store, cfg), cfg)

	rec := httptest.NewRecorder()
	h.Logout(rec, httptest.NewRequest(http.MethodDelete, "/auth/session", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	cleared := map[string]bool{}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge == -1 {
			cleared[c.Name] = true
		}
	}
	if !cleared[cfg.Session.CookieName] || !cleared[cfg.CSRF.CookieName] {
		t.Fatalf("expected session and CSRF cookies cleared, got %v", rec.Result().Cookies())
	}
}

func TestSessionHandler_Logout_NilService(t *testing.T) {
	cfg := testSessionConfig()
	h := NewSessionHandler(nil, cfg)

	rec := httptest.NewRecorder()
	h.Logout(rec, httptest.NewRequest(http.MethodDelete, "/auth/session", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), string(autherr.CodeInvalidConfig)) {
		t.Fatalf("body = %q; want code %s", rec.Body.String(), autherr.CodeInvalidConfig)
	}
}

func TestSessionHandler_InvalidateAllSessions_NilService(t *testing.T) {
	cfg := testSessionConfig()
	h := NewSessionHandler(nil, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/auth/sessions", nil)
	req = req.WithContext(context.WithValue(req.Context(), contextKeyUserID, uuid.New()))
	rec := httptest.NewRecorder()
	h.InvalidateAllSessions(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), string(autherr.CodeInvalidConfig)) {
		t.Fatalf("body = %q; want code %s", rec.Body.String(), autherr.CodeInvalidConfig)
	}
}

func TestSessionHandler_ListSessions(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess1, rawID1, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "device-1")
	if err != nil {
		t.Fatalf("failed to create sess1: %v", err)
	}
	sess2, _, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.2", "device-2")
	if err != nil {
		t.Fatalf("failed to create sess2: %v", err)
	}

	// Create an expired session that should be excluded
	expiredSess := db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            "expired_hash_12345678901234567890123456789012345678901234567890123456",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC().Add(-2 * time.Hour),
		AbsoluteExpiresAt: time.Now().UTC().Add(-1 * time.Hour),
		CreatedAt:         time.Now().UTC().Add(-3 * time.Hour),
	}
	_ = store.Sessions().Create(context.Background(), &expiredSess)

	req := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
	ctx := context.WithValue(req.Context(), contextKeySession, sess1)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID1)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.ListSessions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var res struct {
		Sessions []struct {
			SessionID   string `json:"session_id"`
			SessionType string `json:"session_type"`
			IsCurrent   bool   `json:"is_current"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("failed to parse JSON response: %v", err)
	}

	if len(res.Sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(res.Sessions))
	}

	var foundCurrent, foundOther bool
	for _, s := range res.Sessions {
		switch s.SessionID {
		case sess1.IDHash:
			if !s.IsCurrent {
				t.Errorf("expected sess1 to have is_current=true")
			}
			foundCurrent = true
		case sess2.IDHash:
			if s.IsCurrent {
				t.Errorf("expected sess2 to have is_current=false")
			}
			foundOther = true
		}
	}

	if !foundCurrent || !foundOther {
		t.Errorf("expected to find both sess1 and sess2 in output")
	}

	if _, err := store.Sessions().GetByID(context.Background(), expiredSess.ID); err == nil {
		t.Errorf("expected expired session to be purged from database")
	}
}

func TestSessionHandler_ListSessions_MissingContext(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	req := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
	rec := httptest.NewRecorder()
	h.ListSessions(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on ListSessions without user context, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestSessionHandler_InvalidateAllSessions(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	_, rawID1, _ := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "device-1")
	_, rawID2, _ := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.2", "device-2")

	req := httptest.NewRequest(http.MethodDelete, "/auth/sessions", nil)
	ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.InvalidateAllSessions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	// Verify both sessions invalidated
	if _, err := sessSvc.GetSession(context.Background(), rawID1); err == nil {
		t.Errorf("expected rawID1 to be invalidated")
	}
	if _, err := sessSvc.GetSession(context.Background(), rawID2); err == nil {
		t.Errorf("expected rawID2 to be invalidated")
	}
}

func TestSessionHandler_InvalidateAllSessions_MissingContext(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/auth/sessions", nil)
	rec := httptest.NewRecorder()
	h.InvalidateAllSessions(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on InvalidateAllSessions without user context, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestSessionHandler_NewSessionHandler_NilConfigDefaults(t *testing.T) {
	store := setupSessionTestStore(t)
	sessSvc := mustNewSessionService(t, store, nil)
	h := NewSessionHandler(sessSvc, nil)

	if h.cfg == nil {
		t.Fatalf("expected default config to be set when cfg is nil")
	}
	if h.cfg.Session.IdleTimeout == 0 {
		t.Errorf("expected positive SessionIdleTimeout from default config")
	}
}

func TestNewHandler_NormalizesCookiePaths(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Session.CookiePath = "/auth/oauth"
	cfg.OAuth.StateCookiePath = "/sessions"
	h := New(cfg, nil)

	if h.cfg.Session.CookiePath != "/" {
		t.Errorf("SessionCookiePath = %q; want /", h.cfg.Session.CookiePath)
	}
	if h.cfg.OAuth.StateCookiePath != "/" {
		t.Errorf("StateCookiePath = %q; want /", h.cfg.OAuth.StateCookiePath)
	}
	if cfg.Session.CookiePath != "/auth/oauth" || cfg.OAuth.StateCookiePath != "/sessions" {
		t.Errorf("caller cfg mutated: session=%q state=%q", cfg.Session.CookiePath, cfg.OAuth.StateCookiePath)
	}

	cfg.Session.CookiePath = "/auth"
	cfg.OAuth.StateCookiePath = "/auth"
	h = New(cfg, nil)
	if h.cfg.Session.CookiePath != "/auth" || h.cfg.OAuth.StateCookiePath != "/auth" {
		t.Errorf("covering paths not preserved: session=%q state=%q", h.cfg.Session.CookiePath, h.cfg.OAuth.StateCookiePath)
	}
}

func TestSessionHandler_RotateSession(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess, rawID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "device-1")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
	ctx := context.WithValue(req.Context(), contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.RotateSession(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	// Old session must be invalid
	if _, err := sessSvc.GetSession(context.Background(), rawID); err == nil {
		t.Fatalf("expected old session to be invalidated after rotation")
	}

	// Cookie must be set with new session ID and dynamic MaxAge
	cookies := rec.Result().Cookies()
	var newCookie, newCSRFCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.Session.CookieName {
			newCookie = c
		}
		if c.Name == cfg.CSRF.CookieName {
			newCSRFCookie = c
		}
	}
	if newCookie == nil {
		t.Fatalf("expected new session cookie in response")
	}
	if newCookie.Value == rawID {
		t.Errorf("expected cookie value to differ from old rawID")
	}
	if newCookie.MaxAge <= 0 || newCookie.MaxAge > int(cfg.Session.AbsoluteMaxAge/time.Second) {
		t.Errorf("expected dynamic MaxAge matching absolute expiry, got %d", newCookie.MaxAge)
	}
	if newCSRFCookie == nil {
		t.Fatalf("expected fresh CSRF cookie in rotation response")
	}
	if len(newCSRFCookie.Value) != 64 {
		t.Errorf("expected 64-char CSRF token, got %q", newCSRFCookie.Value)
	}

	// Verify new session is valid
	if _, err := sessSvc.GetSession(context.Background(), newCookie.Value); err != nil {
		t.Fatalf("expected new session from cookie to be valid: %v", err)
	}
}

func TestSessionHandler_RotateSession_CookieNoTokenLeakOnHeaderOrQuery(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess, rawID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "device-cookie")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// Attacker tries to coerce raw token exposure via ?type=bearer and X-Auth-Type: bearer
	req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate?type=bearer", nil)
	req.Header.Set("X-Auth-Type", "bearer")
	ctx := context.WithValue(req.Context(), contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.RotateSession(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	var respBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &respBody); err != nil {
		t.Fatalf("failed to decode json body: %v", err)
	}

	// Must NOT contain "token"
	if _, hasToken := respBody["token"]; hasToken {
		t.Fatalf("security violation: raw session token was leaked in JSON response body for cookie session: %v", respBody)
	}

	if respBody["message"] != "Session rotated successfully" {
		t.Errorf("expected 'Session rotated successfully', got %v", respBody["message"])
	}

	// Must set HttpOnly cookie
	cookies := rec.Result().Cookies()
	var newCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.Session.CookieName {
			newCookie = c
			break
		}
	}
	if newCookie == nil {
		t.Fatalf("expected new session cookie to be set")
	}
}

func TestSessionHandler_RotateSession_BearerReturnsToken(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	h := NewSessionHandler(sessSvc, cfg)

	userID := uuid.New()
	seedSessionTestUser(t, store, userID)
	sess, rawID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.1", "device-bearer")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
	ctx := context.WithValue(req.Context(), contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeyRawID, rawID)
	ctx = context.WithValue(ctx, contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.RotateSession(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var respBody struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &respBody); err != nil {
		t.Fatalf("failed to decode json body: %v", err)
	}

	if respBody.Token == "" {
		t.Fatalf("expected bearer rotation to return new raw token in JSON body")
	}
	if respBody.Token == rawID {
		t.Fatalf("expected new token to differ from old raw token")
	}
}

func TestRotateSession_NilSessionService_ReturnsInternalError(t *testing.T) {
	h := NewSessionHandler(nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
	ctx := context.WithValue(req.Context(), contextKeyRawID, "0123456789abcdef0123456789abcdef")
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.RotateSession(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error on nil sessionSvc, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestSessionHandler_ListSessions_NilSessionService_ReturnsInternalError(t *testing.T) {
	h := NewSessionHandler(nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
	ctx := context.WithValue(req.Context(), contextKeyUserID, uuid.New())
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.ListSessions(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error on nil sessionSvc, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestNewSessionHandler_HonorsTrustedProxyHeader(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"auto prefers X-Forwarded-For", "", "198.51.100.2"},
		{"X-Forwarded-For", "X-Forwarded-For", "198.51.100.2"},
		{"Forwarded", "Forwarded", "192.0.2.60"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.TrustedProxies = []string{"203.0.113.9"}
			cfg.TrustedProxyHeader = tt.header
			h := NewSessionHandler(nil, &cfg)

			req := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
			req.RemoteAddr = "203.0.113.9:12345"
			req.Header.Set("X-Forwarded-For", "198.51.100.2")
			req.Header.Set("Forwarded", "for=192.0.2.60")

			if got := h.clientIP(req); got != tt.want {
				t.Fatalf("resolved IP = %q, want %q", got, tt.want)
			}
		})
	}
}

func sessionCookieValue(rec *httptest.ResponseRecorder, cfg *config.Config) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.Session.CookieName {
			return c.Value
		}
	}
	return ""
}

func hasClearedSessionCookie(rec *httptest.ResponseRecorder, cfg *config.Config) bool {
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge == -1 &&
			(c.Name == cfg.Session.CookieName || c.Name == cfg.CSRF.CookieName) {
			return true
		}
	}
	return false
}

func doRotate(
	h *SessionHandler, cfg *config.Config,
	rawID string, userID uuid.UUID, remoteAddr string,
) (*httptest.ResponseRecorder, string) {
	req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
	req.RemoteAddr = remoteAddr
	ctx := context.WithValue(req.Context(), contextKeyRawID, rawID)
	if userID != uuid.Nil {
		ctx = context.WithValue(ctx, contextKeyUserID, userID)
	}
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	h.RotateSession(rec, req)
	return rec, sessionCookieValue(rec, cfg)
}

func seedCookieSession(
	t *testing.T, store db.Store,
	sessSvc session.Service, userID uuid.UUID,
) string {
	t.Helper()
	seedSessionTestUser(t, store, userID)
	_, rawID, err := sessSvc.CreateSession(
		context.Background(), userID, 0,
		db.SessionTypeCookie, "127.0.0.1", "ua",
	)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return rawID
}

func assertRateLimited(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeRateLimitExceeded {
		t.Fatalf("code = %s; want RATE_LIMIT_EXCEEDED", code)
	}
}

func TestSessionHandler_RotateSession_RateLimit(t *testing.T) {
	const addrA = "198.51.100.9:1234"
	const addrB = "203.0.113.9:1234"

	t.Run("user tier blocks rotate", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		userLim := ratelimit.NewLimiter(time.Minute, 2)
		h := NewSessionHandler(sessSvc, cfg, WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: userLim}))
		uid := uuid.New()
		cur := seedCookieSession(t, store, sessSvc, uid)

		for i := 1; i <= 2; i++ {
			rec, next := doRotate(h, cfg, cur, uid, addrA)
			if rec.Code != http.StatusOK {
				t.Fatalf("rotate %d: expected 200, got %d", i, rec.Code)
			}
			cur = next
		}
		rec, next := doRotate(h, cfg, cur, uid, addrA)
		assertRateLimited(t, rec)
		if next != "" {
			t.Fatal("blocked rotate must not set a session cookie")
		}
		if _, err := sessSvc.GetSession(context.Background(), cur); err != nil {
			t.Fatalf("old session must stay valid after blocked rotate: %v", err)
		}
	})

	t.Run("IP tier blocks across users", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		ipLim := ratelimit.NewLimiter(time.Minute, 2)
		h := NewSessionHandler(sessSvc, cfg, WithSessionHandlerRateLimiters(ratelimit.RateLimiters{SessionIP: ipLim}))

		uidA, uidB := uuid.New(), uuid.New()
		curA := seedCookieSession(t, store, sessSvc, uidA)
		rawB := seedCookieSession(t, store, sessSvc, uidB)
		for i := 1; i <= 2; i++ {
			rec, next := doRotate(h, cfg, curA, uidA, addrA)
			if rec.Code != http.StatusOK {
				t.Fatalf("rotate A %d: expected 200, got %d", i, rec.Code)
			}
			curA = next
		}
		rec, next := doRotate(h, cfg, rawB, uidB, addrA)
		assertRateLimited(t, rec)
		if next != "" {
			t.Fatal("blocked rotate must not set a session cookie")
		}
		if _, err := sessSvc.GetSession(context.Background(), rawB); err != nil {
			t.Fatalf("session B must stay valid after IP block: %v", err)
		}
		rec, _ = doRotate(h, cfg, rawB, uidB, addrB)
		if rec.Code != http.StatusOK {
			t.Fatalf("different IP: expected 200, got %d", rec.Code)
		}
	})

	t.Run("nil limiters stay unthrottled", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		h := NewSessionHandler(sessSvc, cfg)
		uid := uuid.New()
		cur := seedCookieSession(t, store, sessSvc, uid)
		for i := 0; i < 5; i++ {
			rec, next := doRotate(h, cfg, cur, uid, addrA)
			if rec.Code != http.StatusOK {
				t.Fatalf("rotate %d: expected 200, got %d", i, rec.Code)
			}
			cur = next
		}
	})

	t.Run("typed-nil limiters stay unthrottled", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		var typedNil *ratelimit.Limiter
		h := NewSessionHandler(sessSvc, cfg,
			WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: typedNil, SessionIP: typedNil}),
		)
		uid := uuid.New()
		cur := seedCookieSession(t, store, sessSvc, uid)
		for i := 0; i < 3; i++ {
			rec, next := doRotate(h, cfg, cur, uid, addrA)
			if rec.Code != http.StatusOK {
				t.Fatalf("rotate %d: expected 200, got %d", i, rec.Code)
			}
			cur = next
		}
	})

	t.Run("guards run before limiter", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		h := NewSessionHandler(sessSvc, cfg,
			WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: ratelimit.NewLimiter(time.Minute, 1), SessionIP: ratelimit.NewLimiter(time.Minute, 1)}),
		)
		uid := uuid.New()
		cur := seedCookieSession(t, store, sessSvc, uid)
		if rec, _ := doRotate(h, cfg, cur, uid, addrA); rec.Code != http.StatusOK {
			t.Fatalf("first rotate: expected 200, got %d", rec.Code)
		}
		// Exhausted buckets: empty rawID guard still wins (401, not 429).
		req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
		req.RemoteAddr = addrA
		ctx := context.WithValue(req.Context(), contextKeyUserID, uid)
		rec := httptest.NewRecorder()
		h.RotateSession(rec, req.WithContext(ctx))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty rawID + exhausted: expected 401, got %d", rec.Code)
		}
		// Nil service guard still wins (500, not 429).
		ipLim := ratelimit.NewLimiter(time.Minute, 1)
		userLim := ratelimit.NewLimiter(time.Minute, 1)
		_ = ipLim.Allow("session_rotate_ip:192.0.2.1")
		_ = userLim.Allow("session_rotate_user:" + uid.String())
		nilH := NewSessionHandler(nil, cfg,
			WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: userLim, SessionIP: ipLim}),
		)
		req2 := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
		ctx2 := context.WithValue(req2.Context(), contextKeyRawID, "raw-value")
		ctx2 = context.WithValue(ctx2, contextKeyUserID, uid)
		rec2 := httptest.NewRecorder()
		nilH.RotateSession(rec2, req2.WithContext(ctx2))
		if rec2.Code != http.StatusInternalServerError {
			t.Fatalf("nil svc + exhausted: expected 500, got %d", rec2.Code)
		}
	})

	t.Run("nil uid skips user tier but IP tier applies", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		uid := uuid.New()
		raw := seedCookieSession(t, store, sessSvc, uid)

		userOnly := NewSessionHandler(sessSvc, cfg,
			WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: ratelimit.NewLimiter(time.Minute, 1)}),
		)
		cur := raw
		for i := 0; i < 3; i++ {
			rec, next := doRotate(userOnly, cfg, cur, uuid.Nil, addrA)
			if rec.Code != http.StatusOK {
				t.Fatalf("nil-uid rotate %d: expected 200, got %d", i, rec.Code)
			}
			cur = next
		}

		ipOnly := NewSessionHandler(sessSvc, cfg,
			WithSessionHandlerRateLimiters(ratelimit.RateLimiters{SessionIP: ratelimit.NewLimiter(time.Minute, 1)}),
		)
		rec, next := doRotate(ipOnly, cfg, cur, uuid.Nil, addrA)
		if rec.Code != http.StatusOK {
			t.Fatalf("nil-uid IP first: expected 200, got %d", rec.Code)
		}
		rec, _ = doRotate(ipOnly, cfg, next, uuid.Nil, addrA)
		assertRateLimited(t, rec)
	})
}

func TestSessionHandler_InvalidateAndLogout_RateLimit(t *testing.T) {
	const addr = "198.51.100.9:1234"

	t.Run("invalidate user tier blocks, cookies kept", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		userLim := ratelimit.NewLimiter(time.Minute, 1)
		uid := uuid.New()
		raw := seedCookieSession(t, store, sessSvc, uid)
		_ = userLim.Allow("session_invalidate_user:" + uid.String())
		h := NewSessionHandler(sessSvc, cfg, WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: userLim}))

		req := httptest.NewRequest(http.MethodDelete, "/auth/sessions", nil)
		req.RemoteAddr = addr
		ctx := context.WithValue(req.Context(), contextKeyUserID, uid)
		rec := httptest.NewRecorder()
		h.InvalidateAllSessions(rec, req.WithContext(ctx))
		assertRateLimited(t, rec)
		if hasClearedSessionCookie(rec, cfg) {
			t.Fatal("throttled invalidate must not clear cookies")
		}
		if _, err := sessSvc.GetSession(context.Background(), raw); err != nil {
			t.Fatalf("session must stay valid after blocked invalidate: %v", err)
		}
	})

	t.Run("logout IP tier blocks, cookies kept", func(t *testing.T) {
		store := setupSessionTestStore(t)
		cfg := testSessionConfig()
		sessSvc := mustNewSessionService(t, store, cfg)
		ipLim := ratelimit.NewLimiter(time.Minute, 1)
		uid := uuid.New()
		raw := seedCookieSession(t, store, sessSvc, uid)
		_ = ipLim.Allow("session_logout_ip:198.51.100.9")
		h := NewSessionHandler(sessSvc, cfg, WithSessionHandlerRateLimiters(ratelimit.RateLimiters{SessionIP: ipLim}))

		req := httptest.NewRequest(http.MethodDelete, "/auth/session", nil)
		req.RemoteAddr = addr
		ctx := context.WithValue(req.Context(), contextKeyRawID, raw)
		ctx = context.WithValue(ctx, contextKeyUserID, uid)
		rec := httptest.NewRecorder()
		h.Logout(rec, req.WithContext(ctx))
		assertRateLimited(t, rec)
		if hasClearedSessionCookie(rec, cfg) {
			t.Fatal("throttled logout must not clear cookies")
		}
		if _, err := sessSvc.GetSession(context.Background(), raw); err != nil {
			t.Fatalf("session must stay valid after blocked logout: %v", err)
		}
	})
}

func TestSessionHandler_ReadEndpoints_IPRateLimit(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	ipLim := ratelimit.NewLimiter(time.Minute, 1)
	h := NewSessionHandler(sessSvc, cfg, WithSessionHandlerRateLimiters(ratelimit.RateLimiters{SessionIP: ipLim}))

	uid := uuid.New()
	seedSessionTestUser(t, store, uid)
	sess, rawID, err := sessSvc.CreateSession(
		context.Background(), uid, 0,
		db.SessionTypeCookie, "127.0.0.1", "ua",
	)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	mkReq := func(method, path string) *http.Request {
		req := httptest.NewRequest(method, path, nil)
		ctx := context.WithValue(req.Context(), contextKeySession, sess)
		ctx = context.WithValue(ctx, contextKeyRawID, rawID)
		ctx = context.WithValue(ctx, contextKeyUserID, uid)
		return req.WithContext(ctx)
	}

	rec := httptest.NewRecorder()
	h.GetCurrentSession(rec, mkReq(http.MethodGet, "/auth/session"))
	if rec.Code != http.StatusOK {
		t.Fatalf("get session: expected 200, got %d", rec.Code)
	}
	// Get and List share the read IP bucket.
	rec = httptest.NewRecorder()
	h.ListSessions(rec, mkReq(http.MethodGet, "/auth/sessions"))
	assertRateLimited(t, rec)
}

type sessionMuxFixture struct {
	cfg     *config.Config
	handler http.Handler
	sessSvc session.Service
	rawID   string
	csrfTok string
}

func newSessionMuxFixture(
	t *testing.T, sessOpts []SessionOption, handlerOpts []Option,
) *sessionMuxFixture {
	t.Helper()
	store := setupSessionTestStore(t)
	cfg := testSessionConfig()
	sessSvc := mustNewSessionService(t, store, cfg)
	uid := uuid.New()
	rawID := seedCookieSession(t, store, sessSvc, uid)
	csrfTok, err := csrf.GenerateToken()
	if err != nil {
		t.Fatalf("csrf.GenerateToken: %v", err)
	}
	sessH := NewSessionHandler(sessSvc, cfg, sessOpts...)
	opts := []Option{
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(sessH),
	}
	opts = append(opts, handlerOpts...)
	return &sessionMuxFixture{
		cfg: cfg, handler: New(*cfg, nil, opts...),
		sessSvc: sessSvc, rawID: rawID, csrfTok: csrfTok,
	}
}

func (f *sessionMuxFixture) rotate(
	t *testing.T, path, sessID, csrfTok string,
) (*httptest.ResponseRecorder, string, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.AddCookie(&http.Cookie{Name: f.cfg.Session.CookieName, Value: sessID})
	req.AddCookie(&http.Cookie{Name: f.cfg.CSRF.CookieName, Value: csrfTok})
	req.Header.Set(f.cfg.CSRF.HeaderName, csrfTok)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	newCSRF := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == f.cfg.CSRF.CookieName {
			newCSRF = c.Value
		}
	}
	return rec, sessionCookieValue(rec, f.cfg), newCSRF
}

func TestSessionMux_RotateRateLimit(t *testing.T) {
	paths := []string{
		"/auth/session/rotate",
	}
	channels := []struct {
		name        string
		sessOpts    func() []SessionOption
		handlerOpts func() []Option
	}{
		{
			name: "session option",
			sessOpts: func() []SessionOption {
				return []SessionOption{
					WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: ratelimit.NewLimiter(time.Minute, 1), SessionIP: ratelimit.NewLimiter(time.Minute, 1)}),
				}
			},
		},
		{
			name: "handler option transfer",
			handlerOpts: func() []Option {
				return []Option{
					WithRateLimiters(ratelimit.RateLimiters{
						Session:   ratelimit.NewLimiter(time.Minute, 1),
						SessionIP: ratelimit.NewLimiter(time.Minute, 1),
					}),
				}
			},
		},
	}
	for _, ch := range channels {
		for _, path := range paths {
			t.Run(ch.name+" "+path, func(t *testing.T) {
				var sessOpts []SessionOption
				if ch.sessOpts != nil {
					sessOpts = ch.sessOpts()
				}
				var handlerOpts []Option
				if ch.handlerOpts != nil {
					handlerOpts = ch.handlerOpts()
				}
				f := newSessionMuxFixture(t, sessOpts, handlerOpts)
				rec, sid, tok := f.rotate(t, path, f.rawID, f.csrfTok)
				if rec.Code != http.StatusOK {
					t.Fatalf("first rotate: expected 200, got %d (%s)",
						rec.Code, rec.Body.String())
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", got)
				}
				if sid == "" || tok == "" {
					t.Fatal("first rotate must set fresh session+csrf cookies")
				}
				if _, err := f.sessSvc.GetSession(context.Background(), sid); err != nil {
					t.Fatalf("rotated session invalid: %v", err)
				}
				rec, sid2, _ := f.rotate(t, path, sid, tok)
				assertRateLimited(t, rec)
				if sid2 != "" {
					t.Fatal("blocked rotate must not set a session cookie")
				}
				if _, err := f.sessSvc.GetSession(context.Background(), sid); err != nil {
					t.Fatalf("session must stay valid after block: %v", err)
				}
			})
		}
	}

	t.Run("handler limiter overwrites ctor limiter", func(t *testing.T) {
		f := newSessionMuxFixture(t,
			[]SessionOption{
				WithSessionHandlerRateLimiters(ratelimit.RateLimiters{Session: ratelimit.NewLimiter(time.Minute, 1)}),
			},
			[]Option{
				WithRateLimiters(ratelimit.RateLimiters{Session: ratelimit.NewLimiter(time.Minute, 10)}),
			},
		)
		rec, sid, tok := f.rotate(t, "/auth/session/rotate", f.rawID, f.csrfTok)
		if rec.Code != http.StatusOK {
			t.Fatalf("first rotate: expected 200, got %d", rec.Code)
		}
		rec, _, _ = f.rotate(t, "/auth/session/rotate", sid, tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("second rotate under handler limiter: expected 200, got %d (%s)",
				rec.Code, rec.Body.String())
		}
	})
}

func TestNewSessionHandler_InvalidTrustedProxies_FallsBackToSocketPeer(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.TrustedProxies = []string{"not-a-cidr"}

	h := NewSessionHandler(nil, &cfg)
	req := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.2")

	if got := h.clientIP(req); got != "203.0.113.10" {
		t.Fatalf("expected socket peer fallback 203.0.113.10, got %q", got)
	}
}
