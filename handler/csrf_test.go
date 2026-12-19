package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/session"
)

// csrfPair fetches a valid CSRF cookie+token via GET /auth/csrf.
func csrfPair(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/csrf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/csrf: expected 200, got %d", rec.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode csrf token: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Value == body.CSRFToken {
			return c, body.CSRFToken
		}
	}
	t.Fatal("no CSRF cookie matching JSON token")
	return nil, ""
}

func decodeErrCode(t *testing.T, rec *httptest.ResponseRecorder) autherr.Code {
	t.Helper()
	var resp autherr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return resp.Code
}

func TestGetCSRFToken_IssuesMatchingPair(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	cookie, token := csrfPair(t, h)

	if len(token) != 64 {
		t.Fatalf("expected 64-char token, got %d", len(token))
	}
	if cookie.HttpOnly {
		t.Error("CSRF cookie must be readable by JS (HttpOnly=false)")
	}
	if cookie.Path != "/" {
		t.Errorf("expected Path /, got %q", cookie.Path)
	}
	if cookie.MaxAge <= 0 {
		t.Errorf("expected positive MaxAge, got %d", cookie.MaxAge)
	}
	if cookie.Expires.IsZero() {
		t.Error("expected Expires to be set")
	}
}

func TestGetCSRFToken_NoStore(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	_, token := csrfPair(t, h)

	for _, tc := range []struct {
		name  string
		setup func(r *http.Request)
	}{
		{"fresh issue", func(r *http.Request) {}},
		{"reuse valid cookie", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
			tc.setup(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("expected Cache-Control no-store, got %q", got)
			}
		})
	}
}

func TestGetCSRFToken_CookieNameCollisionRejected(t *testing.T) {
	// Validate rejects colliding names at startup; exercise the runtime
	// guard directly, bypassing construction-time validation.
	cfg := testConfig()
	cfg.CSRF.CookieName = cfg.Session.CookieName
	h := &Handler{cfg: cfg}
	sidVal := strings.Repeat("a", 64)
	req := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	req.AddCookie(&http.Cookie{Name: "sid", Value: sidVal})
	rec := httptest.NewRecorder()
	h.GetCSRFToken(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 collision reject, got %d", rec.Code)
	}
	// Prod masking collapses 500s to INTERNAL_ERROR; status is the contract.
	if code := decodeErrCode(t, rec); code != autherr.CodeInvalidConfig {
		t.Fatalf("expected INVALID_CONFIG, got %s", code)
	}
	if strings.Contains(rec.Body.String(), sidVal) {
		t.Fatal("response must not echo session credential")
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("colliding config must not set any cookie")
	}
}

func TestGetCSRFToken_ReusesValidCookie(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	cookie, token := csrfPair(t, h)

	req := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.CSRFToken != token {
		t.Fatal("valid cookie was overwritten instead of reused")
	}
}

func TestGetCSRFToken_InvalidCookieIssuesFresh(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	req := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "not-a-valid-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.CSRFToken) != 64 || body.CSRFToken == "not-a-valid-token" {
		t.Fatalf("expected fresh 64-char token, got %q", body.CSRFToken)
	}
}

func TestStateChangingRoutes_RejectMissingCSRF(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	routes := []string{
		"/auth/signup", "/auth/login", "/auth/verify", "/auth/verify/resend",
		"/auth/password/reset-request", "/auth/password/reset",
	}
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, route, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d", rec.Code)
			}
			if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenMissing {
				t.Fatalf("expected CSRF_TOKEN_MISSING, got %s", code)
			}
		})
	}
}

func TestStateChangingRoutes_RejectMismatch(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	for _, route := range []string{"/auth/verify"} {
		t.Run(route, func(t *testing.T) {
			cookie, _ := csrfPair(t, h)
			req := httptest.NewRequest(http.MethodPost, route, nil)
			req.AddCookie(cookie)
			req.Header.Set("X-CSRF-Token", strings.Repeat("0", 64))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d", rec.Code)
			}
			if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenInvalid {
				t.Fatalf("expected CSRF_TOKEN_INVALID, got %s", code)
			}
		})
	}
}

func TestLogin_XAuthTypeBearerNotExempt(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})

	t.Run("declaration alone requires pair", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Auth-Type", "bearer")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for declaration-only login, got %d", rec.Code)
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenMissing {
			t.Fatalf("expected CSRF_TOKEN_MISSING, got %s", code)
		}
	})

	t.Run("declaration with pair passes CSRF", func(t *testing.T) {
		cookie, _ := csrfPair(t, h)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Auth-Type", "bearer")
		req.AddCookie(cookie)
		req.Header.Set("X-CSRF-Token", cookie.Value)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if code := decodeErrCode(t, rec); code != autherr.CodeInvalidCredentials {
			t.Fatalf("expected INVALID_CREDENTIALS (proof CSRF passed), got %d %s", rec.Code, code)
		}
	})
}

func TestLogin_AuthorizationBearerNotExempt(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer [REDACTED]")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Authorization header must not bypass CSRF on login, got %d", rec.Code)
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenMissing {
		t.Fatalf("expected CSRF_TOKEN_MISSING, got %s", code)
	}
}

func TestLogin_XAuthTypeBearerWithSessionCookieRejected(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Type", "bearer")
	req.AddCookie(&http.Cookie{Name: "sid", Value: "0123456789abcdef0123456789abcdef"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ambiguous transport, got %d", rec.Code)
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenInvalid {
		t.Fatalf("expected CSRF_TOKEN_INVALID, got %s", code)
	}
}

func TestSafeMethod_XAuthTypeBearerWithSessionCookieSkipped(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	req := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	req.Header.Set("X-Auth-Type", "bearer")
	req.AddCookie(&http.Cookie{Name: "sid", Value: "0123456789abcdef0123456789abcdef"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("safe method must skip CSRF verification, got 403 %s", rec.Body.String())
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestLogin_QueryTypeBearerNotExempt(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
	req := httptest.NewRequest(http.MethodPost, "/auth/login?type=bearer", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("query param must never exempt CSRF, got %d", rec.Code)
	}
}

func TestCSRF_EdgeCases(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	validCookie, validToken := csrfPair(t, h)

	cases := []struct {
		name      string
		cookieVal string
		headerVal string
		wantCode  autherr.Code
	}{
		{"empty header", validCookie.Value, "", autherr.CodeCSRFTokenMissing},
		{"empty cookie", "", validToken, autherr.CodeCSRFTokenMissing},
		{"short cookie and header", strings.Repeat("a", 63), strings.Repeat("a", 63), autherr.CodeCSRFTokenInvalid},
		{"non-hex cookie and header", strings.Repeat("z", 64), strings.Repeat("z", 64), autherr.CodeCSRFTokenInvalid},
		{"oversized header", validCookie.Value, strings.Repeat("a", 8192), autherr.CodeCSRFTokenInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
			req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: tc.cookieVal})
			req.Header.Set("X-CSRF-Token", tc.headerVal)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d", rec.Code)
			}
			if code := decodeErrCode(t, rec); code != tc.wantCode {
				t.Fatalf("expected %s, got %s", tc.wantCode, code)
			}
		})
	}
}

func setupAuthCSRFEnv(t *testing.T, modifyCfg ...func(*config.Config)) (http.Handler, config.Config, func() string, func() string) {
	t.Helper()
	store := setupSessionTestStore(t)
	cfg := testConfig()
	for _, fn := range modifyCfg {
		fn(&cfg)
	}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	h := New(cfg, &mockAuthService{},
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
	)
	userID := uuid.New()
	user := &db.User{ID: userID, Email: userID.String() + "@seed.example", PasswordHash: "hash"}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	cookieSession := func() string {
		_, raw, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("create cookie session: %v", err)
		}
		return raw
	}
	bearerSession := func() string {
		_, raw, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("create bearer session: %v", err)
		}
		return raw
	}
	return h, cfg, cookieSession, bearerSession
}

func captureSlog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	fn()
	return buf.String()
}

func hasCSRFCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestProtectedRoutes_UnauthenticatedBeforeCSRF(t *testing.T) {
	t.Run("logout unauthenticated returns auth failure no csrf log or cookie", func(t *testing.T) {
		_, _, h, _ := setupTestEnv(t)
		var rec *httptest.ResponseRecorder
		logs := captureSlog(t, func() {
			req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d body %s", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeSessionInvalid {
			t.Fatalf("expected SESSION_INVALID, got %s", code)
		}
		if strings.Contains(logs, "csrf_violation") {
			t.Fatalf("unauthenticated request must not log csrf_violation: %s", logs)
		}
		if c := hasCSRFCookie(rec, "csrf_token"); c != nil {
			t.Fatalf("unauthenticated request must not set CSRF cookie: %v", c)
		}
	})

	t.Run("totp enroll unauthenticated returns auth failure", func(t *testing.T) {
		h := buildRouteSurfaceHandler(t, routeSurfaceWiring{totp: true, sessionSvc: true})
		var rec *httptest.ResponseRecorder
		logs := captureSlog(t, func() {
			req := httptest.NewRequest(http.MethodPost, "/auth/totp/enroll", nil)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d body %s", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeSessionInvalid {
			t.Fatalf("expected SESSION_INVALID, got %s", code)
		}
		if strings.Contains(logs, "csrf_violation") {
			t.Fatalf("must not log csrf_violation: %s", logs)
		}
	})

	t.Run("totp without session service returns 500", func(t *testing.T) {
		h := buildRouteSurfaceHandler(t, routeSurfaceWiring{totp: true})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/enroll", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d body %s", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeInternalError {
			t.Fatalf("expected INTERNAL_ERROR, got %s", code)
		}
	})

	t.Run("unauthenticated GET session returns 401 no cookie", func(t *testing.T) {
		_, _, h, _ := setupTestEnv(t)
		req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if c := hasCSRFCookie(rec, "csrf_token"); c != nil {
			t.Fatalf("must not set CSRF cookie: %v", c)
		}
	})
}

func TestProtectedRoute_SafeMethodIssuanceAfterAuth(t *testing.T) {
	h, cfg, cookieSession, _ := setupAuthCSRFEnv(t)

	t.Run("authenticated GET without csrf cookie issues fresh", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d body %s", rec.Code, rec.Body.String())
		}
		c := hasCSRFCookie(rec, cfg.CSRF.CookieName)
		if c == nil || len(c.Value) != 64 {
			t.Fatalf("expected fresh 64-char CSRF cookie, got %v", c)
		}
	})

	t.Run("authenticated GET with valid cookie not rewritten", func(t *testing.T) {
		token := strings.Repeat("a", 64)
		req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
		req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if c := hasCSRFCookie(rec, cfg.CSRF.CookieName); c != nil {
			t.Fatalf("valid cookie must not be rewritten: %v", c)
		}
	})
}

func TestProtectedRoutes_AuthenticatedCSRFAndOrigin(t *testing.T) {
	token := strings.Repeat("a", 64)
	tests := []struct {
		name    string
		setup   func(req *http.Request, cfg config.Config, cookieSession func() string, bearerSession func() string)
		want    int
		wantErr autherr.Code
	}{
		{
			name: "missing pair",
			setup: func(req *http.Request, cfg config.Config, cookieSession func() string, _ func() string) {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
			},
			want: 403, wantErr: autherr.CodeCSRFTokenMissing,
		},
		{
			name: "mismatched pair",
			setup: func(req *http.Request, cfg config.Config, cookieSession func() string, _ func() string) {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
				req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
				req.Header.Set(cfg.CSRF.HeaderName, strings.Repeat("b", 64))
			},
			want: 403, wantErr: autherr.CodeCSRFTokenInvalid,
		},
		{
			name: "valid pair evil origin",
			setup: func(req *http.Request, cfg config.Config, cookieSession func() string, _ func() string) {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
				req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
				req.Header.Set(cfg.CSRF.HeaderName, token)
				req.Header.Set("Origin", "https://evil.example")
			},
			want: 403, wantErr: autherr.CodeCSRFTokenInvalid,
		},
		{
			name: "valid pair no origin headers",
			setup: func(req *http.Request, cfg config.Config, cookieSession func() string, _ func() string) {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
				req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
				req.Header.Set(cfg.CSRF.HeaderName, token)
			},
			want: 200,
		},
		{
			name: "valid pair same-host origin",
			setup: func(req *http.Request, cfg config.Config, cookieSession func() string, _ func() string) {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
				req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
				req.Header.Set(cfg.CSRF.HeaderName, token)
				req.Header.Set("Origin", "http://"+req.Host)
			},
			want: 200,
		},
		{
			name: "bearer session evil origin no pair exempt",
			setup: func(req *http.Request, _ config.Config, _ func() string, bearerSession func() string) {
				req.Header.Set("Authorization", "Bearer "+bearerSession())
				req.Header.Set("Origin", "https://evil.example")
			},
			want: 200,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, cfg, cookieSession, bearerSession := setupAuthCSRFEnv(t)
			req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
			tc.setup(req, cfg, cookieSession, bearerSession)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d body %s", tc.want, rec.Code, rec.Body.String())
			}
			if tc.wantErr != "" {
				if code := decodeErrCode(t, rec); code != tc.wantErr {
					t.Fatalf("expected %s, got %s", tc.wantErr, code)
				}
			}
		})
	}
}

func TestProtectedRoute_AllowlistedOriginPasses(t *testing.T) {
	h, cfg, cookieSession, _ := setupAuthCSRFEnv(t, func(c *config.Config) {
		c.AllowedOrigins = []string{"https://app.example.com"}
	})
	token := strings.Repeat("a", 64)
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: cookieSession()})
	req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: token})
	req.Header.Set(cfg.CSRF.HeaderName, token)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body %s", rec.Code, rec.Body.String())
	}
}

func TestPreAuthLogin_EvilOriginRejected(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	cookie, token := csrfPair(t, h)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", token)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d body %s", rec.Code, rec.Body.String())
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeCSRFTokenInvalid {
		t.Fatalf("expected CSRF_TOKEN_INVALID, got %s", code)
	}
}
