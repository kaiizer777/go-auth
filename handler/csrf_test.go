package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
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
	cfg.CSRFCookieName = cfg.SessionCookieName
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

func TestGetCSRFToken_AliasMatches(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/csrf", nil)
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
	matched := false
	for _, c := range rec.Result().Cookies() {
		if c.Value == body.CSRFToken {
			matched = true
		}
	}
	if !matched || len(body.CSRFToken) != 64 {
		t.Fatal("alias did not issue matching 64-char pair")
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
		"/api/auth/signup", "/api/auth/login", "/api/auth/verify-email",
		"/api/auth/verify-email/resend",
		"/api/auth/request-password-reset", "/api/auth/reset-password",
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
	for _, route := range []string{"/auth/verify", "/api/auth/verify-email"} {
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

func TestLogin_XAuthTypeBearerExempt(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)
	body, _ := json.Marshal(auth.LoginRequest{Email: "nobody@example.com", Password: "ValidPassword123#"})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Type", "bearer")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("bearer-declared request must not be CSRF-gated: %s", rec.Body.String())
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeInvalidCredentials {
		t.Fatalf("expected INVALID_CREDENTIALS (proof CSRF passed), got %d %s", rec.Code, code)
	}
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
