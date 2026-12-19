package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/oauth"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

type pingStore struct {
	healthy bool
}

var _ Pinger = (*pingStore)(nil)

func (p *pingStore) Ping(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if !p.healthy {
		return errors.New("database ping error")
	}
	return nil
}

func TestNewHandler_HealthEndpoint_Healthy(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil, WithPinger(&pingStore{healthy: true}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"status":"ok"}` {
		t.Errorf("expected body %q, got %q", `{"status":"ok"}`, body)
	}
}

func TestNewHandler_HealthEndpoint_UnhealthyDB(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil, WithPinger(&pingStore{healthy: false}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"DATABASE_UNAVAILABLE","message":"service unavailable"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_HealthEndpoint_NilDB(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"DATABASE_UNAVAILABLE","message":"service unavailable"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_HealthEndpoint_MethodNotAllowed(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil, WithPinger(&pingStore{healthy: true}))

	req := httptest.NewRequest(http.MethodPost, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected status %d, got %d", http.StatusMethodNotAllowed, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"METHOD_NOT_ALLOWED","message":"method not allowed"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_FallbackResolverHonorsTrustedProxyHeader(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.TrustedProxies = []string{"203.0.113.9"}
	cfg.TrustedProxyHeader = "Forwarded"
	h := New(cfg, nil, WithPinger(&pingStore{healthy: true}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.RemoteAddr = "203.0.113.9:5432"
	req.Header.Set("X-Forwarded-For", "198.51.100.2")
	req.Header.Set("Forwarded", "for=192.0.2.60")

	if got := h.ipResolver.Resolve(req); got != "192.0.2.60" {
		t.Fatalf("resolved IP = %q, want configured Forwarded header 192.0.2.60", got)
	}
}

func TestNewHandler_NotFound(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil)

	req := httptest.NewRequest(http.MethodGet, "/non-existent-endpoint", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status %d, got %d", http.StatusNotFound, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"NOT_FOUND","message":"not found"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_RemovedSessionsRoutes_NotFound(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	tests := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/sessions/me"},
		{http.MethodDelete, "/sessions/me"},
		{http.MethodGet, "/sessions"},
		{http.MethodDelete, "/sessions"},
		{http.MethodPost, "/sessions/rotate"},
		{http.MethodGet, "/sessions/rotate"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Fatalf("expected status %d, got %d (%s)",
					http.StatusNotFound, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("expected Content-Type application/json, got %q", got)
			}
			wantBody := `{"code":"NOT_FOUND","message":"not found"}`
			if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
				t.Errorf("expected body %q, got %q", wantBody, body)
			}
			for _, name := range []string{
				"Location", "Deprecation", "Sunset",
			} {
				if got := rec.Header().Get(name); got != "" {
					t.Errorf("expected empty %s header, got %q", name, got)
				}
			}
		})
	}

	t.Run("canonical session route retained", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)

		if rec.Code == http.StatusNotFound {
			t.Fatalf("canonical GET /auth/session must not be 404, got %d",
				rec.Code)
		}
	})
}

func TestNewHandler_RemovedAPIAuthRoutes_NotFound(t *testing.T) {
	wiring := routeSurfaceWiring{
		auth: true, sessHandler: true, sessionSvc: true,
		user: true, audit: true, passkey: true, magic: true,
		totp: true, oauthSvc: true, oauthRegistry: true,
	}
	h := buildRouteSurfaceHandler(t, wiring)

	removed := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/auth/signup"},
		{http.MethodPost, "/api/auth/login"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodPost, "/api/auth/verify-email"},
		{http.MethodPost, "/api/auth/verify-email/resend"},
		{http.MethodPost, "/api/auth/request-password-reset"},
		{http.MethodPost, "/api/auth/reset-password"},
		{http.MethodGet, "/api/auth/csrf"},
		{http.MethodPost, "/api/auth/magic-link"},
		{http.MethodPost, "/api/auth/magic-link/verify"},
		{http.MethodGet, "/api/auth/session"},
		{http.MethodDelete, "/api/auth/session"},
		{http.MethodGet, "/api/auth/sessions"},
		{http.MethodDelete, "/api/auth/sessions"},
		{http.MethodPost, "/api/auth/session/rotate"},
		{http.MethodGet, "/api/auth/user"},
		{http.MethodPatch, "/api/auth/user"},
		{http.MethodDelete, "/api/auth/user"},
		{http.MethodGet, "/api/auth/audit-logs"},
		{http.MethodPost, "/api/auth/passkeys/register/begin"},
		{http.MethodPost, "/api/auth/passkeys/register/finish"},
		{http.MethodGet, "/api/auth/passkeys"},
		{http.MethodDelete, "/api/auth/passkeys/{id}"},
		{http.MethodPost, "/api/auth/passkeys/login/begin"},
		{http.MethodPost, "/api/auth/passkeys/login/finish"},
		{http.MethodGet, "/api/auth/oauth/{provider}"},
		{http.MethodGet, "/api/auth/oauth/{provider}/callback"},
		{http.MethodPost, "/api/auth/oauth/{provider}/callback"},
		{http.MethodPost, "/api/auth/totp/enroll"},
		{http.MethodPost, "/api/auth/totp/confirm"},
		{http.MethodPost, "/api/auth/totp/disable"},
		{http.MethodDelete, "/api/auth/totp"},
		{http.MethodGet, "/api/auth/totp/status"},
		{http.MethodPost, "/api/auth/totp/verify"},
		{http.MethodPost, "/api/auth/totp/backup"},
		{http.MethodPost, "/api/auth/totp/backup-code"},
	}
	if len(removed) != 36 {
		t.Fatalf("removed paths = %d, want 36", len(removed))
	}
	for _, tc := range removed {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(
				tc.method, routeSurfacePath(tc.path), nil)
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Fatalf("expected status %d, got %d (%s)",
					http.StatusNotFound, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("expected Content-Type application/json, got %q", got)
			}
			wantBody := `{"code":"NOT_FOUND","message":"not found"}`
			if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
				t.Errorf("expected body %q, got %q", wantBody, body)
			}
			for _, name := range []string{
				"Location", "Deprecation", "Sunset",
			} {
				if got := rec.Header().Get(name); got != "" {
					t.Errorf("expected empty %s header, got %q", name, got)
				}
			}
		})
	}

	t.Run("canonical route retained", func(t *testing.T) {
		status, code := routeSurfaceProbe(
			h, http.MethodPut, "/auth/signup", false)
		if status != http.StatusMethodNotAllowed ||
			code != string(autherr.CodeMethodNotAllowed) {
			t.Fatalf("PUT /auth/signup = %d/%s, want 405 METHOD_NOT_ALLOWED",
				status, code)
		}
	})
}

func TestStandaloneHandlers(t *testing.T) {
	t.Run("NotFoundHandler", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
		NotFoundHandler().ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected status %d, got %d", http.StatusNotFound, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("expected Content-Type application/json, got %q", got)
		}
		wantBody := `{"code":"NOT_FOUND","message":"not found"}`
		if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
			t.Errorf("expected body %q, got %q", wantBody, body)
		}
	})

	t.Run("MethodNotAllowedHandler", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/test", nil)
		MethodNotAllowedHandler().ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected status %d, got %d", http.StatusMethodNotAllowed, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("expected Content-Type application/json, got %q", got)
		}
		wantBody := `{"code":"METHOD_NOT_ALLOWED","message":"method not allowed"}`
		if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
			t.Errorf("expected body %q, got %q", wantBody, body)
		}
	})
}

func TestNewHandler_WrapsCORSMiddleware(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AllowedOrigins = []string{"https://dashboard.example.com"}

	h := New(cfg, nil, WithPinger(&pingStore{healthy: true}))

	// Test GET with Origin
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Origin", "https://dashboard.example.com")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://dashboard.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q; want https://dashboard.example.com", got)
	}

	// Test OPTIONS preflight short-circuit
	optReq := httptest.NewRequest(http.MethodOptions, "/health", nil)
	optReq.Header.Set("Origin", "https://dashboard.example.com")
	optReq.Header.Set("Access-Control-Request-Method", "GET")
	optRec := httptest.NewRecorder()

	h.ServeHTTP(optRec, optReq)

	if optRec.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d", http.StatusNoContent, optRec.Code)
	}
	if got := optRec.Header().Get("Access-Control-Max-Age"); got != "86400" {
		t.Fatalf("Access-Control-Max-Age = %q; want 86400", got)
	}
}

func TestResponseInterceptor_HonorsFirstWriteHeader(t *testing.T) {
	rec := httptest.NewRecorder()
	ri := &responseInterceptor{ResponseWriter: rec}

	ri.WriteHeader(http.StatusNotFound)
	ri.WriteHeader(http.StatusInternalServerError)

	if ri.statusCode != http.StatusNotFound {
		t.Errorf("expected statusCode %d, got %d", http.StatusNotFound, ri.statusCode)
	}
}

func TestResponseInterceptor_JSONContentTypeWithParameters(t *testing.T) {
	rec := httptest.NewRecorder()
	ri := &responseInterceptor{ResponseWriter: rec}

	ri.Header().Set("Content-Type", "application/json; charset=utf-8")
	ri.WriteHeader(http.StatusNotFound)
	customBody := `{"custom":"not found"}`
	n, err := ri.Write([]byte(customBody))
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if n != len(customBody) {
		t.Fatalf("Write wrote %d bytes, want %d", n, len(customBody))
	}

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected recorder status %d, got %d", http.StatusNotFound, rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != customBody {
		t.Errorf("expected body %q, got %q", customBody, rec.Body.String())
	}
}

func TestNewHandler_HealthEndpoint_CanceledContext(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil, WithPinger(&pingStore{healthy: true}))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	req := httptest.NewRequest(http.MethodGet, "/health", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d on canceled context, got %d", http.StatusServiceUnavailable, rec.Code)
	}
}

func TestResponseInterceptor_BufferingAndDoubleWrite(t *testing.T) {
	t.Run("non-JSON 404 body is buffered and suppresses raw output", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		ri.Header().Set("Content-Type", "text/plain; charset=utf-8")
		ri.WriteHeader(http.StatusNotFound)

		n1, err1 := ri.Write([]byte("404 page not found\n"))
		n2, err2 := ri.Write([]byte("second line"))

		if err1 != nil || err2 != nil {
			t.Fatalf("expected nil write errors, got err1=%v, err2=%v", err1, err2)
		}
		if n1 != 19 || n2 != 11 {
			t.Errorf("unexpected byte counts written: n1=%d, n2=%d", n1, n2)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("expected recorder body to be empty (buffered), got %q", rec.Body.String())
		}
		if ri.body.String() != "404 page not found\nsecond line" {
			t.Errorf("expected buffered body %q, got %q", "404 page not found\nsecond line", ri.body.String())
		}
	})

	t.Run("non-JSON 405 body is buffered", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		ri.WriteHeader(http.StatusMethodNotAllowed)
		_, err := ri.Write([]byte("Method Not Allowed\n"))
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}

		if rec.Body.Len() != 0 {
			t.Errorf("expected recorder body to be empty, got %q", rec.Body.String())
		}
		if ri.body.String() != "Method Not Allowed\n" {
			t.Errorf("expected buffered body %q, got %q", "Method Not Allowed\n", ri.body.String())
		}
	})

	t.Run("write without writeHeader defaults to 200 OK", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		_, err := ri.Write([]byte("implicit ok"))
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}

		if ri.statusCode != http.StatusOK {
			t.Errorf("expected statusCode 200, got %d", ri.statusCode)
		}
		if rec.Code != http.StatusOK {
			t.Errorf("expected recorder code 200, got %d", rec.Code)
		}
		if rec.Body.String() != "implicit ok" {
			t.Errorf("expected body 'implicit ok', got %q", rec.Body.String())
		}
	})

	t.Run("multiple writes with 200 OK succeed sequentially", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		ri.WriteHeader(http.StatusOK)
		ri.WriteHeader(http.StatusBadRequest) // Ignored: first WriteHeader wins

		_, _ = ri.Write([]byte("first "))
		_, _ = ri.Write([]byte("second"))

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}
		if rec.Body.String() != "first second" {
			t.Errorf("expected body 'first second', got %q", rec.Body.String())
		}
	})

	t.Run("malformed json content-type fallback", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		ri.Header().Set("Content-Type", "application/json; invalid;; syntax")
		ri.WriteHeader(http.StatusNotFound)
		customJSON := `{"error":"custom"}`
		_, err := ri.Write([]byte(customJSON))
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}

		if rec.Code != http.StatusNotFound {
			t.Errorf("expected status 404, got %d", rec.Code)
		}
		if rec.Body.String() != customJSON {
			t.Errorf("expected body %q, got %q", customJSON, rec.Body.String())
		}
	})

	t.Run("plus json media-type suffix pass-through", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ri := &responseInterceptor{ResponseWriter: rec}

		ri.Header().Set("Content-Type", "application/problem+json")
		ri.WriteHeader(http.StatusNotFound)
		problemJSON := `{"type":"about:blank","title":"Not Found"}`
		_, err := ri.Write([]byte(problemJSON))
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}

		if rec.Code != http.StatusNotFound {
			t.Errorf("expected status 404, got %d", rec.Code)
		}
		if rec.Body.String() != problemJSON {
			t.Errorf("expected body %q, got %q", problemJSON, rec.Body.String())
		}
	})
}

func TestNewHandler_NilAuthService_RoutesIsolated(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, nil, WithPinger(&pingStore{healthy: true})) // authSvc is nil

	// Verify health route works
	healthReq := httptest.NewRequest(http.MethodGet, "/health", nil)
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("expected /health to return 200, got %d", healthRec.Code)
	}

	authRoutes := []string{
		"/auth/signup",
		"/auth/login",
		"/auth/logout",
		"/auth/verify",
		"/auth/verify/resend",
		"/auth/password/reset-request",
		"/auth/password/reset",
	}

	for _, route := range authRoutes {
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Fatalf("expected route %s to return 404 when authSvc is nil, got %d", route, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("expected Content-Type application/json, got %q", got)
			}
			wantBody := `{"code":"NOT_FOUND","message":"not found"}`
			if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
				t.Errorf("expected body %q, got %q", wantBody, body)
			}
		})
	}
}

// Probing cannot detect a brand-new path outside this candidate universe;
// the net is the PUT probe plus the cross-variant matrix and negatives below.
type routeSurfaceEntry struct {
	method string
	path   string
	class  string
	family string
}

type routeSurfaceWiring struct {
	auth          bool
	sessHandler   bool
	sessionSvc    bool
	user          bool
	audit         bool
	passkey       bool
	magic         bool
	totp          bool
	oauthSvc      bool
	oauthRegistry bool
}

type routeSurfaceOAuthService struct{}

func (*routeSurfaceOAuthService) InitiateFlow(
	_ http.ResponseWriter, _ *http.Request, _ string,
) (string, error) {
	return "", errors.New("route surface oauth stub")
}

func (*routeSurfaceOAuthService) HandleCallback(
	_ context.Context, _ http.ResponseWriter, _ *http.Request,
	_, _, _ string, _ db.SessionType,
) (*session.Session, string, string, error) {
	return nil, "", "", errors.New("route surface oauth stub")
}

func routeSurfaceEntries() []routeSurfaceEntry {
	return []routeSurfaceEntry{
		{http.MethodGet, "/health", "RAW", "health"},

		{http.MethodPost, "/auth/signup", "PA", "auth"},
		{http.MethodPost, "/auth/login", "PA", "auth"},
		{http.MethodPost, "/auth/logout", "AU", "logout"},
		{http.MethodPost, "/auth/verify", "PA", "auth"},
		{http.MethodPost, "/auth/verify/resend", "PA", "auth"},
		{http.MethodPost, "/auth/password/reset-request", "PA", "auth"},
		{http.MethodPost, "/auth/password/reset", "PA", "auth"},
		{http.MethodGet, "/auth/verify/email", "RAW", "auth"},
		{http.MethodGet, "/auth/password/reset", "RAW", "auth"},
		{http.MethodGet, "/auth/email-link.js", "RAW", "shared"},
		{http.MethodGet, "/auth/csrf", "RAW", "shared"},

		{http.MethodPost, "/auth/magic-link", "PA", "magic"},
		{http.MethodGet, "/auth/magic-link/verify", "RAW", "magic"},
		{http.MethodPost, "/auth/magic-link/verify", "PA", "magic"},

		{http.MethodGet, "/auth/session", "AU", "session"},
		{http.MethodDelete, "/auth/session", "AU", "session"},
		{http.MethodGet, "/auth/sessions", "AU", "session"},
		{http.MethodDelete, "/auth/sessions", "AU", "session"},
		{http.MethodPost, "/auth/session/rotate", "AU", "session"},

		{http.MethodGet, "/auth/user", "AU", "user"},
		{http.MethodPatch, "/auth/user", "AU", "user"},
		{http.MethodDelete, "/auth/user", "AU", "user"},

		{http.MethodGet, "/auth/audit-logs", "AU", "audit"},

		{http.MethodPost, "/auth/passkeys/register/begin", "AU", "passkey-authed"},
		{http.MethodPost, "/auth/passkeys/register/finish", "AU", "passkey-authed"},
		{http.MethodGet, "/auth/passkeys", "AU", "passkey-authed"},
		{http.MethodDelete, "/auth/passkeys/{id}", "AU", "passkey-authed"},

		{http.MethodPost, "/auth/passkeys/login/begin", "PA", "passkey-login"},
		{http.MethodPost, "/auth/passkeys/login/finish", "PA", "passkey-login"},

		{http.MethodGet, "/auth/oauth/{provider}", "RAW", "oauth"},
		{http.MethodGet, "/auth/oauth/{provider}/callback", "RAW", "oauth"},
		{http.MethodPost, "/auth/oauth/{provider}/callback", "RAW", "oauth"},

		{http.MethodPost, "/auth/totp/enroll", "AU", "totp"},
		{http.MethodPost, "/auth/totp/confirm", "AU", "totp"},
		{http.MethodPost, "/auth/totp/disable", "AU", "totp"},
		{http.MethodDelete, "/auth/totp", "AU", "totp"},
		{http.MethodGet, "/auth/totp/status", "AU", "totp"},
		{http.MethodPost, "/auth/totp/verify", "PA", "totp"},
		{http.MethodPost, "/auth/totp/backup", "PA", "totp"},
		{http.MethodPost, "/auth/totp/backup-code", "PA", "totp"},
	}
}

func routeSurfacePath(template string) string {
	path := strings.ReplaceAll(template, "{provider}", "bogusprovider")
	return strings.ReplaceAll(path, "{id}", "inert-id")
}

func routeSurfacePresent(entry routeSurfaceEntry, w routeSurfaceWiring) bool {
	switch entry.family {
	case "health":
		return true
	case "auth", "logout":
		return w.auth
	case "shared":
		return w.auth || w.magic || w.passkey
	case "magic":
		return w.magic
	case "session":
		return w.sessHandler && w.sessionSvc
	case "user":
		return w.sessHandler && w.sessionSvc && w.user
	case "audit":
		return w.sessHandler && w.sessionSvc && w.audit
	case "passkey-authed":
		return w.sessHandler && w.sessionSvc && w.passkey
	case "passkey-login":
		return w.passkey
	case "oauth":
		return w.oauthSvc || w.oauthRegistry
	case "totp":
		return w.totp
	}
	return false
}

func routeSurfaceClass(entry routeSurfaceEntry, w routeSurfaceWiring) string {
	if entry.family == "logout" {
		if w.sessHandler && w.sessionSvc {
			return "AU"
		}
		return "CS"
	}
	return entry.class
}

func routeSurfaceProbe(
	h http.Handler, method, path string, bearer bool,
) (int, string) {
	req := httptest.NewRequest(method, path, nil)
	if bearer {
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 32))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body.Code
}

func buildRouteSurfaceHandler(
	t *testing.T, w routeSurfaceWiring,
) *Handler {
	t.Helper()

	cfg := config.DefaultConfig()
	cfg.WebAuthn = config.WebAuthnConfig{
		Enabled:          true,
		RPID:             "localhost",
		RPDisplayName:    "Test App",
		RPOrigins:        []string{"http://localhost:8080"},
		ChallengeTTL:     5 * time.Minute,
		UserVerification: "preferred",
	}
	store := memstore.New()
	opts := []Option{WithPinger(&pingStore{healthy: true})}

	var sessSvc session.Service
	if w.sessionSvc {
		svc, err := session.NewServiceWithStore(store, &cfg)
		if err != nil {
			t.Fatalf("session.NewServiceWithStore: %v", err)
		}
		sessSvc = svc
		opts = append(opts, WithSessionService(svc))
	}
	if w.sessHandler {
		opts = append(opts, WithSessionHandler(NewSessionHandler(sessSvc, &cfg)))
	}
	if w.user {
		opts = append(opts, WithUserService(&stubUserSvc{view: &db.UserView{}}))
	}
	if w.audit {
		opts = append(opts, WithAuditService(&stubAuditSvc{}))
	}
	if w.passkey {
		auditSvc, err := audit.NewService(store)
		if err != nil {
			t.Fatalf("audit.NewService: %v", err)
		}
		pkSvc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
		if err != nil {
			t.Fatalf("passkey.NewService: %v", err)
		}
		opts = append(opts, WithPasskeyService(pkSvc))
	}
	if w.magic {
		opts = append(opts, WithMagicLinkService(&stubMagicLinkService{}))
	}
	if w.totp {
		opts = append(opts, WithTOTPService(&mockTotpService{}))
	}
	if w.oauthSvc || w.oauthRegistry {
		var oauthSvc OAuthService
		if w.oauthSvc {
			oauthSvc = &routeSurfaceOAuthService{}
		}
		var registry OAuthRegistry
		if w.oauthRegistry {
			registry = oauth.NewRegistry()
		}
		opts = append(opts, WithOAuthRegistry(oauthSvc, registry))
	}

	var authSvc auth.Service
	if w.auth {
		authSvc = &mockAuthService{}
	}
	return New(cfg, authSvc, opts...)
}

func TestRouteSurface_Maximal(t *testing.T) {
	entries := routeSurfaceEntries()
	if len(entries) != 41 {
		t.Fatalf("route surface entries = %d, want 41", len(entries))
	}

	seen := make(map[string]bool, len(entries))
	classCounts := map[string]int{}
	for _, entry := range entries {
		key := entry.method + " " + entry.path
		if seen[key] {
			t.Fatalf("duplicate route surface entry %s", key)
		}
		seen[key] = true
		classCounts[entry.class]++
	}
	for class, want := range map[string]int{"PA": 13, "AU": 19, "RAW": 9} {
		if classCounts[class] != want {
			t.Errorf("maximal class %s = %d, want %d", class, classCounts[class], want)
		}
	}

	wiring := routeSurfaceWiring{
		auth: true, sessHandler: true, sessionSvc: true,
		user: true, audit: true, passkey: true, magic: true,
		totp: true, oauthSvc: true, oauthRegistry: true,
	}
	h := buildRouteSurfaceHandler(t, wiring)

	for _, entry := range entries {
		t.Run(entry.method+" "+entry.path, func(t *testing.T) {
			path := routeSurfacePath(entry.path)

			status, code := routeSurfaceProbe(h, http.MethodPut, path, false)
			if status != http.StatusMethodNotAllowed || code != string(autherr.CodeMethodNotAllowed) {
				t.Errorf("PUT %s = %d/%s, want 405 METHOD_NOT_ALLOWED", path, status, code)
			}

			_, code = routeSurfaceProbe(h, entry.method, path, false)
			if code == string(autherr.CodeNotFound) {
				t.Errorf("%s %s = mux 404 NOT_FOUND, want registered", entry.method, path)
			}
			if entry.family == "oauth" && code != string(autherr.CodeOAuthProviderNotFound) {
				t.Errorf("%s %s code = %s, want OAUTH_PROVIDER_NOT_FOUND", entry.method, path, code)
			}
		})
	}
}

type routeSurfaceVariant struct {
	name   string
	wiring routeSurfaceWiring
	want   int
	logout string
}

func routeSurfaceVariants() []routeSurfaceVariant {
	all := routeSurfaceWiring{
		auth: true, sessHandler: true, sessionSvc: true,
		user: true, audit: true, passkey: true, magic: true,
		totp: true, oauthSvc: true, oauthRegistry: true,
	}
	noSessHandler := all
	noSessHandler.sessHandler = false
	noSessHandlerSvc := all
	noSessHandlerSvc.sessionSvc = false
	noAuth := all
	noAuth.auth = false

	return []routeSurfaceVariant{
		{name: "maximal", wiring: all, want: 41, logout: "AU"},
		{name: "none", wiring: routeSurfaceWiring{}, want: 1},
		{name: "auth-only", wiring: routeSurfaceWiring{auth: true}, want: 12, logout: "CS"},
		{
			name:   "auth-session",
			wiring: routeSurfaceWiring{auth: true, sessHandler: true, sessionSvc: true},
			want:   17, logout: "AU",
		},
		{name: "trio-magic", wiring: routeSurfaceWiring{magic: true}, want: 6},
		{name: "trio-passkey", wiring: routeSurfaceWiring{passkey: true}, want: 5},
		{name: "trio-both", wiring: routeSurfaceWiring{magic: true, passkey: true}, want: 8},
		{name: "no-session-handler", wiring: noSessHandler, want: 28, logout: "CS"},
		{name: "no-session-service", wiring: noSessHandlerSvc, want: 28, logout: "CS"},
		{name: "no-auth-rest", wiring: noAuth, want: 32},
		{name: "oauth-service-only", wiring: routeSurfaceWiring{oauthSvc: true}, want: 4},
		{name: "oauth-registry-only", wiring: routeSurfaceWiring{oauthRegistry: true}, want: 4},
		{name: "totp-alone", wiring: routeSurfaceWiring{totp: true}, want: 9},
	}
}

func TestRouteSurface_Variants(t *testing.T) {
	all := routeSurfaceWiring{
		auth: true, sessHandler: true, sessionSvc: true,
		user: true, audit: true, passkey: true, magic: true,
		totp: true, oauthSvc: true, oauthRegistry: true,
	}
	variants := routeSurfaceVariants()

	entries := routeSurfaceEntries()
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			h := buildRouteSurfaceHandler(t, variant.wiring)

			present := 0
			for _, entry := range entries {
				path := routeSurfacePath(entry.path)
				status, code := routeSurfaceProbe(h, http.MethodPut, path, false)
				if routeSurfacePresent(entry, variant.wiring) {
					present++
					if status != http.StatusMethodNotAllowed || code != string(autherr.CodeMethodNotAllowed) {
						t.Errorf("PUT %s = %d/%s, want 405 METHOD_NOT_ALLOWED", path, status, code)
					}
					if entry.family == "logout" && routeSurfaceClass(entry, variant.wiring) != variant.logout {
						t.Errorf("POST %s class = %s, want %s",
							path, routeSurfaceClass(entry, variant.wiring), variant.logout)
					}
				} else if status != http.StatusNotFound || code != string(autherr.CodeNotFound) {
					t.Errorf("PUT %s = %d/%s, want 404 NOT_FOUND", path, status, code)
				}
			}
			if present != variant.want {
				t.Errorf("present entries = %d, want %d", present, variant.want)
			}
		})
	}

	negatives := []string{
		"/sessions/me",
		"/sessions",
		"/sessions/rotate",
		"/sessions/me/rotate",
		"/auth/sessions/me",
		"/auth/never-registered",
		"/api/auth/never-registered",
		"/health/extra",
		"/auth/oauth",
		"/auth/totp/unknown",
	}
	negativeHandlers := []struct {
		name   string
		wiring routeSurfaceWiring
	}{
		{name: "maximal", wiring: all},
		{name: "none", wiring: routeSurfaceWiring{}},
	}
	for _, nh := range negativeHandlers {
		t.Run("negatives-"+nh.name, func(t *testing.T) {
			h := buildRouteSurfaceHandler(t, nh.wiring)
			for _, path := range negatives {
				status, code := routeSurfaceProbe(h, http.MethodPut, path, false)
				if status != http.StatusNotFound || code != string(autherr.CodeNotFound) {
					t.Errorf("PUT %s = %d/%s, want 404 NOT_FOUND", path, status, code)
				}
			}
		})
	}
}

func TestHandler_FallbackLogoutIPLimiters(t *testing.T) {
	cfg := config.DefaultConfig()

	t.Run("exhausted limiter returns 429", func(t *testing.T) {
		ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
		if !ipLimiter.Allow("logout_ip:192.0.2.1") {
			t.Fatal("failed to pre-exhaust IP limiter")
		}
		logoutCalled := false
		mockSvc := &mockAuthService{
			logoutFn: func(ctx context.Context, _ string) error {
				logoutCalled = true
				return nil
			},
		}
		h := New(cfg, mockSvc, WithRateLimiters(ratelimit.RateLimiters{LogoutIP: ipLimiter}))
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set(
			"Authorization", "Bearer 0123456789abcdef0123456789abcdef")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q; want no-store", got)
		}
		if logoutCalled {
			t.Fatal("expected logout not called when IP limited")
		}
	})

	t.Run("nil limiter reaches handler", func(t *testing.T) {
		h := New(cfg, &mockAuthService{})
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set(
			"Authorization", "Bearer 0123456789abcdef0123456789abcdef")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q; want no-store", got)
		}
	})
}

// Bare POST to a RAW OAuth callback with a bogus provider returns handler
// 404 OAUTH_PROVIDER_NOT_FOUND. Bearer CS logout reaches AuthHandler.Logout:
// 200 when no session service is wired, else 401 SESSION_INVALID on lookup miss.
func assertRouteSurfaceSignature(
	t *testing.T, h http.Handler, entry routeSurfaceEntry, w routeSurfaceWiring,
) {
	t.Helper()

	path := routeSurfacePath(entry.path)
	class := routeSurfaceClass(entry, w)
	label := entry.method + " " + path + " [" + class + "]"

	if entry.method == http.MethodGet {
		status, code := routeSurfaceProbe(h, entry.method, path, false)
		switch class {
		case "RAW":
			if code == string(autherr.CodeNotFound) {
				t.Errorf("%s = mux 404 NOT_FOUND, want handler response", label)
			}
		case "AU":
			if w.sessionSvc {
				if status != http.StatusUnauthorized || !strings.HasPrefix(code, "SESSION_") {
					t.Errorf("%s = %d/%s, want 401 SESSION_*", label, status, code)
				}
			} else if status != http.StatusInternalServerError || code != string(autherr.CodeInternalError) {
				t.Errorf("%s = %d/%s, want 500 INTERNAL_ERROR (nil session service)", label, status, code)
			}
		default:
			t.Errorf("%s is a safe method with unexpected class %s", label, class)
		}
		return
	}

	status, code := routeSurfaceProbe(h, entry.method, path, false)
	switch class {
	case "PA", "CS":
		if status != http.StatusForbidden || code != string(autherr.CodeCSRFTokenMissing) {
			t.Errorf("bare %s = %d/%s, want 403 CSRF_TOKEN_MISSING", label, status, code)
		}
	case "AU":
		if w.sessionSvc {
			if status != http.StatusUnauthorized || !strings.HasPrefix(code, "SESSION_") {
				t.Errorf("%s = %d/%s, want 401 SESSION_*", "bare "+label, status, code)
			}
		} else if status != http.StatusInternalServerError || code != string(autherr.CodeInternalError) {
			t.Errorf(
				"%s = %d/%s, want 500 INTERNAL_ERROR (nil session service)",
				"bare "+label, status, code,
			)
		}
	case "RAW":
		if code != string(autherr.CodeOAuthProviderNotFound) {
			t.Errorf("bare %s = %d/%s, want OAUTH_PROVIDER_NOT_FOUND", label, status, code)
		}
	}

	status, code = routeSurfaceProbe(h, entry.method, path, true)
	switch class {
	case "PA":
		if status != http.StatusForbidden || code != string(autherr.CodeCSRFTokenMissing) {
			t.Errorf("bearer %s = %d/%s, want 403 CSRF_TOKEN_MISSING", label, status, code)
		}
	case "CS":
		if w.sessionSvc {
			if status != http.StatusUnauthorized || !strings.HasPrefix(code, "SESSION_") {
				t.Errorf("bearer %s = %d/%s, want 401 SESSION_*", label, status, code)
			}
		} else if status != http.StatusOK {
			t.Errorf("bearer %s = %d/%s, want 200 from handler", label, status, code)
		}
	case "AU":
		if w.sessionSvc {
			if status != http.StatusUnauthorized || !strings.HasPrefix(code, "SESSION_") {
				t.Errorf("bearer %s = %d/%s, want 401 SESSION_*", label, status, code)
			}
		} else if status != http.StatusInternalServerError || code != string(autherr.CodeInternalError) {
			t.Errorf("bearer %s = %d/%s, want 500 INTERNAL_ERROR (nil session service)", label, status, code)
		}
	case "RAW":
		if code != string(autherr.CodeOAuthProviderNotFound) {
			t.Errorf("bearer %s = %d/%s, want OAUTH_PROVIDER_NOT_FOUND", label, status, code)
		}
	}
}

func TestRouteSurface_ClassSignatures(t *testing.T) {
	entries := routeSurfaceEntries()
	for _, variant := range routeSurfaceVariants() {
		t.Run(variant.name, func(t *testing.T) {
			h := buildRouteSurfaceHandler(t, variant.wiring)
			for _, entry := range entries {
				if routeSurfacePresent(entry, variant.wiring) {
					assertRouteSurfaceSignature(t, h, entry, variant.wiring)
				}
			}
		})
	}
}

func TestEmailLinkLanding_VerificationShell(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, &mockAuthService{})

	for _, path := range []string{"/auth/verify/email?token=leaked", "/auth/verify/email?token=other"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("%s: Content-Type = %q", path, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", path, got)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `data-flow="verify"`) {
			t.Errorf("%s: shell missing verify flow marker", path)
		}
		if !strings.Contains(body, `src="/auth/email-link.js"`) {
			t.Errorf("%s: shell missing same-origin script", path)
		}
		if strings.Contains(body, "token") {
			t.Errorf("%s: shell must never contain a token", path)
		}
		if strings.Contains(body, "<script>") || strings.Contains(body, "style=") {
			t.Errorf("%s: shell must not use inline script or style", path)
		}
		if body != emailVerifyShell {
			t.Errorf("%s: shell must be the static constant", path)
		}
	}
}

func TestEmailLinkLanding_ResetShell(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, &mockAuthService{})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/password/reset", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `data-flow="reset"`) {
		t.Error("shell missing reset flow marker")
	}
	if !strings.Contains(body, `name="new_password"`) {
		t.Error("shell must collect the new password")
	}
	if strings.Contains(body, "token") {
		t.Error("shell must never contain a token")
	}
	if strings.Contains(body, "minlength") {
		t.Error("shell must not hardcode a password minimum; the server enforces the configured policy")
	}
	if body != emailResetShell {
		t.Error("shell must be the static constant")
	}
}

func TestEmailLinkScript(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, &mockAuthService{})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/email-link.js", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`"/auth/csrf"`,
		`"/auth/verify"`,
		`"/auth/password/reset"`,
		`window.location.hash`,
		`window.location.pathname`,
		`replaceState`,
		`addEventListener("click"`,
		`addEventListener("submit"`,
		`"` + cfg.CSRF.HeaderName + `"`,
		`var PASSWORD_REJECTIONS = ["PASSWORD_TOO_SHORT", "PASSWORD_TOO_LONG", "PASSWORD_TOO_COMMON"];`,
		`PASSWORD_REJECTIONS.indexOf(error.code)`,
		`"Your password does not meet the requirements."`,
		`err.code = (body && body.code) || ""`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("script missing %q", want)
		}
	}
	if strings.Contains(body, "window.location.search") {
		t.Error("stripFragment must drop the query string from history")
	}
	if strings.Contains(body, "__CSRF_HEADER__") {
		t.Error("CSRF header placeholder was not substituted")
	}
	if strings.Contains(body, "token=") {
		t.Error("script must never hardcode a token")
	}
}

func TestEmailLinkScriptExecution(t *testing.T) {
	cfg := config.DefaultConfig()
	h := New(cfg, &mockAuthService{})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/email-link.js", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	script := rec.Body.String()

	runScenario := func(t *testing.T, flow, pathname, hash, fetchHarness string) *goja.Runtime {
		t.Helper()
		vm := goja.New()
		harness := fmt.Sprintf(`
			var __replacedURL = null;
			var __fetchCalls = [];
			var __listeners = {};
			var __elements = {
				"action": {
					disabled: false,
					addEventListener: function(ev, fn) { __listeners["action:" + ev] = fn; }
				},
				"reset-form": {
					addEventListener: function(ev, fn) { __listeners["reset-form:" + ev] = fn; }
				},
				"new-password": { value: "NewStrongPass#2026" },
				"status": { textContent: "" },
				"reset-submit": { disabled: false },
				"totp-form": {
					hidden: true,
					addEventListener: function(ev, fn) { __listeners["totp-form:" + ev] = fn; }
				},
				"totp-code": { value: "", focus: function() {} },
				"totp-submit": { disabled: false }
			};
			var history = {
				replaceState: function(_state, _title, url) { __replacedURL = url; }
			};
			var window = {
				location: { pathname: %q, hash: %q },
				history: history
			};
			var document = {
				readyState: "complete",
				body: {
					getAttribute: function(k) { return k === "data-flow" ? %q : null; }
				},
				addEventListener: function(ev, fn) { if (ev === "DOMContentLoaded") fn(); },
				getElementById: function(id) { return __elements[id] || null; }
			};
			function URLSearchParams(query) {
				var map = {};
				var s = (query || "").replace(/^[?#]/, "");
				if (s) {
					var parts = s.split("&");
					for (var i = 0; i < parts.length; i++) {
						var kv = parts[i].split("=");
						map[decodeURIComponent(kv[0])] = kv.length > 1 ? decodeURIComponent(kv[1]) : "";
					}
				}
				this.get = function(k) { return Object.prototype.hasOwnProperty.call(map, k) ? map[k] : null; };
			}
			function makePromise(val, isReject) {
				return {
					then: function(onFulfilled, onRejected) {
						try {
							if (isReject) {
								if (onRejected) return makePromise(onRejected(val), false);
								return makePromise(val, true);
							}
							var res = onFulfilled ? onFulfilled(val) : val;
							if (res && typeof res.then === "function") return res;
							return makePromise(res, false);
						} catch (e) {
							return makePromise(e, true);
						}
					},
					"catch": function(onRejected) {
						if (isReject && onRejected) {
							try {
								return makePromise(onRejected(val), false);
							} catch (e) {
								return makePromise(e, true);
							}
						}
						return makePromise(val, isReject);
					}
				};
			}
			%s
		`, pathname, hash, flow, fetchHarness)

		if _, err := vm.RunString(harness); err != nil {
			t.Fatalf("harness setup failed: %v", err)
		}
		if _, err := vm.RunString(script); err != nil {
			t.Fatalf("email-link.js execution failed: %v", err)
		}
		return vm
	}

	type fetchCall struct {
		URL  string `json:"url"`
		Opts struct {
			Method  string            `json:"method"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		} `json:"opts"`
	}

	buildFetchHarness := func(csrfToken, exchangeURL string, exchangeOK bool, exchangeBodyJSON string) string {
		return fmt.Sprintf(`
			function fetch(url, opts) {
				__fetchCalls.push({ url: url, opts: opts || {} });
				if (url === "/auth/csrf") {
					return makePromise({
						ok: true,
						json: function() { return makePromise({ csrf_token: %q }, false); }
					}, false);
				}
				if (url === %q) {
					return makePromise({
						ok: %t,
						json: function() { return makePromise(%s, false); }
					}, false);
				}
				throw new Error("unexpected fetch url: " + url);
			}
		`, csrfToken, exchangeURL, exchangeOK, exchangeBodyJSON)
	}

	assertExchange := func(t *testing.T, vm *goja.Runtime, wantURL, wantCSRF, wantStatus string, wantBody map[string]string) {
		t.Helper()
		res, err := vm.RunString(`JSON.stringify({ calls: __fetchCalls, status: __elements["status"].textContent })`)
		if err != nil {
			t.Fatalf("inspect failed: %v", err)
		}
		var out struct {
			Calls  []fetchCall `json:"calls"`
			Status string      `json:"status"`
		}
		if err := json.Unmarshal([]byte(res.String()), &out); err != nil {
			t.Fatalf("unmarshal inspection result: %v (raw: %s)", err, res.String())
		}
		if len(out.Calls) != 2 {
			t.Fatalf("fetch call count = %d, want 2 (calls: %+v)", len(out.Calls), out.Calls)
		}
		if out.Calls[0].URL != "/auth/csrf" {
			t.Fatalf("first fetch url = %q, want /auth/csrf", out.Calls[0].URL)
		}
		exchange := out.Calls[1]
		if exchange.URL != wantURL {
			t.Fatalf("exchange fetch url = %q, want %q", exchange.URL, wantURL)
		}
		if exchange.Opts.Method != http.MethodPost {
			t.Fatalf("exchange method = %q, want %q", exchange.Opts.Method, http.MethodPost)
		}
		if gotCSRF := exchange.Opts.Headers[cfg.CSRF.HeaderName]; gotCSRF != wantCSRF {
			t.Fatalf("exchange header %q = %q, want %q", cfg.CSRF.HeaderName, gotCSRF, wantCSRF)
		}
		var body map[string]string
		if err := json.Unmarshal([]byte(exchange.Opts.Body), &body); err != nil {
			t.Fatalf("unmarshal exchange body: %v (raw: %q)", err, exchange.Opts.Body)
		}
		if len(body) != len(wantBody) {
			t.Fatalf("exchange body = %v, want %v", body, wantBody)
		}
		for k, wantVal := range wantBody {
			if body[k] != wantVal {
				t.Fatalf("exchange body[%q] = %q, want %q", k, body[k], wantVal)
			}
		}
		if out.Status != wantStatus {
			t.Fatalf("status = %q, want %q", out.Status, wantStatus)
		}
	}

	t.Run("verify click flow", func(t *testing.T) {
		vm := runScenario(
			t,
			"verify",
			"/auth/verify/email",
			"#token=verify-tok",
			buildFetchHarness("csrf-123", "/auth/verify", true, `{ ok: true }`),
		)
		if got := vm.Get("__replacedURL").String(); got != "/auth/verify/email" {
			t.Fatalf("replaceState url = %q, want /auth/verify/email", got)
		}
		if _, err := vm.RunString(`__listeners["action:click"]()`); err != nil {
			t.Fatalf("verify click failed: %v", err)
		}
		assertExchange(t, vm, "/auth/verify", "csrf-123", "Your email has been verified.", map[string]string{
			"token": "verify-tok",
		})
	})

	t.Run("password reset rejection flow", func(t *testing.T) {
		vm := runScenario(
			t,
			"reset",
			"/auth/password/reset",
			"#token=reset-tok",
			buildFetchHarness("csrf-456", "/auth/password/reset", false, `{ code: "PASSWORD_TOO_SHORT" }`),
		)
		if got := vm.Get("__replacedURL").String(); got != "/auth/password/reset" {
			t.Fatalf("replaceState url = %q, want /auth/password/reset", got)
		}
		if _, err := vm.RunString(`__listeners["reset-form:submit"]({ preventDefault: function() {} })`); err != nil {
			t.Fatalf("reset submit failed: %v", err)
		}
		assertExchange(t, vm, "/auth/password/reset", "csrf-456", "Your password does not meet the requirements.", map[string]string{
			"token":        "reset-tok",
			"new_password": "NewStrongPass#2026",
		})
	})

	t.Run("magic link success", func(t *testing.T) {
		vm := runScenario(
			t,
			"magic-link",
			"/auth/magic-link/verify",
			"#token=ml-tok",
			buildFetchHarness("csrf-789", "/auth/magic-link/verify", true, `{ ok: true }`),
		)
		if _, err := vm.RunString(`__listeners["action:click"]()`); err != nil {
			t.Fatalf("magic link click failed: %v", err)
		}
		assertExchange(t, vm, "/auth/magic-link/verify", "csrf-789", "You are now signed in.", map[string]string{
			"token": "ml-tok",
		})
	})

	t.Run("magic link 2FA handoff", func(t *testing.T) {
		vm := runScenario(
			t,
			"magic-link",
			"/auth/magic-link/verify",
			"#token=ml-tok",
			`
			function fetch(url, opts) {
				__fetchCalls.push({ url: url, opts: opts || {} });
				if (url === "/auth/csrf") {
					return makePromise({ ok: true, json: function() { return makePromise({ csrf_token: "csrf-2fa" }, false); } }, false);
				}
				if (url === "/auth/magic-link/verify") {
					return makePromise({ ok: true, json: function() { return makePromise({ two_factor_required: true, challenge_token: "chal-secret" }, false); } }, false);
				}
				if (url === "/auth/totp/verify") {
					return makePromise({ ok: true, json: function() { return makePromise({ ok: true }, false); } }, false);
				}
				throw new Error("unexpected fetch url: " + url);
			}
			`,
		)
		if _, err := vm.RunString(`__listeners["action:click"]()`); err != nil {
			t.Fatalf("magic link click failed: %v", err)
		}
		handoff, err := vm.RunString(`JSON.stringify({ hidden: __elements["totp-form"].hidden, status: __elements["status"].textContent })`)
		if err != nil {
			t.Fatalf("inspect handoff: %v", err)
		}
		var afterVerify struct {
			Hidden bool   `json:"hidden"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(handoff.String()), &afterVerify); err != nil {
			t.Fatalf("unmarshal handoff: %v", err)
		}
		if afterVerify.Hidden {
			t.Fatal("expected TOTP form to be shown")
		}
		if strings.Contains(afterVerify.Status, "chal-secret") {
			t.Fatal("challenge token leaked into the page")
		}

		if _, err := vm.RunString(`__elements["totp-code"].value = "123456"`); err != nil {
			t.Fatalf("set code: %v", err)
		}
		if _, err := vm.RunString(`__listeners["totp-form:submit"]({ preventDefault: function() {} })`); err != nil {
			t.Fatalf("totp submit failed: %v", err)
		}

		res, err := vm.RunString(`JSON.stringify({ calls: __fetchCalls, status: __elements["status"].textContent })`)
		if err != nil {
			t.Fatalf("inspect totp verify: %v", err)
		}
		var out struct {
			Calls  []fetchCall `json:"calls"`
			Status string      `json:"status"`
		}
		if err := json.Unmarshal([]byte(res.String()), &out); err != nil {
			t.Fatalf("unmarshal totp verify: %v", err)
		}
		if len(out.Calls) != 4 {
			t.Fatalf("fetch call count = %d, want 4", len(out.Calls))
		}
		totpCall := out.Calls[3]
		if totpCall.URL != "/auth/totp/verify" {
			t.Fatalf("totp fetch url = %q", totpCall.URL)
		}
		var body map[string]string
		if err := json.Unmarshal([]byte(totpCall.Opts.Body), &body); err != nil {
			t.Fatalf("unmarshal totp body: %v", err)
		}
		if body["challenge_token"] != "chal-secret" || body["code"] != "123456" {
			t.Fatalf("totp body = %v", body)
		}
		if out.Status != "You are now signed in." {
			t.Fatalf("status = %q, want signed-in message", out.Status)
		}
	})

	runTOTPResult := func(t *testing.T, totpOK bool, totpBody string) *goja.Runtime {
		t.Helper()
		vm := runScenario(
			t,
			"magic-link",
			"/auth/magic-link/verify",
			"#token=ml-tok",
			fmt.Sprintf(`
			function fetch(url, opts) {
				__fetchCalls.push({ url: url, opts: opts || {} });
				if (url === "/auth/csrf") {
					return makePromise({ ok: true, json: function() { return makePromise({ csrf_token: "csrf-2fa" }, false); } }, false);
				}
				if (url === "/auth/magic-link/verify") {
					return makePromise({ ok: true, json: function() { return makePromise({ two_factor_required: true, challenge_token: "chal-secret" }, false); } }, false);
				}
				if (url === "/auth/totp/verify") {
					return makePromise({ ok: %t, json: function() { return makePromise(%s, false); } }, false);
				}
				throw new Error("unexpected fetch url: " + url);
			}
			`, totpOK, totpBody),
		)
		if _, err := vm.RunString(`__listeners["action:click"]()`); err != nil {
			t.Fatalf("magic link click failed: %v", err)
		}
		if _, err := vm.RunString(`__elements["totp-code"].value = "123456"`); err != nil {
			t.Fatalf("set code: %v", err)
		}
		if _, err := vm.RunString(`__listeners["totp-form:submit"]({ preventDefault: function() {} })`); err != nil {
			t.Fatalf("totp submit failed: %v", err)
		}
		return vm
	}

	inspectTOTP := func(t *testing.T, vm *goja.Runtime) (hidden, disabled bool, status string) {
		t.Helper()
		res, err := vm.RunString(`JSON.stringify({ hidden: __elements["totp-form"].hidden, disabled: __elements["totp-code"].disabled === true, status: __elements["status"].textContent })`)
		if err != nil {
			t.Fatalf("inspect totp result: %v", err)
		}
		var out struct {
			Hidden   bool   `json:"hidden"`
			Disabled bool   `json:"disabled"`
			Status   string `json:"status"`
		}
		if err := json.Unmarshal([]byte(res.String()), &out); err != nil {
			t.Fatalf("unmarshal totp result: %v", err)
		}
		return out.Hidden, out.Disabled, out.Status
	}

	t.Run("magic link 2FA terminal error", func(t *testing.T) {
		vm := runTOTPResult(t, false, `{ code: "TWO_FACTOR_TOKEN_EXPIRED" }`)
		hidden, disabled, status := inspectTOTP(t, vm)
		if !hidden || !disabled {
			t.Fatalf("terminal error must hide and disable the form (hidden=%t disabled=%t)", hidden, disabled)
		}
		if !strings.Contains(status, "new magic link") {
			t.Fatalf("status = %q, want request-new-link message", status)
		}
		if strings.Contains(status, "chal-secret") {
			t.Fatal("challenge token leaked into the page")
		}
	})

	t.Run("magic link 2FA retryable error", func(t *testing.T) {
		vm := runTOTPResult(t, false, `{ code: "TOTP_CODE_INVALID" }`)
		hidden, disabled, status := inspectTOTP(t, vm)
		if hidden || disabled {
			t.Fatalf("retryable error must keep the form usable (hidden=%t disabled=%t)", hidden, disabled)
		}
		if !strings.Contains(status, "invalid or has expired") {
			t.Fatalf("status = %q, want invalid-code message", status)
		}
	})

	t.Run("missing fragment", func(t *testing.T) {
		vm := runScenario(t, "verify", "/auth/verify/email", "", `
			function fetch() { throw new Error("fetch should not be called"); }
		`)
		res, err := vm.RunString(`__elements["status"].textContent`)
		if err != nil {
			t.Fatalf("inspect failed: %v", err)
		}
		if res.String() == "" {
			t.Fatal("expected non-empty error status for missing token")
		}
	})
}

func TestEmailResetLink_PolicyRejectionIsNotTokenFailure(t *testing.T) {
	_, _, h, capture := setupTestEnv(t)

	if rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "resetpolicy@example.com",
		Password: "validpassword123",
	}); rec.Code != http.StatusOK {
		t.Fatalf("signup: expected 200, got %d", rec.Code)
	}
	if rec := executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: "resetpolicy@example.com",
	}); rec.Code != http.StatusOK {
		t.Fatalf("reset request: expected 200, got %d", rec.Code)
	}
	token := capture.nextResetToken(t)

	recShort := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       token,
		NewPassword: "short",
	})
	if recShort.Code != http.StatusBadRequest {
		t.Fatalf("short password: expected 400, got %d", recShort.Code)
	}
	if errResp := decodeResponseBody[autherr.Response](t, recShort); errResp.Code != autherr.CodePasswordTooShort {
		t.Fatalf("short password: code = %s, want %s", errResp.Code, autherr.CodePasswordTooShort)
	}

	// A policy rejection is not a token failure: the same token still resets.
	recValid := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       token,
		NewPassword: "newpassword123",
	})
	if recValid.Code != http.StatusOK {
		t.Fatalf("reset with accepted password: expected 200, got %d: %s", recValid.Code, recValid.Body.String())
	}

	recBadToken := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       strings.Repeat("0", 64),
		NewPassword: "newpassword123",
	})
	if recBadToken.Code != http.StatusBadRequest {
		t.Fatalf("bad token: expected 400, got %d", recBadToken.Code)
	}
	if errResp := decodeResponseBody[autherr.Response](t, recBadToken); errResp.Code != autherr.CodeInvalidToken {
		t.Fatalf("bad token: code = %s, want %s", errResp.Code, autherr.CodeInvalidToken)
	}
}

func TestEmailLinkLanding_NilAuthService(t *testing.T) {
	h := New(config.DefaultConfig(), nil)

	for _, path := range []string{"/auth/verify/email", "/auth/password/reset", "/auth/email-link.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: expected 404 without an auth service, got %d", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("%s: Content-Type = %q", path, got)
		}
	}
}

func TestEmailLinkRoutes_VerificationEmittedPathResolves(t *testing.T) {
	store, _, h, capture := setupTestEnv(t, func(c *config.Config) {
		c.Password.DisableEmailVerification = false
	})

	if rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "linkroute@example.com",
		Password: "validpassword123",
	}); rec.Code != http.StatusOK {
		t.Fatalf("signup: expected 200, got %d", rec.Code)
	}
	token := capture.nextVerificationToken(t)

	link := email.BuildVerificationURL("http://localhost:8080", token)
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse emitted link %q: %v", link, err)
	}
	if parsed.RawQuery != "" {
		t.Fatalf("emitted link carries a query: %q", parsed.RawQuery)
	}
	if strings.Contains(parsed.EscapedPath(), token) {
		t.Fatal("emitted link carries the token in the path")
	}
	if parsed.Fragment != "token="+token {
		t.Fatalf("fragment = %q, want token fragment", parsed.Fragment)
	}

	// A mail client sends only the path; the landing must resolve and stay inert.
	recGet := executeRequest(t, h, http.MethodGet, parsed.RequestURI(), nil)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET emitted link: expected 200, got %d", recGet.Code)
	}
	if strings.Contains(recGet.Body.String(), token) {
		t.Error("landing echoed the token")
	}

	// The GET must not consume the single-use token.
	recVerify := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{Token: token})
	if recVerify.Code != http.StatusOK {
		t.Fatalf("verify after GET: expected 200, got %d: %s", recVerify.Code, recVerify.Body.String())
	}
	recReplay := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{Token: token})
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("replay: expected 400, got %d", recReplay.Code)
	}
	if strings.Contains(recReplay.Body.String(), token) {
		t.Error("replay response echoed the token")
	}

	// Expired tokens fail on the POST while the landing stays generic.
	user, err := store.Users().GetByEmail(context.Background(), "linkroute@example.com")
	if err != nil {
		t.Fatalf("query user: %v", err)
	}
	expiredRaw, expiredHash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	expired := db.VerificationToken{
		TokenHash: expiredHash[:],
		UserID:    user.ID,
		ExpiresAt: time.Now().UTC().Add(-10 * time.Minute),
		CreatedAt: time.Now().UTC().Add(-20 * time.Minute),
	}
	if err := store.VerificationTokens().Create(context.Background(), &expired); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	expiredLink := email.BuildVerificationURL("http://localhost:8080", expiredRaw)
	parsedExpired, err := url.Parse(expiredLink)
	if err != nil {
		t.Fatalf("parse expired link: %v", err)
	}
	if rec := executeRequest(t, h, http.MethodGet, parsedExpired.RequestURI(), nil); rec.Code != http.StatusOK {
		t.Fatalf("GET expired link: expected 200, got %d", rec.Code)
	}
	recExpired := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{Token: expiredRaw})
	if recExpired.Code != http.StatusBadRequest {
		t.Fatalf("expired verify: expected 400, got %d", recExpired.Code)
	}
	if errResp := decodeResponseBody[autherr.Response](t, recExpired); errResp.Code != autherr.CodeTokenExpired {
		t.Errorf("expired verify: code = %s, want %s", errResp.Code, autherr.CodeTokenExpired)
	}
}

func TestEmailResetLink_EmittedPathResolves(t *testing.T) {
	_, _, h, capture := setupTestEnv(t)

	if rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "resetlink@example.com",
		Password: "validpassword123",
	}); rec.Code != http.StatusOK {
		t.Fatalf("signup: expected 200, got %d", rec.Code)
	}
	if rec := executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: "resetlink@example.com",
	}); rec.Code != http.StatusOK {
		t.Fatalf("reset request: expected 200, got %d", rec.Code)
	}
	token := capture.nextResetToken(t)

	link := email.BuildResetURL("http://localhost:8080", token)
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse emitted link %q: %v", link, err)
	}
	if parsed.RawQuery != "" {
		t.Fatalf("emitted link carries a query: %q", parsed.RawQuery)
	}
	if parsed.Fragment != "token="+token {
		t.Fatalf("fragment = %q, want token fragment", parsed.Fragment)
	}

	recGet := executeRequest(t, h, http.MethodGet, parsed.RequestURI(), nil)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET emitted link: expected 200, got %d", recGet.Code)
	}
	if strings.Contains(recGet.Body.String(), token) {
		t.Error("landing echoed the token")
	}
	if !strings.Contains(recGet.Body.String(), `name="new_password"`) {
		t.Error("reset landing must collect the new password")
	}

	recReset := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       token,
		NewPassword: "newpassword123",
	})
	if recReset.Code != http.StatusOK {
		t.Fatalf("reset after GET: expected 200, got %d: %s", recReset.Code, recReset.Body.String())
	}
	recReplay := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       token,
		NewPassword: "anotherpassword123",
	})
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("replay: expected 400, got %d", recReplay.Code)
	}
}

type mockFlusherRecorder struct {
	*httptest.ResponseRecorder
	flushed bool
}

func (m *mockFlusherRecorder) Flush() {
	m.flushed = true
	m.ResponseRecorder.Flush()
}

type nonFlusherRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (n *nonFlusherRecorder) Header() http.Header {
	if n.header == nil {
		n.header = make(http.Header)
	}
	return n.header
}

func (n *nonFlusherRecorder) Write(b []byte) (int, error) {
	return n.body.Write(b)
}

func (n *nonFlusherRecorder) WriteHeader(statusCode int) {
	n.code = statusCode
}

func TestResponseInterceptor_UnwrapAndFlush(t *testing.T) {
	rec := &mockFlusherRecorder{ResponseRecorder: httptest.NewRecorder()}
	ri := &responseInterceptor{ResponseWriter: rec}

	if unwrapped := ri.Unwrap(); unwrapped != rec {
		t.Fatalf("expected Unwrap to return underlying writer %v, got %v", rec, unwrapped)
	}

	ri.Flush()
	if !rec.flushed {
		t.Fatalf("expected Flush() to call underlying flusher Flush()")
	}
	if !ri.headerWritten {
		t.Fatalf("expected headerWritten to be true after Flush")
	}
	if ri.statusCode != http.StatusOK {
		t.Fatalf("expected statusCode 200, got %d", ri.statusCode)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected underlying code 200, got %d", rec.Code)
	}

	// Non-flusher underlying writer should be a no-op
	nf := &nonFlusherRecorder{}
	riNF := &responseInterceptor{ResponseWriter: nf}
	riNF.Flush()
	if riNF.headerWritten {
		t.Fatalf("expected headerWritten to remain false on non-flusher")
	}
	if riNF.statusCode != 0 {
		t.Fatalf("expected statusCode to remain 0, got %d", riNF.statusCode)
	}

	// Buffered 404 without JSON should not commit or flush
	rec404 := &mockFlusherRecorder{ResponseRecorder: httptest.NewRecorder()}
	ri404 := &responseInterceptor{ResponseWriter: rec404}
	ri404.WriteHeader(http.StatusNotFound)
	ri404.Flush()
	if ri404.headerWritten {
		t.Fatalf("expected headerWritten to remain false for buffered 404")
	}
	if rec404.flushed {
		t.Fatalf("expected no flush for buffered 404")
	}

	// 404 with JSON Content-Type should commit and flush
	recJSON := &mockFlusherRecorder{ResponseRecorder: httptest.NewRecorder()}
	riJSON := &responseInterceptor{ResponseWriter: recJSON}
	riJSON.Header().Set("Content-Type", "application/json")
	riJSON.WriteHeader(http.StatusNotFound)
	riJSON.Flush()
	if !riJSON.headerWritten {
		t.Fatalf("expected headerWritten to be true for JSON 404")
	}
	if !recJSON.flushed {
		t.Fatalf("expected flush for JSON 404")
	}
	if recJSON.Code != http.StatusNotFound {
		t.Fatalf("expected underlying code 404, got %d", recJSON.Code)
	}
}

func TestHandler_WithStore_DoesNotAutoMountSessionOrTOTP(t *testing.T) {
	store := memstore.New()
	cfg := config.DefaultConfig()

	t.Run("WithStore alone only wires pinger", func(t *testing.T) {
		h := New(cfg, nil, WithStore(store))

		reqHealth := httptest.NewRequest(http.MethodGet, "/health", nil)
		recHealth := httptest.NewRecorder()
		h.ServeHTTP(recHealth, reqHealth)
		if recHealth.Code != http.StatusOK {
			t.Fatalf("GET /health status = %d; want 200", recHealth.Code)
		}

		reqSession := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
		recSession := httptest.NewRecorder()
		h.ServeHTTP(recSession, reqSession)
		if recSession.Code != http.StatusNotFound {
			t.Errorf("expected unmounted session route to return 404, got %d", recSession.Code)
		}

		reqTOTP := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
		reqTOTP.Header.Set("Content-Type", "application/json")
		recTOTP := httptest.NewRecorder()
		h.ServeHTTP(recTOTP, reqTOTP)
		if recTOTP.Code != http.StatusNotFound {
			t.Errorf("expected unmounted TOTP route to return 404, got %d", recTOTP.Code)
		}
	})

	t.Run("explicitly injected session and TOTP services mount routes", func(t *testing.T) {
		sessSvc, err := session.NewServiceWithStore(store, &cfg)
		if err != nil {
			t.Fatalf("session.NewServiceWithStore: %v", err)
		}
		h := New(cfg, nil,
			WithStore(store),
			WithSessionService(sessSvc),
			WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
			WithTOTPService(&mockTotpService{}),
		)

		reqSession := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
		recSession := httptest.NewRecorder()
		h.ServeHTTP(recSession, reqSession)
		if recSession.Code == http.StatusNotFound {
			t.Errorf("expected session route to be mounted, got 404")
		}

		reqTOTP := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
		reqTOTP.Header.Set("Content-Type", "application/json")
		recTOTP := httptest.NewRecorder()
		h.ServeHTTP(recTOTP, reqTOTP)
		if recTOTP.Code == http.StatusNotFound {
			t.Errorf("expected TOTP route to be mounted, got 404")
		}
	})
}

func TestHandler_PureAssembler_LimitersAndZeroValue(t *testing.T) {
	t.Run("zero-value Handler with mux serves without middleware chain", func(t *testing.T) {
		h := &Handler{mux: http.NewServeMux()}
		req := httptest.NewRequest(http.MethodGet, "/missing", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("New does not implement Close or construct limiters", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimit.OAuthIPMax = 5
		cfg.RateLimit.OAuthWindow = time.Minute
		cfg.TOTP.MaxAttemptsPerWindow = 5
		cfg.TOTP.AttemptWindow = time.Minute

		h := New(cfg, nil, WithStore(memstore.New()), WithTOTPService(&mockTotpService{}))
		if _, ok := any(h).(interface{ Close() }); ok {
			t.Fatal("expected pure assembler Handler not to implement Close()")
		}
		if h.oauthIPLimiter != nil {
			t.Fatal("expected nil oauthIPLimiter when omitted")
		}
		if h.totpLimiter != nil {
			t.Fatal("expected nil totpLimiter when omitted")
		}
	})

	t.Run("injected limiters are preserved", func(t *testing.T) {
		cfg := config.DefaultConfig()
		injectedOAuth := ratelimit.NewLimiter(time.Minute, 5)
		defer injectedOAuth.Close()
		injectedTOTP := ratelimit.NewLimiter(time.Minute, 5)
		defer injectedTOTP.Close()

		h := New(cfg, nil,
			WithStore(memstore.New()),
			WithRateLimiters(ratelimit.RateLimiters{
				OAuthIP: injectedOAuth,
				TOTP:    injectedTOTP,
			}),
		)
		if h.oauthIPLimiter != injectedOAuth {
			t.Fatal("expected injected oauthIPLimiter to be preserved")
		}
		if h.totpLimiter != injectedTOTP {
			t.Fatal("expected injected totpLimiter to be preserved")
		}
	})
}

func TestNewHandler_TypedNilDependencies(t *testing.T) {
	t.Run("typed-nil WithPinger falls back to WithStore", func(t *testing.T) {
		cfg := config.DefaultConfig()
		var nilPinger *pingStore

		h := New(cfg, nil, WithPinger(nilPinger), WithStore(memstore.New()))

		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /health status = %d; want 200", rec.Code)
		}
	})

	t.Run("typed-nil WithTOTPService does not mount TOTP routes", func(t *testing.T) {
		cfg := config.DefaultConfig()
		var nilTOTP *mockTotpService

		h := New(cfg, nil, WithTOTPService(nilTOTP))

		if h.totpSvc != nil {
			t.Fatalf("expected nil totpSvc, got %v", h.totpSvc)
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST /auth/totp/verify status = %d; want 404", rec.Code)
		}
	})

	t.Run("storeless WithTOTPService mounts routes with nil totpLimiter", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.TOTP.MaxAttemptsPerWindow = 5
		cfg.TOTP.AttemptWindow = time.Minute

		h := New(cfg, nil, WithTOTPService(&mockTotpService{}))

		if h.totpLimiter != nil {
			t.Fatal("expected nil totpLimiter when omitted")
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusNotFound {
			t.Fatal("expected TOTP route to be mounted")
		}
	})
}

func TestNew_TypedNilLimitersNormalized(t *testing.T) {
	t.Parallel()

	var typedNil *ratelimit.Limiter
	h := New(
		config.DefaultConfig(),
		nil,
		WithRateLimiters(ratelimit.RateLimiters{
			Login:    typedNil,
			Reset:    typedNil,
			Signup:   typedNil,
			LoginIP:  typedNil,
			ResetIP:  typedNil,
			SignupIP: typedNil,
			OAuthIP:  typedNil,
			TOTP:     typedNil,
		}),
	)

	limiters := []ratelimit.RateLimiter{
		h.loginLimiter,
		h.signupLimiter,
		h.resetLimiter,
		h.loginIPLimiter,
		h.signupIPLimiter,
		h.resetIPLimiter,
		h.oauthIPLimiter,
		h.totpLimiter,
	}
	for i, l := range limiters {
		if l != nil {
			t.Errorf("limiter[%d] = %v, want untyped nil", i, l)
		}
	}
}

// identityLimiter is a comparable limiter instance used to assert that each
// option field receives exactly one struct field by identity.
type identityLimiter struct{ name string }

func (*identityLimiter) Allow(string) bool               { return true }
func (*identityLimiter) Reset(string)                    {}
func (*identityLimiter) RetryAfter(string) time.Duration { return 0 }
func (l *identityLimiter) String() string                { return l.name }

// distinctRateLimiters returns one distinct sentinel instance per field.
func distinctRateLimiters() ratelimit.RateLimiters {
	newLimiter := func(name string) ratelimit.RateLimiter {
		return &identityLimiter{name: name}
	}
	return ratelimit.RateLimiters{
		Login:             newLimiter("Login"),
		LoginIP:           newLimiter("LoginIP"),
		Signup:            newLimiter("Signup"),
		SignupIP:          newLimiter("SignupIP"),
		Reset:             newLimiter("Reset"),
		ResetIP:           newLimiter("ResetIP"),
		Resend:            newLimiter("Resend"),
		ResendIP:          newLimiter("ResendIP"),
		Profile:           newLimiter("Profile"),
		ProfileIP:         newLimiter("ProfileIP"),
		Delete:            newLimiter("Delete"),
		DeleteIP:          newLimiter("DeleteIP"),
		Session:           newLimiter("Session"),
		SessionIP:         newLimiter("SessionIP"),
		Logout:            newLimiter("Logout"),
		LogoutIP:          newLimiter("LogoutIP"),
		OAuthIP:           newLimiter("OAuthIP"),
		TOTP:              newLimiter("TOTP"),
		MagicLink:         newLimiter("MagicLink"),
		MagicLinkIP:       newLimiter("MagicLinkIP"),
		PasskeyRegister:   newLimiter("PasskeyRegister"),
		PasskeyRegisterIP: newLimiter("PasskeyRegisterIP"),
		Audit:             newLimiter("Audit"),
		AuditIP:           newLimiter("AuditIP"),
	}
}

type limiterField struct {
	name string
	got  ratelimit.RateLimiter
	want ratelimit.RateLimiter
}

func assertLimiterFields(t *testing.T, fields []limiterField) {
	t.Helper()
	for _, f := range fields {
		if f.got != f.want {
			t.Errorf("%s = %v, want %v", f.name, f.got, f.want)
		}
	}
}

func TestWithRateLimiters_MapsEveryField(t *testing.T) {
	t.Parallel()

	l := distinctRateLimiters()
	h := New(config.DefaultConfig(), nil, WithStore(memstore.New()), WithRateLimiters(l))

	tests := []limiterField{
		{"loginLimiter", h.loginLimiter, l.Login},
		{"loginIPLimiter", h.loginIPLimiter, l.LoginIP},
		{"signupLimiter", h.signupLimiter, l.Signup},
		{"signupIPLimiter", h.signupIPLimiter, l.SignupIP},
		{"resetLimiter", h.resetLimiter, l.Reset},
		{"resetIPLimiter", h.resetIPLimiter, l.ResetIP},
		{"resendLimiter", h.resendLimiter, l.Resend},
		{"resendIPLimiter", h.resendIPLimiter, l.ResendIP},
		{"profileLimiter", h.profileLimiter, l.Profile},
		{"profileIPLimiter", h.profileIPLimiter, l.ProfileIP},
		{"deleteLimiter", h.deleteLimiter, l.Delete},
		{"deleteIPLimiter", h.deleteIPLimiter, l.DeleteIP},
		{"sessionLimiter", h.sessionLimiter, l.Session},
		{"sessionIPLimiter", h.sessionIPLimiter, l.SessionIP},
		{"logoutLimiter", h.logoutLimiter, l.Logout},
		{"logoutIPLimiter", h.logoutIPLimiter, l.LogoutIP},
		{"oauthIPLimiter", h.oauthIPLimiter, l.OAuthIP},
		{"totpLimiter", h.totpLimiter, l.TOTP},
		{"magicLinkLimiter", h.magicLinkLimiter, l.MagicLink},
		{"magicLinkIPLimiter", h.magicLinkIPLimiter, l.MagicLinkIP},
		{"passkeyRegisterLimiter", h.passkeyRegisterLimiter, l.PasskeyRegister},
		{"passkeyRegisterIPLimiter", h.passkeyRegisterIPLimiter, l.PasskeyRegisterIP},
		{"auditLimiter", h.auditLimiter, l.Audit},
		{"auditIPLimiter", h.auditIPLimiter, l.AuditIP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = %v, want %v", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestSubHandlerRateLimiterOptions_MapEveryField(t *testing.T) {
	t.Parallel()

	l := distinctRateLimiters()
	tests := []struct {
		name   string
		fields func() []limiterField
	}{
		{
			name: "WithAuthRateLimiters",
			fields: func() []limiterField {
				h := NewAuthHandler(nil, WithAuthRateLimiters(l))
				return []limiterField{
					{"loginLimiter", h.loginLimiter, l.Login},
					{"loginIPLimiter", h.loginIPLimiter, l.LoginIP},
					{"signupLimiter", h.signupLimiter, l.Signup},
					{"signupIPLimiter", h.signupIPLimiter, l.SignupIP},
					{"resetLimiter", h.resetLimiter, l.Reset},
					{"resetIPLimiter", h.resetIPLimiter, l.ResetIP},
					{"resendLimiter", h.resendLimiter, l.Resend},
					{"resendIPLimiter", h.resendIPLimiter, l.ResendIP},
					{"logoutLimiter", h.logoutLimiter, l.Logout},
					{"logoutIPLimiter", h.logoutIPLimiter, l.LogoutIP},
				}
			},
		},
		{
			name: "WithUserRateLimiters",
			fields: func() []limiterField {
				h := NewUserHandler(nil, nil, WithUserRateLimiters(l))
				return []limiterField{
					{"profileLimiter", h.profileLimiter, l.Profile},
					{"profileIPLimiter", h.profileIPLimiter, l.ProfileIP},
					{"deleteLimiter", h.deleteLimiter, l.Delete},
					{"deleteIPLimiter", h.deleteIPLimiter, l.DeleteIP},
				}
			},
		},
		{
			name: "WithSessionHandlerRateLimiters",
			fields: func() []limiterField {
				h := NewSessionHandler(nil, nil, WithSessionHandlerRateLimiters(l))
				return []limiterField{
					{"sessionLimiter", h.sessionLimiter, l.Session},
					{"sessionIPLimiter", h.sessionIPLimiter, l.SessionIP},
				}
			},
		},
		{
			name: "WithPasskeyHandlerRateLimiters",
			fields: func() []limiterField {
				h := NewPasskeyHandler(nil, nil, nil, nil, nil,
					WithPasskeyHandlerRateLimiters(l))
				return []limiterField{
					{"registerLimiter", h.registerLimiter, l.PasskeyRegister},
					{"registerIPLimiter", h.registerIPLimiter, l.PasskeyRegisterIP},
				}
			},
		},
		{
			name: "WithAuditHandlerRateLimiters",
			fields: func() []limiterField {
				h := NewAuditHandler(nil, WithAuditHandlerRateLimiters(l))
				return []limiterField{
					{"limiter", h.limiter, l.Audit},
					{"ipLimiter", h.ipLimiter, l.AuditIP},
				}
			},
		},
		{
			name: "WithMagicLinkHandlerRateLimiters",
			fields: func() []limiterField {
				h := NewMagicLinkHandler(nil, WithMagicLinkHandlerRateLimiters(l))
				return []limiterField{
					{"emailLimiter", h.emailLimiter, l.MagicLink},
					{"ipLimiter", h.ipLimiter, l.MagicLinkIP},
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertLimiterFields(t, tt.fields())
		})
	}
}

func TestNew_CSRFRegistrationMatrix(t *testing.T) {
	newPasskey := func(t *testing.T, cfg config.Config) passkey.Service {
		t.Helper()
		store := memstore.New()
		auditSvc, err := audit.NewService(store)
		if err != nil {
			t.Fatalf("audit.NewService: %v", err)
		}
		svc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
		if err != nil {
			t.Fatalf("passkey.NewService: %v", err)
		}
		return svc
	}
	newCfg := func() config.Config {
		cfg := config.DefaultConfig()
		cfg.WebAuthn = config.WebAuthnConfig{
			Enabled:          true,
			RPID:             "localhost",
			RPDisplayName:    "Test App",
			RPOrigins:        []string{"http://localhost:8080"},
			ChallengeTTL:     5 * time.Minute,
			UserVerification: "preferred",
		}
		return cfg
	}
	assertShared := func(t *testing.T, h *Handler, want int) {
		t.Helper()
		for _, path := range []string{"/auth/csrf"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != want {
				t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
				continue
			}
			if want == http.StatusOK {
				var body struct {
					CSRFToken string `json:"csrf_token"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Errorf("GET %s decode: %v", path, err)
				} else if body.CSRFToken == "" {
					t.Errorf("GET %s empty csrf_token", path)
				}
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/email-link.js", nil))
		if rec.Code != want {
			t.Errorf("GET /auth/email-link.js = %d, want %d", rec.Code, want)
		}
	}

	cells := []struct {
		name    string
		auth    bool
		magic   bool
		passkey bool
	}{
		{name: "A0M0P0"},
		{name: "A0M0P1", passkey: true},
		{name: "A0M1P0", magic: true},
		{name: "A0M1P1", magic: true, passkey: true},
		{name: "A1M0P0", auth: true},
		{name: "A1M0P1", auth: true, passkey: true},
		{name: "A1M1P0", auth: true, magic: true},
		{name: "A1M1P1", auth: true, magic: true, passkey: true},
	}
	for _, tc := range cells {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newCfg()
			var authSvc auth.Service
			if tc.auth {
				authSvc = &mockAuthService{}
			}
			opts := []Option{}
			if tc.magic {
				opts = append(opts, WithMagicLinkService(&stubMagicLinkService{}))
			}
			if tc.passkey {
				opts = append(opts, WithPasskeyService(newPasskey(t, cfg)))
			}
			h := New(cfg, authSvc, opts...)
			want := http.StatusOK
			if !tc.auth && !tc.magic && !tc.passkey {
				want = http.StatusNotFound
			}
			assertShared(t, h, want)
		})
	}

	t.Run("typed-nil auth with magic", func(t *testing.T) {
		var nilAuth *mockAuthService
		h := New(newCfg(), nilAuth, WithMagicLinkService(&stubMagicLinkService{}))
		assertShared(t, h, http.StatusOK)
	})

	t.Run("typed-nil magic with passkey", func(t *testing.T) {
		cfg := newCfg()
		var nilMagic *stubMagicLinkService
		h := New(cfg, nil,
			WithMagicLinkService(nilMagic),
			WithPasskeyService(newPasskey(t, cfg)),
		)
		assertShared(t, h, http.StatusOK)
	})

	t.Run("typed-nil magic alone", func(t *testing.T) {
		var nilMagic *stubMagicLinkService
		h := New(newCfg(), nil, WithMagicLinkService(nilMagic))
		assertShared(t, h, http.StatusNotFound)
	})

	t.Run("nil passkey option", func(t *testing.T) {
		var nilPasskey passkey.Service
		h := New(newCfg(), nil, WithPasskeyService(nilPasskey))
		assertShared(t, h, http.StatusNotFound)
	})
}

func TestHandler_PasskeyRegisterLimiterWiring(t *testing.T) {
	t.Parallel()
	store := memstore.New()
	cfg := config.DefaultConfig()
	cfg.WebAuthn = config.WebAuthnConfig{
		Enabled:          true,
		RPID:             "localhost",
		RPDisplayName:    "Test App",
		RPOrigins:        []string{"http://localhost:8080"},
		ChallengeTTL:     5 * time.Minute,
		UserVerification: "preferred",
	}
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	pkSvc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
	if err != nil {
		t.Fatalf("passkey.NewService: %v", err)
	}
	registerLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer registerLimiter.Close()
	h := New(
		cfg,
		nil,
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
		WithPasskeyService(pkSvc),
		WithRateLimiters(ratelimit.RateLimiters{PasskeyRegister: registerLimiter}),
	)
	user := &db.User{
		ID:        uuid.New(),
		Email:     "carol@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("Users().Create: %v", err)
	}
	_, token, err := sessSvc.CreateSession(
		context.Background(), user.ID, user.CredentialVersion,
		db.SessionTypeBearer, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	doReq := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(
			http.MethodPost, "/auth/passkeys/register/begin", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := doReq(); rec.Code != http.StatusOK {
		t.Fatalf("first register/begin = %d, want 200: %s",
			rec.Code, rec.Body.String())
	}
	rec := doReq()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second register/begin = %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
}
