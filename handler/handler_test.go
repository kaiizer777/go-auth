package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/ratelimit"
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
	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: true}))
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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
	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: false}))
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"DATABASE_UNAVAILABLE","message":"database unavailable"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_HealthEndpoint_NilDB(t *testing.T) {
	cfg := config.DefaultConfig()
	h, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", got)
	}
	wantBody := `{"code":"DATABASE_UNAVAILABLE","message":"database unavailable"}`
	if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
		t.Errorf("expected body %q, got %q", wantBody, body)
	}
}

func TestNewHandler_HealthEndpoint_MethodNotAllowed(t *testing.T) {
	cfg := config.DefaultConfig()
	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: true}))
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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

func TestNewHandler_NotFound(t *testing.T) {
	cfg := config.DefaultConfig()
	h, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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

	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: true}))
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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
	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: true}))
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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
	h, err := New(cfg, nil, WithPinger(&pingStore{healthy: true})) // authSvc is nil
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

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
		"/auth/password/reset-request",
		"/auth/password/reset",
		"/api/auth/signup",
		"/api/auth/login",
		"/api/auth/logout",
		"/api/auth/verify-email",
		"/api/auth/request-password-reset",
		"/api/auth/reset-password",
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

func TestHandler_WithStore_MountsSessionAndTOTPRoutes(t *testing.T) {
	store := memstore.New()

	keyring := "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x2a}, 32))
	tests := []struct {
		name          string
		encryptionKey string
		keyring       string
		wantTOTP      bool
	}{
		{name: "encryption key only", encryptionKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", wantTOTP: true},
		{name: "keyring only", keyring: keyring, wantTOTP: true},
		{name: "both surfaces", encryptionKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", keyring: keyring, wantTOTP: true},
		{name: "neither surface"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.TOTP.EncryptionKey = tt.encryptionKey
			cfg.TOTP.Keyring = tt.keyring

			h, err := New(cfg, nil, WithStore(store))
			if err != nil {
				t.Fatalf("handler.New: %v", err)
			}

			// Verify session route is mounted (should return 401 Unauthorized, not 404)
			reqSession := httptest.NewRequest(http.MethodGet, "/auth/sessions", nil)
			recSession := httptest.NewRecorder()
			h.ServeHTTP(recSession, reqSession)
			if recSession.Code == http.StatusNotFound {
				t.Errorf("expected session route to be mounted, got 404")
			}

			// TOTP is mounted exactly when a key surface is configured.
			reqTOTP := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
			reqTOTP.Header.Set("Content-Type", "application/json")
			recTOTP := httptest.NewRecorder()
			h.ServeHTTP(recTOTP, reqTOTP)
			if got := recTOTP.Code != http.StatusNotFound; got != tt.wantTOTP {
				t.Errorf("TOTP route mounted = %v (status %d), want %v", got, recTOTP.Code, tt.wantTOTP)
			}
		})
	}
}

func TestHandler_LimiterLifecycle_OwnedVsInjected(t *testing.T) {
	t.Run("nil handler close is safe", func(t *testing.T) {
		var h *Handler
		h.Close()
		var ch *closeableHandler
		ch.Close()
	})

	t.Run("no totpLimiter created when TOTP is unconfigured", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 0
		cfg.TOTP.MaxAttemptsPerWindow = 5
		cfg.RateLimitCleanupTick = 0

		h, err := New(cfg, nil, WithStore(memstore.New()))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		ch := h.(*closeableHandler)
		defer ch.Close()

		if ch.h.totpLimiter != nil {
			t.Fatal("expected nil totpLimiter when TOTP is unconfigured")
		}
		if len(ch.h.ownedLimiters) != 0 {
			t.Fatalf("ownedLimiters = %d; want 0", len(ch.h.ownedLimiters))
		}
	})

	t.Run("owned limiters are tracked and idempotently closed", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 5
		cfg.RateLimitOAuthWindow = time.Minute
		cfg.TOTP.EncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		cfg.TOTP.MaxAttemptsPerWindow = 5
		cfg.TOTP.AttemptWindow = time.Minute
		cfg.RateLimitCleanupTick = 0

		h, err := New(cfg, nil, WithStore(memstore.New()))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		closer, ok := h.(interface{ Close() })
		if !ok {
			t.Fatal("expected handler.New to return a handler implementing Close()")
		}
		ch := h.(*closeableHandler)
		if len(ch.h.ownedLimiters) != 2 {
			t.Fatalf("ownedLimiters = %d; want 2", len(ch.h.ownedLimiters))
		}
		closer.Close()
		closer.Close()
	})

	t.Run("injected limiters are not owned by Handler", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 5
		cfg.TOTP.EncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		cfg.TOTP.MaxAttemptsPerWindow = 5

		injectedOAuth := ratelimit.NewLimiter(time.Minute, 5)
		defer injectedOAuth.Close()
		injectedTOTP := ratelimit.NewLimiter(time.Minute, 5)
		defer injectedTOTP.Close()

		h, err := New(cfg, nil,
			WithStore(memstore.New()),
			WithOAuthIPLimiters(injectedOAuth),
			WithTOTPLimiter(injectedTOTP),
		)
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		ch := h.(*closeableHandler)
		if len(ch.h.ownedLimiters) != 0 {
			t.Fatalf("expected 0 ownedLimiters when caller injects limiters, got %d", len(ch.h.ownedLimiters))
		}
		if ch.h.oauthIPLimiter != injectedOAuth {
			t.Fatal("expected injected oauthIPLimiter to be preserved")
		}
		if ch.h.totpLimiter != injectedTOTP {
			t.Fatal("expected injected totpLimiter to be preserved")
		}
		ch.Close()
	})
}

func TestNewHandler_TypedNilDependenciesAndStorelessTOTP(t *testing.T) {
	t.Run("typed-nil WithPinger falls back to WithStore", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 0
		cfg.RateLimitCleanupTick = 0
		var nilPinger *pingStore

		h, err := New(cfg, nil, WithPinger(nilPinger), WithStore(memstore.New()))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		defer h.(*closeableHandler).Close()

		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /health status = %d; want 200", rec.Code)
		}
	})

	t.Run("typed-nil WithTOTPService does not mount TOTP routes", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 0
		cfg.RateLimitCleanupTick = 0
		var nilTOTP *mockTotpService

		h, err := New(cfg, nil, WithTOTPService(nilTOTP))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		ch := h.(*closeableHandler)
		defer ch.Close()

		if ch.h.totpSvc != nil {
			t.Fatalf("expected nil totpSvc, got %v", ch.h.totpSvc)
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/verify", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST /auth/totp/verify status = %d; want 404", rec.Code)
		}
	})

	t.Run("storeless WithTOTPService creates totpLimiter", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimitOAuthIPMax = 0
		cfg.TOTP.MaxAttemptsPerWindow = 5
		cfg.TOTP.AttemptWindow = time.Minute
		cfg.RateLimitCleanupTick = 0

		h, err := New(cfg, nil, WithTOTPService(&mockTotpService{}))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		ch := h.(*closeableHandler)
		defer ch.Close()

		if ch.h.totpLimiter == nil {
			t.Fatal("expected non-nil totpLimiter for storeless WithTOTPService")
		}
		if len(ch.h.ownedLimiters) != 1 {
			t.Fatalf("ownedLimiters = %d; want 1", len(ch.h.ownedLimiters))
		}
	})
}
