package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	goauth "github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/config"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

func TestMagicLinkIntegration_FullFlowAndEdgeCases(t *testing.T) {
	t.Parallel()

	dsn := fmt.Sprintf("file:ml_int_%d_%s?mode=memory&cache=shared", time.Now().UnixNano(), uuid.NewString())
	database, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if sqlDB, err := database.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New: %v", err)
	}
	if err := database.AutoMigrate(
		&gormstore.User{},
		&gormstore.Session{},
		&gormstore.MagicLinkToken{},
		&gormstore.AuditLog{},
		&gormstore.ClaimedEmail{},
		&gormstore.VerificationToken{},
		&gormstore.OAuthAccount{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	var capturedToken string
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.DisableAsyncEmailDispatch = true
	cfg.MagicLink.Enabled = true
	cfg.EmailHooks.SendMagicLinkEmail = func(_ context.Context, _, token string) error {
		capturedToken = token
		return nil
	}

	a, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	if _, err := a.AuthService().Signup(context.Background(), auth.SignupRequest{
		Email:    "bob@example.com",
		Password: "CorrectHorseBatteryStaple!99",
	}); err != nil {
		t.Fatalf("Signup: %v", err)
	}

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	a.Handler().ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/csrf: %d", csrfRec.Code)
	}
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(csrfRec.Body).Decode(&csrfBody); err != nil {
		t.Fatalf("decode csrf: %v", err)
	}
	csrfCookies := csrfRec.Result().Cookies()

	postJSON := func(path string, payload any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(cfg.CSRF.HeaderName, csrfBody.CSRFToken)
		for _, c := range csrfCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}

	// 1. Initiate magic link.
	if w := postJSON("/auth/magic-link", map[string]string{"email": "bob@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("POST /auth/magic-link: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if capturedToken == "" {
		t.Fatal("expected magic link token to be sent")
	}

	// 2. GET /auth/magic-link/verify serves static shell without consuming token.
	getReq := httptest.NewRequest(http.MethodGet, "/auth/magic-link/verify", nil)
	getRec := httptest.NewRecorder()
	a.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/magic-link/verify: expected 200, got %d", getRec.Code)
	}
	if cc := getRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	if !strings.Contains(getRec.Body.String(), `data-flow="magic-link"`) {
		t.Fatalf("expected magic-link shell")
	}

	// 3. Concurrent double-redemption: only one succeeds.
	var successes atomic.Int32
	var sessionCookies []*http.Cookie
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := postJSON("/auth/magic-link/verify", map[string]string{"token": capturedToken})
			if w.Code == http.StatusOK {
				successes.Add(1)
				mu.Lock()
				sessionCookies = w.Result().Cookies()
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 successful redemption, got %d", successes.Load())
	}

	// 4. Authenticated session works with the issued cookie.
	sessReq := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	for _, c := range sessionCookies {
		sessReq.AddCookie(c)
	}
	sessRec := httptest.NewRecorder()
	a.Handler().ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/session: expected 200, got %d: %s", sessRec.Code, sessRec.Body.String())
	}

	// 5. Invalid token fails.
	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": "invalid-token"}); w.Code == http.StatusOK {
		t.Fatalf("expected non-200 for invalid token, got 200")
	}

	// 6. A link minted for one address cannot verify another.
	capturedToken = ""
	if w := postJSON("/auth/magic-link", map[string]string{"email": "bob@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("second POST /auth/magic-link: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	moved, err := store.Users().GetByEmail(context.Background(), "bob@example.com")
	if err != nil {
		t.Fatalf("GetByEmail: %v", err)
	}
	moved.Email = "moved@example.com"
	moved.EmailVerified = false
	if err := store.Users().Update(context.Background(), moved); err != nil {
		t.Fatalf("Users().Update: %v", err)
	}
	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": capturedToken}); w.Code == http.StatusOK {
		t.Fatalf("expected non-200 after address change, got 200")
	}
}
