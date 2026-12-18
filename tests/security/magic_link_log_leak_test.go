package security_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	goauth "github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/config"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

func TestMagicLinkNoRawTokenInLogs(t *testing.T) {
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	database, err := gorm.Open(sqlite.Open("file:ml_sec_log_leak?mode=memory&cache=shared"), &gorm.Config{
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
		Email:    "alice@example.com",
		Password: "CorrectHorseBatteryStaple!99",
	}); err != nil {
		t.Fatalf("Signup: %v", err)
	}

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	a.Handler().ServeHTTP(csrfRec, csrfReq)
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

	if w := postJSON("/auth/magic-link", map[string]string{"email": "alice@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("initiate: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if capturedToken == "" {
		t.Fatal("expected magic link token to be captured")
	}

	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": capturedToken}); w.Code != http.StatusOK {
		t.Fatalf("verify: expected 200, got %d: %s\nlogs:\n%s", w.Code, w.Body.String(), sink.String())
	}

	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": capturedToken}); w.Code == http.StatusOK {
		t.Fatalf("replay: expected non-200, got 200")
	}

	bogusToken := "bogus-secret-token-never-log-me"
	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": bogusToken}); w.Code == http.StatusOK {
		t.Fatalf("invalid: expected non-200, got 200")
	}

	logs := sink.String()
	if strings.Contains(logs, capturedToken) {
		t.Fatalf("raw magic link token leaked in slog output")
	}
	if strings.Contains(logs, bogusToken) {
		t.Fatalf("bogus magic link token leaked in slog output")
	}
}

func TestMagicLinkDispatchFailureLogRedacted(t *testing.T) {
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	database, err := gorm.Open(sqlite.Open("file:ml_sec_log_dispatch?mode=memory&cache=shared"), &gorm.Config{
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
		return errors.New("smtp rejected https://example.com/auth/magic-link/verify#token=" + token)
	}

	a, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	if _, err := a.AuthService().Signup(context.Background(), auth.SignupRequest{
		Email:    "alice@example.com",
		Password: "CorrectHorseBatteryStaple!99",
	}); err != nil {
		t.Fatalf("Signup: %v", err)
	}

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	a.Handler().ServeHTTP(csrfRec, csrfReq)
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

	if w := postJSON("/auth/magic-link", map[string]string{"email": "alice@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("initiate: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if capturedToken == "" {
		t.Fatal("expected magic link token to be captured")
	}

	logs := sink.String()
	if strings.Contains(logs, capturedToken) {
		t.Fatal("dispatch failure log leaked the magic link token")
	}
	if strings.Contains(logs, "smtp rejected") {
		t.Fatal("dispatch failure log leaked the hook error text")
	}
	if !strings.Contains(logs, "code=EMAIL_DISPATCH_FAILED") {
		t.Fatal("dispatch failure log must keep the safe error code")
	}
	if !strings.Contains(logs, "error_type=") {
		t.Fatal("dispatch failure log must keep the error type")
	}

	if w := postJSON("/auth/magic-link/verify", map[string]string{"token": capturedToken}); w.Code == http.StatusOK {
		t.Fatal("undelivered token must be unusable after cleanup")
	}
}
