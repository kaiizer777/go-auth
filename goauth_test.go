package goauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

type closeTrackingStore struct {
	db.Store
	closed atomic.Bool
}

func (s *closeTrackingStore) Close() error {
	s.closed.Store(true)
	return s.Store.Close()
}

func TestNewWithStore_InvalidConfig(t *testing.T) {
	cfg := config.Config{} // Missing BaseURL
	auth, err := NewWithStore(memstore.New(), cfg)
	if err == nil {
		t.Fatal("expected error with invalid config, got nil")
	}
	if !strings.Contains(err.Error(), "goauth: invalid configuration") {
		t.Fatalf("expected error containing 'goauth: invalid configuration', got: %v", err)
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *autherr.Error, got %T", err)
	}
	if appErr.Code() != autherr.CodeInvalidConfig {
		t.Errorf("expected CodeInvalidConfig, got %s", appErr.Code())
	}
	if auth != nil {
		t.Fatalf("expected nil Auth on error, got %+v", auth)
	}
}

func TestNewWithStore_NilStore(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	auth, err := NewWithStore(nil, cfg)
	if err == nil {
		t.Fatal("expected error with nil store, got nil")
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
		t.Fatalf("expected CodeDatabaseError, got %v", err)
	}
	if auth != nil {
		t.Fatalf("expected nil Auth on error, got %+v", auth)
	}
}

func TestAuth_Close_NilStore(t *testing.T) {
	auth := &Auth{}
	if err := auth.Close(); err != nil {
		t.Fatalf("Close() on nil store returned err = %v, want nil", err)
	}
}

func TestAuth_Close_WithStore(t *testing.T) {
	tracker := &closeTrackingStore{Store: memstore.New()}
	auth := &Auth{
		store: tracker,
	}

	if err := auth.Close(); err != nil {
		t.Fatalf("auth.Close() failed: %v", err)
	}
	if !tracker.closed.Load() {
		t.Fatal("expected store.Close() to be called")
	}

	// Repeated calls must be idempotent and safe
	if err := auth.Close(); err != nil {
		t.Fatalf("second auth.Close() failed: %v", err)
	}
}

func TestAuth_Close_ConcurrentIdempotent(t *testing.T) {
	tracker := &closeTrackingStore{Store: memstore.New()}
	auth := &Auth{
		store:       tracker,
		limiterDone: make(chan struct{}),
	}

	const goroutines = 10
	var wg sync.WaitGroup
	errs := make([]error, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = auth.Close()
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d close error: %v", i, err)
		}
	}
	if !tracker.closed.Load() {
		t.Fatal("expected store.Close() to be called")
	}
}

func TestAuth_Close_ShutsDownEmailDispatcher(t *testing.T) {
	var inFlight atomic.Int32
	var completed atomic.Int32
	unblock := make(chan struct{})

	dispatcher := email.NewAsyncDispatcher(email.DispatcherConfig{
		BaseURL: "https://example.com",
		SendVerificationEmail: func(ctx context.Context, payload email.VerificationEmailPayload) error {
			inFlight.Add(1)
			<-unblock
			completed.Add(1)
			return nil
		},
		EmailDispatchTimeout: 5 * time.Second,
	}, nil)

	auth := &Auth{
		emailDispatcher: dispatcher,
	}

	for i := 0; i < 3; i++ {
		auth.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{To: "user@example.com"})
	}

	for i := 0; i < 50; i++ {
		if inFlight.Load() == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- auth.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Auth.Close() failed: %v", err)
		}
		t.Fatal("Auth.Close() returned before in-flight email dispatches completed")
	case <-time.After(50 * time.Millisecond):
	}

	close(unblock)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("unexpected error from Auth.Close(): %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Auth.Close() timed out waiting for email dispatcher shutdown")
	}

	if got := completed.Load(); got != 3 {
		t.Fatalf("completed dispatches = %d, want 3", got)
	}
}

func TestAuth_Close_EmailDispatcherShutdownTimeoutBounded(t *testing.T) {
	var inFlight atomic.Int32
	hang := make(chan struct{})
	defer close(hang)

	dispatcher := email.NewAsyncDispatcher(email.DispatcherConfig{
		BaseURL: "https://example.com",
		SendVerificationEmail: func(ctx context.Context, payload email.VerificationEmailPayload) error {
			inFlight.Add(1)
			<-hang
			return nil
		},
		EmailDispatchTimeout: 5 * time.Second,
	}, nil)

	auth := &Auth{
		cfg: config.Config{
			EmailDispatchTimeout: 100 * time.Millisecond,
		},
		emailDispatcher: dispatcher,
	}

	auth.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{To: "user@example.com"})

	for i := 0; i < 50; i++ {
		if inFlight.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	start := time.Now()
	err := auth.Close()
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from bounded shutdown, got: %v", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("auth.Close() took %v, expected bounded shutdown under 1s", elapsed)
	}
}

func TestAuth_EmailDispatcher(t *testing.T) {
	dispatcher := email.NewAsyncDispatcher(email.DispatcherConfig{
		BaseURL:                   "https://example.com",
		DisableAsyncEmailDispatch: true,
	}, nil)
	auth := &Auth{
		emailDispatcher: dispatcher,
	}

	d := auth.EmailDispatcher()
	if d == nil {
		t.Fatal("expected non-nil email dispatcher, got nil")
	}
	if d != dispatcher {
		t.Fatalf("got dispatcher %v, want %v", d, dispatcher)
	}

	d.DispatchVerification(context.Background(), email.VerificationEmailPayload{
		UserID: "usr_test",
		To:     "test@example.com",
		Token:  "token_abc",
	})
}

func TestAuth_EmailDispatcher_Nil(t *testing.T) {
	var nilAuth *Auth
	if nilAuth.EmailDispatcher() != nil {
		t.Fatal("expected nil dispatcher for nil Auth")
	}

	emptyAuth := &Auth{}
	if emptyAuth.EmailDispatcher() != nil {
		t.Fatal("expected nil dispatcher for uninitialized Auth")
	}
}

func TestNewWithStore_SuccessAndWiring(t *testing.T) {
	var verificationPayload email.VerificationEmailPayload
	var resetPayload email.PasswordResetEmailPayload

	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.DisableAsyncEmailDispatch = true
	cfg.SendVerificationEmail = func(ctx context.Context, payload email.VerificationEmailPayload) error {
		verificationPayload = payload
		return nil
	}
	cfg.SendPasswordResetEmail = func(ctx context.Context, payload email.PasswordResetEmailPayload) error {
		resetPayload = payload
		return nil
	}

	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore(cfg) unexpected err = %v", err)
	}
	if a == nil {
		t.Fatal("expected non-nil Auth, got nil")
	}
	if a.Handler == nil {
		t.Fatal("expected non-nil Handler, got nil")
	}
	if a.Auth == nil {
		t.Fatal("expected non-nil Auth service, got nil")
	}
	if a.EmailDispatcher() == nil {
		t.Fatal("expected non-nil EmailDispatcher, got nil")
	}

	// Trigger email dispatcher verification and reset to verify hook wiring
	a.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{
		UserID: "usr_123",
		To:     "user@example.com",
		Token:  "test-token",
	})
	if verificationPayload.To != "user@example.com" {
		t.Fatalf("verificationPayload.To = %q; want 'user@example.com'", verificationPayload.To)
	}

	a.EmailDispatcher().DispatchPasswordReset(context.Background(), email.PasswordResetEmailPayload{
		UserID: "usr_123",
		To:     "user@example.com",
		Token:  "test-token",
	})
	if resetPayload.To != "user@example.com" {
		t.Fatalf("resetPayload.To = %q; want 'user@example.com'", resetPayload.To)
	}

	if a.SessionService() == nil {
		t.Fatal("expected a.SessionService() to not be nil")
	}
	if a.RequireAuth(http.NotFoundHandler()) == nil {
		t.Fatal("expected a.RequireAuth middleware to not be nil")
	}
	if a.CSRF(http.NotFoundHandler()) == nil {
		t.Fatal("expected a.CSRF middleware to not be nil")
	}

	if err := a.Close(); err != nil {
		t.Fatalf("a.Close() unexpected err = %v", err)
	}
}

func TestNewWithStore_OAuthRegistryWiring(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"
	cfg.OAuth.TokenKEK = testTokenKEK
	cfg.OAuth.Providers = map[string]config.ProviderConfig{
		"microsoft": {
			ClientID:     "ms-client-id",
			ClientSecret: "ms-client-secret",
			RedirectURL:  "https://auth.example.com/auth/oauth/microsoft/callback",
			Enabled:      true,
		},
	}
	cfg.OAuth.Microsoft = &config.MicrosoftConfig{
		ClientID:     "ms-client-id",
		ClientSecret: "ms-client-secret",
		Tenant:       "organizations",
		RedirectURI:  "https://auth.example.com/auth/oauth/microsoft/callback",
	}

	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore unexpected err = %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if a.OAuthService() == nil {
		t.Fatal("expected non-nil OAuth service for enabled provider")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft", nil)
	authURL, err := a.OAuthService().InitiateFlow(rec, req, "microsoft")
	if err != nil {
		t.Fatalf("InitiateFlow(microsoft) unexpected err = %v", err)
	}
	if !strings.Contains(authURL, "/organizations/") {
		t.Errorf("authURL = %q; want organizations authority from typed config", authURL)
	}

	if _, err := a.OAuthService().InitiateFlow(rec, req, "slack"); err == nil {
		t.Error("InitiateFlow(slack) expected error, got nil")
	}
}

func oauthProviderConfig() config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"
	cfg.OAuth.Providers = map[string]config.ProviderConfig{
		"google": {
			ClientID:     "gid",
			ClientSecret: "gsecret",
			RedirectURL:  "https://auth.example.com/auth/oauth/google/callback",
			Enabled:      true,
		},
	}
	return cfg
}

func TestNewWithStore_RequiresTokenKEK(t *testing.T) {
	t.Run("fails when keyring is absent", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		_, storeErr := NewWithStore(nil, oauthProviderConfig())
		if !errors.Is(storeErr, autherr.ErrOAuthTokenKEKMissing) {
			t.Fatalf("NewWithStore err = %v; want ErrOAuthTokenKEKMissing", storeErr)
		}
		var appErr *autherr.Error
		if !errors.As(storeErr, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Errorf("err = %v; want a CodeInvalidConfig error", storeErr)
		}
	})

	t.Run("whitespace environment keyring counts as absent", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "   ")
		_, err := NewWithStore(nil, oauthProviderConfig())
		if !errors.Is(err, autherr.ErrOAuthTokenKEKMissing) {
			t.Fatalf("err = %v; want ErrOAuthTokenKEKMissing", err)
		}
	})

	t.Run("malformed explicit keyring is rejected", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		cfg := oauthProviderConfig()
		cfg.OAuth.TokenKEK = "typo-not-a-keyring"
		_, err := NewWithStore(nil, cfg)
		if !errors.Is(err, autherr.ErrOAuthTokenKEKInvalid) {
			t.Fatalf("err = %v; want ErrOAuthTokenKEKInvalid", err)
		}
		if strings.Contains(err.Error(), "typo-not-a-keyring") {
			t.Fatalf("err leaked keyring spec: %v", err)
		}
	})

	t.Run("environment keyring satisfies the gate", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, testTokenKEK)
		a, err := NewWithStore(memstore.New(), oauthProviderConfig())
		if err != nil {
			t.Fatalf("NewWithStore = %v", err)
		}
		t.Cleanup(func() { _ = a.Close() })
	})

	t.Run("explicit keyring wins over environment", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "not-a-keyring")
		cfg := oauthProviderConfig()
		cfg.OAuth.TokenKEK = testTokenKEK
		a, err := NewWithStore(memstore.New(), cfg)
		if err != nil {
			t.Fatalf("NewWithStore = %v", err)
		}
		t.Cleanup(func() { _ = a.Close() })
	})

	t.Run("no providers leaves the keyring optional", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		cfg := oauthProviderConfig()
		cfg.OAuth.Providers = nil
		a, err := NewWithStore(memstore.New(), cfg)
		if err != nil {
			t.Fatalf("NewWithStore = %v", err)
		}
		t.Cleanup(func() { _ = a.Close() })
	})
}

// TestNewWithStore_TOTPEnablementGate pins that either key surface enables TOTP:
// a keyring-only deployment must not silently lose the TOTP routes, which would
// turn configured 2FA into no 2FA.
func TestNewWithStore_TOTPEnablementGate(t *testing.T) {
	keyring := "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x2a}, 32))
	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	tests := []struct {
		name     string
		hexKey   string
		keyring  string
		wantTOTP bool
	}{
		{name: "encryption key only", hexKey: hexKey, wantTOTP: true},
		{name: "keyring only", keyring: keyring, wantTOTP: true},
		{name: "both surfaces", hexKey: hexKey, keyring: keyring, wantTOTP: true},
		{name: "neither surface"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://auth.example.com"
			cfg.TOTP.EncryptionKey = tt.hexKey
			cfg.TOTP.Keyring = tt.keyring

			a, err := NewWithStore(memstore.New(), cfg)
			if err != nil {
				t.Fatalf("NewWithStore = %v", err)
			}
			t.Cleanup(func() { _ = a.Close() })

			rec := httptest.NewRecorder()
			a.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/totp/status", nil))
			if got := rec.Code != http.StatusNotFound; got != tt.wantTOTP {
				t.Fatalf("TOTP route mounted = %v (status %d), want %v", got, rec.Code, tt.wantTOTP)
			}
		})
	}
}

func TestNewWithStore_ZeroCleanupTick(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.RateLimitCleanupTick = 0

	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore unexpected err = %v", err)
	}
	defer func() { _ = a.Close() }()
	if a == nil {
		t.Fatal("expected non-nil Auth")
	}
}

func TestNewWithStore_AppliesDefaults(t *testing.T) {
	cfg := config.Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://auth.example.com",
	}

	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore unexpected err = %v", err)
	}
	defer func() { _ = a.Close() }()

	if a.cfg.CSRFCookieName != "csrf_token" {
		t.Errorf("CSRFCookieName = %q; want %q", a.cfg.CSRFCookieName, "csrf_token")
	}
	if a.cfg.SessionIdleTimeout != 30*time.Minute {
		t.Errorf("SessionIdleTimeout = %v; want 30m", a.cfg.SessionIdleTimeout)
	}
}

func TestAuth_PurgeExpiredSessions(t *testing.T) {
	store := memstore.New()
	cfg := config.Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://auth.example.com",
	}

	a, err := NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("NewWithStore failed: %v", err)
	}
	defer func() { _ = a.Close() }()

	now := time.Now().UTC()
	if err := store.Sessions().Create(context.Background(), &db.Session{
		ID:                uuid.New(),
		UserID:            uuid.New(),
		IDHash:            "hash1",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(-1 * time.Hour),
		AbsoluteExpiresAt: now.Add(-1 * time.Hour),
		CreatedAt:         now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("create expired session failed: %v", err)
	}

	purged, err := a.PurgeExpiredSessions(context.Background())
	if err != nil {
		t.Fatalf("PurgeExpiredSessions failed: %v", err)
	}
	if purged != 1 {
		t.Fatalf("expected 1 purged session, got %d", purged)
	}
}

func TestNewWithStore_RejectsInvalidTOTPConfig(t *testing.T) {
	t.Run("invalid hex encryption key fails fast", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		cfg.BaseURL = "https://auth.example.com"
		cfg.TOTP.EncryptionKey = "bad-key"

		_, err := NewWithStore(memstore.New(), cfg)
		if !errors.Is(err, autherr.ErrTOTPEncryptionKeyInvalid) {
			t.Fatalf("NewWithStore err = %v; want ErrTOTPEncryptionKeyInvalid", err)
		}
	})

	t.Run("malformed keyring fails fast", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		cfg.BaseURL = "https://auth.example.com"
		cfg.TOTP.Keyring = "k1:not-base64"

		_, err := NewWithStore(memstore.New(), cfg)
		if !errors.Is(err, autherr.ErrTOTPKeyringInvalid) {
			t.Fatalf("NewWithStore err = %v; want ErrTOTPKeyringInvalid", err)
		}
	})
}
