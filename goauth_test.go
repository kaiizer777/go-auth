package goauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/handler"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/magiclink"
	"github.com/kaiizer777/go-auth/oauth"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/ratelimit"
)

type closeTrackingStore struct {
	inner  db.Store
	closed atomic.Bool
}

var _ db.Store = (*closeTrackingStore)(nil)

func (s *closeTrackingStore) Users() db.UserStore       { return s.inner.Users() }
func (s *closeTrackingStore) Sessions() db.SessionStore { return s.inner.Sessions() }
func (s *closeTrackingStore) VerificationTokens() db.VerificationTokenStore {
	return s.inner.VerificationTokens()
}
func (s *closeTrackingStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.inner.PasswordResetTokens()
}
func (s *closeTrackingStore) OAuthAccounts() db.OAuthAccountStore {
	return s.inner.OAuthAccounts()
}
func (s *closeTrackingStore) TOTP() db.TOTPStore                  { return s.inner.TOTP() }
func (s *closeTrackingStore) ClaimedEmails() db.ClaimedEmailStore { return s.inner.ClaimedEmails() }
func (s *closeTrackingStore) AuditLogs() db.AuditLogStore         { return s.inner.AuditLogs() }
func (s *closeTrackingStore) WebAuthn() db.WebAuthnStore          { return s.inner.WebAuthn() }
func (s *closeTrackingStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return s.inner.MagicLinkTokens()
}
func (s *closeTrackingStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return s.inner.Transaction(ctx, fn)
}
func (s *closeTrackingStore) Ping(ctx context.Context) error { return s.inner.Ping(ctx) }
func (s *closeTrackingStore) Close() error {
	s.closed.Store(true)
	return s.inner.Close()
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
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
		t.Fatalf("expected CodeInvalidConfig, got %v", err)
	}
	if auth != nil {
		t.Fatalf("expected nil Auth on error, got %+v", auth)
	}
}

func TestSubserviceConstructors_RejectNilStore(t *testing.T) {
	t.Parallel()

	var typedNil *memstore.Store
	cfg := config.DefaultConfig()

	requireInvalidConfig := func(t *testing.T, err error, wantMessage string) {
		t.Helper()
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("err = %v; want CodeInvalidConfig", err)
		}
		if appErr.Message() != wantMessage {
			t.Fatalf("message = %q; want %q", appErr.Message(), wantMessage)
		}
	}

	t.Run("audit", func(t *testing.T) {
		t.Parallel()
		for _, store := range []db.AuditStore{nil, typedNil} {
			svc, err := audit.NewService(store)
			requireInvalidConfig(t, err, "store is required")
			if svc != nil {
				t.Fatalf("audit.NewService(%T nil) returned non-nil service", store)
			}
		}
	})

	t.Run("magiclink store", func(t *testing.T) {
		t.Parallel()
		for _, store := range []db.MagicLinkBackingStore{nil, typedNil} {
			svc, err := magiclink.NewService(magiclink.Dependencies{Config: &cfg, Store: store})
			requireInvalidConfig(t, err, "store is required")
			if svc != nil {
				t.Fatalf("magiclink.NewService(%T nil) returned non-nil service", store)
			}
		}
	})

	t.Run("magiclink token store", func(t *testing.T) {
		t.Parallel()
		// *memstore.Store exposes MagicLinkTokens() but does not implement the
		// token store itself, so embed the interface to get a typed-nil value.
		type nilTokenStore struct{ db.MagicLinkTokenStore }
		var typedNilToken *nilTokenStore
		for _, store := range []db.MagicLinkTokenStore{nil, typedNilToken} {
			svc, err := magiclink.NewService(magiclink.Dependencies{
				Config:         &cfg,
				Store:          memstore.New(),
				MagicLinkStore: store,
			})
			requireInvalidConfig(t, err, "magic link store is required")
			if svc != nil {
				t.Fatalf("magiclink.NewService(%T nil token store) returned non-nil service", store)
			}
		}
	})

	t.Run("passkey", func(t *testing.T) {
		t.Parallel()
		for _, store := range []db.PasskeyStore{nil, typedNil} {
			svc, err := passkey.NewService(config.WebAuthnConfig{}, store, nil, nil, nil)
			requireInvalidConfig(t, err, "store is required")
			if svc != nil {
				t.Fatalf("passkey.NewService(%T nil) returned non-nil service", store)
			}
		}
	})
}

func TestAuth_Close_NilStore(t *testing.T) {
	auth := &Auth{}
	if err := auth.Close(); err != nil {
		t.Fatalf("Close() on nil store returned err = %v, want nil", err)
	}
}

func TestAuth_Close_WithStore(t *testing.T) {
	tracker := &closeTrackingStore{inner: memstore.New()}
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

type closeTrackingHandler struct {
	http.Handler
	closed atomic.Bool
}

func (h *closeTrackingHandler) Close() {
	h.closed.Store(true)
}

func TestAuth_Close_DoesNotCloseHandler(t *testing.T) {
	ch := &closeTrackingHandler{Handler: http.NewServeMux()}
	auth := &Auth{handler: ch}

	if err := auth.Close(); err != nil {
		t.Fatalf("auth.Close() failed: %v", err)
	}
	if ch.closed.Load() {
		t.Fatal("expected Auth.Close() not to call Handler.Close()")
	}
}

func TestAuth_Close_ConcurrentIdempotent(t *testing.T) {
	tracker := &closeTrackingStore{inner: memstore.New()}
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
		if err := auth.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{To: "user@example.com"}); err != nil {
			t.Fatalf("dispatch %d failed: %v", i, err)
		}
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

	if err := auth.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{To: "user@example.com"}); err != nil {
		t.Fatalf("dispatch failed: %v", err)
	}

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

	if err := d.DispatchVerification(context.Background(), email.VerificationEmailPayload{
		UserID: "usr_test",
		To:     "test@example.com",
		Token:  "token_abc",
	}); err == nil {
		t.Fatal("expected hook-nil error from dispatch without hooks, got nil")
	}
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
	var verificationTo, verificationToken string
	var resetTo, resetToken string

	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.DisableAsyncEmailDispatch = true
	cfg.EmailHooks.SendVerificationEmail = func(ctx context.Context, recipient, token string) error {
		verificationTo = recipient
		verificationToken = token
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(ctx context.Context, recipient, token string) error {
		resetTo = recipient
		resetToken = token
		return nil
	}

	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore(cfg) unexpected err = %v", err)
	}
	if a == nil {
		t.Fatal("expected non-nil Auth, got nil")
	}
	if a.Handler() == nil {
		t.Fatal("expected non-nil Handler, got nil")
	}
	if a.AuthService() == nil {
		t.Fatal("expected non-nil Auth service, got nil")
	}
	if a.EmailDispatcher() == nil {
		t.Fatal("expected non-nil EmailDispatcher, got nil")
	}

	// Trigger email dispatcher verification and reset to verify hook wiring
	if err := a.EmailDispatcher().DispatchVerification(context.Background(), email.VerificationEmailPayload{
		UserID: "usr_123",
		To:     "user@example.com",
		Token:  "test-token",
	}); err != nil {
		t.Fatalf("verification dispatch failed: %v", err)
	}
	if verificationTo != "user@example.com" {
		t.Fatalf("verificationTo = %q; want 'user@example.com'", verificationTo)
	}
	if verificationToken != "test-token" {
		t.Fatalf("verificationToken = %q; want 'test-token'", verificationToken)
	}

	if err := a.EmailDispatcher().DispatchPasswordReset(context.Background(), email.PasswordResetEmailPayload{
		UserID: "usr_123",
		To:     "user@example.com",
		Token:  "test-token",
	}); err != nil {
		t.Fatalf("password-reset dispatch failed: %v", err)
	}
	if resetTo != "user@example.com" {
		t.Fatalf("resetTo = %q; want 'user@example.com'", resetTo)
	}
	if resetToken != "test-token" {
		t.Fatalf("resetToken = %q; want 'test-token'", resetToken)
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
			a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/totp/status", nil))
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
	cfg.RateLimit.CleanupTick = 0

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

	if a.cfg.CSRF.CookieName != "csrf_token" {
		t.Errorf("CSRFCookieName = %q; want %q", a.cfg.CSRF.CookieName, "csrf_token")
	}
	if a.cfg.Session.IdleTimeout != 30*time.Minute {
		t.Errorf("SessionIdleTimeout = %v; want 30m", a.cfg.Session.IdleTimeout)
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

	zeroPurged, zeroErr := (&Auth{}).PurgeExpiredSessions(context.Background())
	if zeroPurged != 0 {
		t.Fatalf("zero-value PurgeExpiredSessions purged = %d; want 0", zeroPurged)
	}
	assertInvalidConfigErr(t, zeroErr)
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

func TestNewWithStore_RequestTimeoutValidation(t *testing.T) {
	base := func() config.Config {
		cfg := config.DefaultConfig()
		cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		cfg.BaseURL = "https://auth.example.com"
		return cfg
	}
	rejected := []struct {
		name    string
		timeout time.Duration
	}{
		{name: "negative request timeout", timeout: -time.Second},
		{name: "sub-minimum request timeout", timeout: 500 * time.Millisecond},
		{name: "over-maximum request timeout", timeout: 61 * time.Second},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.RequestTimeout = tt.timeout
			_, err := NewWithStore(memstore.New(), cfg)
			if !errors.Is(err, autherr.ErrInvalidConfig) {
				t.Fatalf("NewWithStore err = %v; want ErrInvalidConfig", err)
			}
			assertInvalidConfigErr(t, err)
		})
	}
	t.Run("valid request timeout constructs", func(t *testing.T) {
		cfg := base()
		cfg.RequestTimeout = 5 * time.Second
		a, err := NewWithStore(memstore.New(), cfg)
		if err != nil {
			t.Fatalf("NewWithStore err = %v; want nil", err)
		}
		if a == nil || a.Handler() == nil {
			t.Fatal("NewWithStore returned nil Auth/Handler")
		}
		t.Cleanup(func() { _ = a.Close() })
	})
}

func assertInvalidConfigErr(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *autherr.Error, got %T (%v)", err, err)
	}
	if appErr.Code() != autherr.CodeInvalidConfig {
		t.Fatalf("error code = %q; want %q", appErr.Code(), autherr.CodeInvalidConfig)
	}
}

func TestAuth_NilReceiverSafety(t *testing.T) {
	var a *Auth

	if a.Store() != nil {
		t.Fatal("expected nil Store()")
	}
	if a.SessionService() == nil {
		t.Fatal("expected non-nil SessionService() stub")
	}
	if a.EmailDispatcher() != nil {
		t.Fatal("expected nil EmailDispatcher()")
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close() err = %v; want nil", err)
	}
	purged, err := a.PurgeExpiredSessions(context.Background())
	if purged != 0 {
		t.Fatalf("PurgeExpiredSessions purged = %d; want 0", purged)
	}
	assertInvalidConfigErr(t, err)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	a.RequireAuth(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if rec.Code == http.StatusOK {
		t.Fatalf("nil Auth RequireAuth should reject unauthenticated request, got 200")
	}
	rec2 := httptest.NewRecorder()
	a.CSRF(next).ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/submit", nil))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("nil Auth CSRF should return 403 Forbidden, got %d", rec2.Code)
	}

	_, oauthErr := a.OAuthService().InitiateFlow(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "google")
	assertInvalidConfigErr(t, oauthErr)
	_, _, _, cbErr := a.OAuthService().HandleCallback(context.Background(), httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "google", "c", "s", db.SessionTypeCookie)
	assertInvalidConfigErr(t, cbErr)
	_, tokErr := a.OAuthService().LinkedAccountToken(context.Background(), uuid.New(), "google")
	assertInvalidConfigErr(t, tokErr)

	_, enrollErr := a.TOTPService().Enroll(context.Background(), uuid.New())
	assertInvalidConfigErr(t, enrollErr)
	_, confirmErr := a.TOTPService().ConfirmEnrollment(context.Background(), uuid.New(), "123456")
	assertInvalidConfigErr(t, confirmErr)
	_, chalErr := a.TOTPService().CreateChallengeToken(context.Background(), uuid.New())
	assertInvalidConfigErr(t, chalErr)
	_, valErr := a.TOTPService().ValidateChallengeToken(context.Background(), "tok")
	assertInvalidConfigErr(t, valErr)
	_, recErr := a.TOTPService().RecordTokenAttempt(context.Background(), "tok")
	assertInvalidConfigErr(t, recErr)
	assertInvalidConfigErr(t, a.TOTPService().VerifyCode(context.Background(), uuid.New(), "123456", "127.0.0.1"))
	assertInvalidConfigErr(t, a.TOTPService().VerifyBackupCode(context.Background(), uuid.New(), "code", "127.0.0.1"))
	_, consErr := a.TOTPService().ConsumeChallengeToken(context.Background(), "tok")
	assertInvalidConfigErr(t, consErr)
	assertInvalidConfigErr(t, a.TOTPService().DisableTOTP(context.Background(), uuid.New(), "pw", "123456"))
	_, statusErr := a.TOTPService().Status(context.Background(), uuid.New())
	assertInvalidConfigErr(t, statusErr)
}

func TestAuth_UnconfiguredServicesFailClosed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	defer func() { _ = a.Close() }()

	_, oauthErr := a.OAuthService().InitiateFlow(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "google")
	assertInvalidConfigErr(t, oauthErr)

	_, totpErr := a.TOTPService().Status(context.Background(), uuid.New())
	assertInvalidConfigErr(t, totpErr)
}

func TestAuth_AccessorsReturnFailClosedStubs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	a, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	defer func() { _ = a.Close() }()

	if a.AuthService() == nil {
		t.Fatal("AuthService() = nil; want configured service")
	}
	if a.SessionService() == nil {
		t.Fatal("SessionService() = nil; want configured service")
	}
	if a.UserService() == nil {
		t.Fatal("UserService() = nil; want configured service")
	}
	if a.AuditService() == nil {
		t.Fatal("AuditService() = nil; want configured service")
	}

	_, pkErr := a.PasskeyService().BeginRegistration(context.Background(), uuid.New())
	assertInvalidConfigErr(t, pkErr)
	mlErr := a.MagicLinkService().Request(context.Background(), "x@example.com", "127.0.0.1", "ua")
	assertInvalidConfigErr(t, mlErr)
	if got := a.TOTPService().RetryAfter(uuid.New()); got != 0 {
		t.Fatalf("TOTPService().RetryAfter = %v; want 0", got)
	}

	var nilAuth *Auth
	rec := httptest.NewRecorder()
	nilAuth.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("nil Auth Handler status = %d; want 500", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), string(autherr.CodeInvalidConfig)) {
		t.Fatalf("nil Auth Handler body = %q; want code %s", rec.Body.String(), autherr.CodeInvalidConfig)
	}

	sh := nilAuth.SessionHandler()
	if sh == nil {
		t.Fatal("SessionHandler() on nil Auth = nil; want fail-closed handler")
	}
	sessRec := httptest.NewRecorder()
	sh.GetCurrentSession(sessRec, httptest.NewRequest(http.MethodGet, "/auth/session", nil))
	if sessRec.Code != http.StatusUnauthorized {
		t.Fatalf("GetCurrentSession without session in context = %d; want 401", sessRec.Code)
	}

	logoutRec := httptest.NewRecorder()
	sh.Logout(logoutRec, httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
	if logoutRec.Code != http.StatusInternalServerError {
		t.Fatalf("Logout on fail-closed handler = %d; want 500", logoutRec.Code)
	}
	if !strings.Contains(logoutRec.Body.String(), string(autherr.CodeInvalidConfig)) {
		t.Fatalf("Logout body = %q; want code %s", logoutRec.Body.String(), autherr.CodeInvalidConfig)
	}

	_, listErr := nilAuth.SessionService().ListSessions(context.Background(), uuid.New())
	assertInvalidConfigErr(t, listErr)
}

type customOAuthProvider struct {
	id string
}

var _ oauth.Provider = (*customOAuthProvider)(nil)

func (p *customOAuthProvider) ID() string { return p.id }
func (p *customOAuthProvider) AuthURL(state, codeChallenge string) string {
	return "https://idp.example.com/authorize?state=" + state + "&challenge=" + codeChallenge
}
func (p *customOAuthProvider) ExchangeCode(ctx context.Context, code, codeVerifier string) (*oauth.OAuthToken, error) {
	return &oauth.OAuthToken{AccessToken: "tok"}, nil
}
func (p *customOAuthProvider) FetchUserInfo(ctx context.Context, tokens *oauth.OAuthToken) (*oauth.OAuthUser, error) {
	return &oauth.OAuthUser{ProviderID: p.id, ProviderUserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
}

func TestNewWithStore_ExternalStoreAndCustomOAuthProvider(t *testing.T) {
	t.Run("custom provider fails closed without TokenKEK", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		cfg := config.DefaultConfig()
		cfg.BaseURL = "https://auth.example.com"
		cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"

		_, err := NewWithStore(memstore.New(), cfg, WithOAuthProvider(&customOAuthProvider{id: "custom-idp"}))
		if !errors.Is(err, autherr.ErrOAuthTokenKEKMissing) {
			t.Fatalf("err = %v; want ErrOAuthTokenKEKMissing", err)
		}
	})

	t.Run("custom provider fails closed without StateSecret", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		cfg := config.DefaultConfig()
		cfg.BaseURL = "https://auth.example.com"
		cfg.OAuth.TokenKEK = testTokenKEK

		_, err := NewWithStore(memstore.New(), cfg, WithOAuthProvider(&customOAuthProvider{id: "custom-idp"}))
		if !errors.Is(err, autherr.ErrOAuthStateSecretRequired) {
			t.Fatalf("err = %v; want ErrOAuthStateSecretRequired", err)
		}
	})

	t.Run("custom provider fails closed with short StateSecret", func(t *testing.T) {
		t.Setenv(tokenKEKEnvVar, "")
		cfg := config.DefaultConfig()
		cfg.BaseURL = "https://auth.example.com"
		cfg.OAuth.StateSecret = "0123456789012345678901234567890" // 31 bytes (< 32)
		cfg.OAuth.TokenKEK = testTokenKEK

		_, err := NewWithStore(memstore.New(), cfg, WithOAuthProvider(&customOAuthProvider{id: "custom-idp"}))
		if !errors.Is(err, autherr.ErrOAuthStateSecretTooShort) {
			t.Fatalf("err = %v; want ErrOAuthStateSecretTooShort", err)
		}
	})

	t.Run("custom store without DatabaseURL and custom OAuth provider succeeds", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.BaseURL = "https://auth.example.com"
		cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"
		cfg.OAuth.TokenKEK = testTokenKEK

		a, err := NewWithStore(memstore.New(), cfg, WithOAuthProvider(&customOAuthProvider{id: "custom-idp"}))
		if err != nil {
			t.Fatalf("NewWithStore: %v", err)
		}
		defer func() { _ = a.Close() }()

		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/custom-idp", nil)
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("GET /auth/oauth/custom-idp status = %d; want 302", rec.Code)
		}
	})
}

type stubRateLimiter struct {
	allowCalls atomic.Int64
	allowResp  bool
}

func (s *stubRateLimiter) Allow(string) bool {
	s.allowCalls.Add(1)
	return s.allowResp
}

func (s *stubRateLimiter) Reset(string) {}

func (s *stubRateLimiter) RetryAfter(string) time.Duration {
	return time.Second
}

func TestNewWithStore_CustomRateLimiters(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.TOTP.EncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	store := memstore.New()

	login := &stubRateLimiter{allowResp: true}
	reset := &stubRateLimiter{allowResp: true}
	signup := &stubRateLimiter{allowResp: true}
	loginIP := &stubRateLimiter{allowResp: true}
	resetIP := &stubRateLimiter{allowResp: true}
	signupIP := &stubRateLimiter{allowResp: true}
	resend := &stubRateLimiter{allowResp: true}
	resendIP := &stubRateLimiter{allowResp: true}
	profile := &stubRateLimiter{allowResp: true}
	profileIP := &stubRateLimiter{allowResp: true}
	del := &stubRateLimiter{allowResp: true}
	delIP := &stubRateLimiter{allowResp: true}
	sessLim := &stubRateLimiter{allowResp: true}
	sessIPLimiter := &stubRateLimiter{allowResp: true}
	oauthIP := &stubRateLimiter{allowResp: true}
	totpLim := &stubRateLimiter{allowResp: true}
	passkeyLim := &stubRateLimiter{allowResp: true}
	passkeyIPLimiter := &stubRateLimiter{allowResp: true}
	auditLim := &stubRateLimiter{allowResp: true}
	auditIPLimiter := &stubRateLimiter{allowResp: true}
	logoutLim := &stubRateLimiter{allowResp: true}
	logoutIPLimiter := &stubRateLimiter{allowResp: true}
	magicLink := &stubRateLimiter{allowResp: true}
	magicLinkIP := &stubRateLimiter{allowResp: true}

	a, err := NewWithStore(
		store,
		cfg,
		WithRateLimiters(ratelimit.RateLimiters{
			Login: login, LoginIP: loginIP,
			Signup: signup, SignupIP: signupIP,
			Reset: reset, ResetIP: resetIP,
			Resend: resend, ResendIP: resendIP,
			Profile: profile, ProfileIP: profileIP,
			Delete: del, DeleteIP: delIP,
			Session: sessLim, SessionIP: sessIPLimiter,
			Logout: logoutLim, LogoutIP: logoutIPLimiter,
			OAuthIP:           oauthIP,
			TOTP:              totpLim,
			MagicLink:         magicLink,
			MagicLinkIP:       magicLinkIP,
			PasskeyRegister:   passkeyLim,
			PasskeyRegisterIP: passkeyIPLimiter,
			Audit:             auditLim,
			AuditIP:           auditIPLimiter,
		}),
	)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	defer func() { _ = a.Close() }()

	if a.loginLimiter != login || a.resetLimiter != reset || a.signupLimiter != signup {
		t.Fatal("account-tier limiters were not injected")
	}
	if a.loginIPLimiter != loginIP || a.resetIPLimiter != resetIP || a.signupIPLimiter != signupIP {
		t.Fatal("IP-tier limiters were not injected")
	}
	if a.resendLimiter != resend || a.resendIPLimiter != resendIP {
		t.Fatal("resend limiters were not injected")
	}
	if a.profileLimiter != profile || a.profileIPLimiter != profileIP {
		t.Fatal("profile limiters were not injected")
	}
	if a.deleteLimiter != del || a.deleteIPLimiter != delIP {
		t.Fatal("delete limiters were not injected")
	}
	if a.sessionLimiter != sessLim || a.sessionIPLimiter != sessIPLimiter {
		t.Fatal("session limiters were not injected")
	}
	if a.oauthIPLimiter != oauthIP {
		t.Fatal("oauth IP limiter was not injected")
	}
	if a.totpLimiter != totpLim {
		t.Fatal("TOTP limiter was not injected")
	}
	if a.passkeyRegisterLimiter != passkeyLim ||
		a.passkeyRegisterIPLimiter != passkeyIPLimiter {
		t.Fatal("passkey register limiters were not injected")
	}
	if a.auditLimiter != auditLim || a.auditIPLimiter != auditIPLimiter {
		t.Fatal("audit limiters were not injected")
	}
	if a.logoutLimiter != logoutLim || a.logoutIPLimiter != logoutIPLimiter {
		t.Fatal("logout limiters were not injected")
	}
	if len(a.ownedLimiters) != 0 {
		t.Fatalf("ownedLimiters = %d, want 0 when all limiters are injected", len(a.ownedLimiters))
	}
}

func TestNewWithStore_TypedNilRateLimitersFallbackToDefault(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	store := memstore.New()
	var typedNil *ratelimit.Limiter

	a, err := NewWithStore(
		store,
		cfg,
		WithRateLimiters(ratelimit.RateLimiters{
			Login:             typedNil,
			LoginIP:           typedNil,
			Signup:            typedNil,
			SignupIP:          typedNil,
			Reset:             typedNil,
			ResetIP:           typedNil,
			Resend:            typedNil,
			ResendIP:          typedNil,
			Profile:           typedNil,
			ProfileIP:         typedNil,
			Delete:            typedNil,
			DeleteIP:          typedNil,
			Session:           typedNil,
			SessionIP:         typedNil,
			Logout:            typedNil,
			LogoutIP:          typedNil,
			OAuthIP:           typedNil,
			TOTP:              typedNil,
			MagicLink:         typedNil,
			MagicLinkIP:       typedNil,
			PasskeyRegister:   typedNil,
			PasskeyRegisterIP: typedNil,
			Audit:             typedNil,
			AuditIP:           typedNil,
		}),
	)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	defer func() { _ = a.Close() }()

	if a.loginLimiter == nil || a.loginIPLimiter == nil || a.oauthIPLimiter == nil {
		t.Fatal("expected default limiters when typed-nil options are passed")
	}
	if a.resendLimiter == nil || a.resendIPLimiter == nil {
		t.Fatal("expected default resend limiters when typed-nil options are passed")
	}
	if a.profileLimiter == nil || a.profileIPLimiter == nil {
		t.Fatal("expected default profile limiters when typed-nil options are passed")
	}
	if a.deleteLimiter == nil || a.deleteIPLimiter == nil {
		t.Fatal("expected default delete limiters when typed-nil options are passed")
	}
	if a.sessionLimiter == nil || a.sessionIPLimiter == nil {
		t.Fatal("expected default session limiters when typed-nil options are passed")
	}
	if a.passkeyRegisterLimiter == nil || a.passkeyRegisterIPLimiter == nil {
		t.Fatal("expected default passkey register limiters when typed-nil options are passed")
	}
	if a.passkeyRegisterLimiter == a.passkeyRegisterIPLimiter {
		t.Fatal("expected distinct default passkey register limiters")
	}
	if a.auditLimiter == nil || a.auditIPLimiter == nil {
		t.Fatal("expected default audit limiters when typed-nil options are passed")
	}
	if a.auditLimiter == a.auditIPLimiter {
		t.Fatal("expected distinct default audit limiters")
	}
	if a.logoutLimiter == nil || a.logoutIPLimiter == nil {
		t.Fatal("expected default logout limiters when typed-nil options are passed")
	}
	if a.logoutLimiter == a.logoutIPLimiter {
		t.Fatal("expected distinct default logout limiters")
	}
	if len(a.ownedLimiters) != 21 {
		t.Fatalf("ownedLimiters = %d, want 21 default limiters", len(a.ownedLimiters))
	}
}

func TestNewWithStore_SessionRateLimitRotate(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	store := memstore.New()
	custom := ratelimit.NewLimiter(time.Minute, 1)

	a, err := NewWithStore(store, cfg, WithRateLimiters(ratelimit.RateLimiters{Session: custom}))
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if a.sessionLimiter != ratelimit.RateLimiter(custom) {
		t.Fatal("custom session limiter was not injected")
	}
	if a.sessionIPLimiter == nil {
		t.Fatal("expected default session IP limiter")
	}

	uid := uuid.New()
	if err := store.Users().Create(context.Background(), &db.User{
		ID: uid, Email: uid.String() + "@seed.example", PasswordHash: "hash",
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, rawID, err := a.SessionService().CreateSession(
		context.Background(), uid, 0, db.SessionTypeCookie, "127.0.0.1", "ua",
	)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	csrfTok, err := csrf.GenerateToken()
	if err != nil {
		t.Fatalf("csrf.GenerateToken: %v", err)
	}
	rotate := func(sessID, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/session/rotate", nil)
		req.AddCookie(&http.Cookie{Name: a.cfg.Session.CookieName, Value: sessID})
		req.AddCookie(&http.Cookie{Name: a.cfg.CSRF.CookieName, Value: tok})
		req.Header.Set(a.cfg.CSRF.HeaderName, tok)
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		return rec
	}
	cookieVal := func(rec *httptest.ResponseRecorder, name string) string {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c.Value
			}
		}
		return ""
	}

	rec := rotate(rawID, csrfTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("first rotate: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	sid := cookieVal(rec, a.cfg.Session.CookieName)
	tok := cookieVal(rec, a.cfg.CSRF.CookieName)
	if sid == "" || tok == "" {
		t.Fatal("first rotate must set fresh session+csrf cookies")
	}
	rec = rotate(sid, tok)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second rotate: expected 429, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}
	if _, err := a.SessionService().GetSession(context.Background(), sid); err != nil {
		t.Fatalf("session must stay valid after block: %v", err)
	}
}

func TestNewWithStore_MagicLinkCustomRateLimiters(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.MagicLink.Enabled = true
	cfg.EmailHooks.SendMagicLinkEmail = func(context.Context, string, string) error { return nil }

	defaultAuth, err := NewWithStore(memstore.New(), cfg)
	if err != nil {
		t.Fatalf("NewWithStore (defaults): %v", err)
	}
	defaultOwned := len(defaultAuth.ownedLimiters)
	if err := defaultAuth.Close(); err != nil {
		t.Fatalf("Close (defaults): %v", err)
	}

	magicLink := &stubRateLimiter{allowResp: true}
	magicLinkIP := &stubRateLimiter{allowResp: true}
	a, err := NewWithStore(memstore.New(), cfg, WithRateLimiters(ratelimit.RateLimiters{
		MagicLink:   magicLink,
		MagicLinkIP: magicLinkIP,
	}))
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	if a.magicLinkLimiter != magicLink || a.magicLinkIPLimiter != magicLinkIP {
		t.Fatal("custom magic-link limiters were not stored")
	}
	if got := len(a.ownedLimiters); got != defaultOwned-2 {
		t.Fatalf("ownedLimiters = %d, want %d (defaults minus two caller-owned limiters)", got, defaultOwned-2)
	}
}

// limiterPointer returns the identity of the limiter stored in an unexported
// interface field. The field must hold a pointer limiter.
func limiterPointer(t *testing.T, target any, field string) uintptr {
	t.Helper()
	v := reflect.ValueOf(target).Elem().FieldByName(field)
	if !v.IsValid() {
		t.Fatalf("%T has no field %q", target, field)
	}
	if v.IsNil() {
		return 0
	}
	if v.Elem().Kind() != reflect.Ptr {
		t.Fatalf("%T.%s holds %s, want a pointer limiter", target, field, v.Elem().Kind())
	}
	return v.Elem().Pointer()
}

func TestNewWithStore_HandlerLimitersMatchAuth(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.TOTP.EncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.MagicLink.Enabled = true
	cfg.EmailHooks.SendMagicLinkEmail = func(context.Context, string, string) error { return nil }

	newLimiter := func() ratelimit.RateLimiter {
		return &stubRateLimiter{allowResp: true}
	}
	l := ratelimit.RateLimiters{
		Login:             newLimiter(),
		LoginIP:           newLimiter(),
		Signup:            newLimiter(),
		SignupIP:          newLimiter(),
		Reset:             newLimiter(),
		ResetIP:           newLimiter(),
		Resend:            newLimiter(),
		ResendIP:          newLimiter(),
		Profile:           newLimiter(),
		ProfileIP:         newLimiter(),
		Delete:            newLimiter(),
		DeleteIP:          newLimiter(),
		Session:           newLimiter(),
		SessionIP:         newLimiter(),
		Logout:            newLimiter(),
		LogoutIP:          newLimiter(),
		OAuthIP:           newLimiter(),
		TOTP:              newLimiter(),
		MagicLink:         newLimiter(),
		MagicLinkIP:       newLimiter(),
		PasskeyRegister:   newLimiter(),
		PasskeyRegisterIP: newLimiter(),
		Audit:             newLimiter(),
		AuditIP:           newLimiter(),
	}

	a, err := NewWithStore(memstore.New(), cfg, WithRateLimiters(l))
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	h, ok := a.Handler().(*handler.Handler)
	if !ok {
		t.Fatalf("Auth.Handler() = %T, want *handler.Handler", a.Handler())
	}

	fields := []string{
		"loginLimiter",
		"loginIPLimiter",
		"signupLimiter",
		"signupIPLimiter",
		"resetLimiter",
		"resetIPLimiter",
		"resendLimiter",
		"resendIPLimiter",
		"profileLimiter",
		"profileIPLimiter",
		"deleteLimiter",
		"deleteIPLimiter",
		"sessionLimiter",
		"sessionIPLimiter",
		"logoutLimiter",
		"logoutIPLimiter",
		"oauthIPLimiter",
		"totpLimiter",
		"magicLinkLimiter",
		"magicLinkIPLimiter",
		"passkeyRegisterLimiter",
		"passkeyRegisterIPLimiter",
		"auditLimiter",
		"auditIPLimiter",
	}
	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			want := limiterPointer(t, a, field)
			got := limiterPointer(t, h, field)
			if want == 0 {
				t.Fatalf("Auth.%s is nil", field)
			}
			if got != want {
				t.Errorf("handler.Handler.%s != Auth.%s", field, field)
			}
		})
	}
}

func TestNewWithStore_MagicLinkRequiresEmailHook(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://auth.example.com"
	cfg.MagicLink.Enabled = true

	if _, err := NewWithStore(memstore.New(), cfg); err == nil {
		t.Fatal("expected error when magic link is enabled without SendMagicLinkEmail")
	}
}
