package magiclink

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
)

type testEnv struct {
	cfg        *config.Config
	store      *memstore.Store
	svc        Service
	lastEmail  *email.MagicLinkEmailPayload
	hookEvents []string
}

func newTestEnv(t *testing.T, enabled bool, totpSvc totp.Service) *testEnv {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.MagicLink.Enabled = enabled

	store := memstore.New()
	env := &testEnv{cfg: &cfg, store: store}

	disp := email.NewAsyncDispatcher(email.DispatcherConfig{
		BaseURL:                   "https://app.example.com",
		DisableAsyncEmailDispatch: true,
		SendMagicLinkEmail: func(_ context.Context, p email.MagicLinkEmailPayload) error {
			cp := p
			env.lastEmail = &cp
			return nil
		},
	}, nil)
	t.Cleanup(func() { _ = disp.Shutdown(context.Background()) })

	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewService: %v", err)
	}
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}

	hookDisp := hooks.NewDispatcher(hooks.Hooks{
		OnMagicLinkRequested: func(_ context.Context, _ hooks.Event) error {
			env.hookEvents = append(env.hookEvents, "requested")
			return nil
		},
		OnMagicLinkVerified: func(_ context.Context, _ hooks.Event) error {
			env.hookEvents = append(env.hookEvents, "verified")
			return nil
		},
		OnMagicLinkFailed: func(_ context.Context, _ hooks.Event) error {
			env.hookEvents = append(env.hookEvents, "failed")
			return nil
		},
	}, hooks.ModeBlocking, 0, nil)
	t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })

	svc, err := NewService(Dependencies{
		Config:          &cfg,
		Store:           store,
		MagicLinkStore:  store.MagicLinkTokens(),
		SessionSvc:      sessSvc,
		EmailDispatcher: disp,
		TOTPSvc:         totpSvc,
		HookDispatcher:  hookDisp,
		AuditSvc:        auditSvc,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	env.svc = svc
	return env
}

func seedUser(t *testing.T, store *memstore.Store, addr string, verified bool) *db.User {
	t.Helper()
	u := &db.User{
		ID:            uuid.New(),
		Email:         db.NormalizeEmail(addr),
		EmailVerified: verified,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), u); err != nil {
		t.Fatalf("seedUser: %v", err)
	}
	return u
}

func TestNewService_NilDependencies(t *testing.T) {
	t.Parallel()
	if _, err := NewService(Dependencies{}); err == nil {
		t.Fatal("expected error for nil dependencies")
	}
}

func TestMagicLink_RequestAndVerify(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	user := seedUser(t, env.store, "Alice@Example.com", false)

	if err := env.svc.Request(context.Background(), "alice@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request() error = %v", err)
	}
	if env.lastEmail == nil || env.lastEmail.Token == "" {
		t.Fatal("expected magic link email to be dispatched")
	}

	res, err := env.svc.Verify(context.Background(), env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if res.RequiresTOTP {
		t.Fatal("expected RequiresTOTP=false")
	}
	if res.Session == nil || res.RawSessionToken == "" {
		t.Fatal("expected session to be created")
	}
	if !res.User.EmailVerified {
		t.Fatal("expected EmailVerified to be marked true")
	}
	if res.User.ID != user.ID {
		t.Fatalf("User.ID = %v, want %v", res.User.ID, user.ID)
	}

	// Replay must fail.
	_, err = env.svc.Verify(context.Background(), env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("expected CodeMagicLinkTokenInvalid on replay, got %v", err)
	}
}

func TestMagicLink_UnknownEmailAntiEnumeration(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)

	if err := env.svc.Request(context.Background(), "nobody@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("expected nil error for unknown email, got %v", err)
	}
	if env.lastEmail != nil {
		t.Fatal("expected no email dispatched for unknown email")
	}
}

func TestMagicLink_Disabled(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, false, nil)

	err := env.svc.Request(context.Background(), "a@example.com", "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkNotEnabled, "", nil)) {
		t.Fatalf("expected CodeMagicLinkNotEnabled, got %v", err)
	}

	_, err = env.svc.Verify(context.Background(), "tok", db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkNotEnabled, "", nil)) {
		t.Fatalf("expected CodeMagicLinkNotEnabled, got %v", err)
	}
}

func TestMagicLink_ExpiredAndMalformedToken(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	user := seedUser(t, env.store, "bob@example.com", true)

	_, err := env.svc.Verify(context.Background(), "not-hex", db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("expected CodeMagicLinkTokenInvalid, got %v", err)
	}

	rawHex, hash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	err = env.store.MagicLinkTokens().Create(context.Background(), &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: hash[:],
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
		CreatedAt: time.Now().UTC().Add(-16 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	_, err = env.svc.Verify(context.Background(), rawHex, db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("expected CodeMagicLinkTokenInvalid for expired token, got %v", err)
	}
}

type spyMagicLinkStore struct {
	db.MagicLinkTokenStore
	deleteByUserID int
}

func (s *spyMagicLinkStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	s.deleteByUserID++
	return s.MagicLinkTokenStore.DeleteByUserID(ctx, userID)
}

type failingMagicLinkDispatcher struct{ err error }

func (d failingMagicLinkDispatcher) DispatchVerification(context.Context, email.VerificationEmailPayload) error {
	return nil
}

func (d failingMagicLinkDispatcher) DispatchPasswordReset(context.Context, email.PasswordResetEmailPayload) error {
	return nil
}

func (d failingMagicLinkDispatcher) DispatchMagicLink(context.Context, email.MagicLinkEmailPayload) error {
	return d.err
}

func (d failingMagicLinkDispatcher) Shutdown(context.Context) error { return nil }

func TestMagicLink_RequestDispatchFailureIsIndistinguishable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		dispatcher func(t *testing.T) email.Dispatcher
	}{
		{"nil hook", func(t *testing.T) email.Dispatcher {
			t.Helper()
			d := email.NewAsyncDispatcher(email.DispatcherConfig{BaseURL: "https://app.example.com"}, nil)
			t.Cleanup(func() { _ = d.Shutdown(context.Background()) })
			return d
		}},
		{"closed dispatcher", func(t *testing.T) email.Dispatcher {
			t.Helper()
			d := email.NewAsyncDispatcher(email.DispatcherConfig{
				BaseURL:            "https://app.example.com",
				SendMagicLinkEmail: func(context.Context, email.MagicLinkEmailPayload) error { return nil },
			}, nil)
			if err := d.Shutdown(context.Background()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			return d
		}},
		{"hook error", func(t *testing.T) email.Dispatcher {
			return failingMagicLinkDispatcher{err: errors.New("smtp down")}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.MagicLink.Enabled = true
			store := memstore.New()
			seedUser(t, store, "carol@example.com", true)
			spy := &spyMagicLinkStore{MagicLinkTokenStore: store.MagicLinkTokens()}

			sessSvc, err := session.NewServiceWithStore(store, &cfg)
			if err != nil {
				t.Fatalf("session.NewServiceWithStore: %v", err)
			}
			hookDisp := hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil)
			t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })

			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           store,
				MagicLinkStore:  spy,
				SessionSvc:      sessSvc,
				EmailDispatcher: tc.dispatcher(t),
				HookDispatcher:  hookDisp,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}

			if err := svc.Request(context.Background(), "carol@example.com", "127.0.0.1", "ua"); err != nil {
				t.Fatalf("Request() = %v; want nil", err)
			}
			if spy.deleteByUserID != 1 {
				t.Fatalf("DeleteByUserID calls = %d, want 1", spy.deleteByUserID)
			}
		})
	}
}

type errorMagicLinkStore struct {
	db.MagicLinkTokenStore
	err error
}

func (s errorMagicLinkStore) ConsumeByHash(context.Context, []byte, time.Time) (*db.MagicLinkToken, error) {
	return nil, s.err
}

type capturingAudit struct {
	entries []*db.AuditLog
}

func (c *capturingAudit) Record(_ context.Context, entry *db.AuditLog) error {
	c.entries = append(c.entries, entry)
	return nil
}

func (c *capturingAudit) List(context.Context, db.AuditLogFilter) ([]*db.AuditLog, error) {
	return c.entries, nil
}

func TestMagicLink_VerifyStoreErrorMapping(t *testing.T) {
	t.Parallel()

	storeErr := errors.New("connection reset by peer")
	cases := []struct {
		name       string
		storeErr   error
		wantCode   autherr.Code
		wantReason string
	}{
		{"not found", autherr.ErrNotFound, autherr.CodeMagicLinkTokenInvalid, "invalid_or_replayed"},
		{"database outage", storeErr, autherr.CodeDatabaseError, "store_error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.MagicLink.Enabled = true
			store := memstore.New()
			sessSvc, err := session.NewServiceWithStore(store, &cfg)
			if err != nil {
				t.Fatalf("session.NewServiceWithStore: %v", err)
			}
			disp := email.NewAsyncDispatcher(email.DispatcherConfig{BaseURL: "https://app.example.com"}, nil)
			t.Cleanup(func() { _ = disp.Shutdown(context.Background()) })
			hookDisp := hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil)
			t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })
			auditCapture := &capturingAudit{}

			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           store,
				MagicLinkStore:  errorMagicLinkStore{err: tc.storeErr},
				SessionSvc:      sessSvc,
				EmailDispatcher: disp,
				HookDispatcher:  hookDisp,
				AuditSvc:        auditCapture,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}

			rawToken, _, err := crypto.GenerateToken()
			if err != nil {
				t.Fatalf("GenerateToken: %v", err)
			}
			_, err = svc.Verify(context.Background(), rawToken, db.SessionTypeCookie, "127.0.0.1", "ua")

			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != tc.wantCode {
				t.Fatalf("Verify() error = %v, want code %s", err, tc.wantCode)
			}
			if tc.storeErr == storeErr && !errors.Is(err, storeErr) {
				t.Fatalf("Verify() error = %v, want original cause preserved", err)
			}
			if len(auditCapture.entries) != 1 {
				t.Fatalf("audit entries = %d, want 1", len(auditCapture.entries))
			}
			if meta := auditCapture.entries[0].Metadata; !strings.Contains(meta, tc.wantReason) {
				t.Fatalf("audit metadata = %q, want reason %q", meta, tc.wantReason)
			}
		})
	}
}
