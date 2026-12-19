package magiclink

import (
	"context"
	"errors"
	"strings"
	"sync"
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
	sessSvc    session.Service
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
		SessionSvc:      sessSvc,
		EmailDispatcher: disp,
		TOTPSvc:         totpSvc,
		HookDispatcher:  hookDisp,
		AuditSvc:        auditSvc,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	env.sessSvc = sessSvc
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

type collectingMagicLinkDispatcher struct {
	mu     sync.Mutex
	tokens []string
}

func (d *collectingMagicLinkDispatcher) DispatchVerification(context.Context, email.VerificationEmailPayload) error {
	return nil
}

func (d *collectingMagicLinkDispatcher) DispatchPasswordReset(context.Context, email.PasswordResetEmailPayload) error {
	return nil
}

func (d *collectingMagicLinkDispatcher) DispatchMagicLink(_ context.Context, p email.MagicLinkEmailPayload) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tokens = append(d.tokens, p.Token)
	return nil
}

func (d *collectingMagicLinkDispatcher) Shutdown(context.Context) error { return nil }

func (d *collectingMagicLinkDispatcher) collected() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tokens...)
}

func TestMagicLink_SecondRequestRotatesFirst(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	seedUser(t, env.store, "rot@example.com", true)

	if err := env.svc.Request(context.Background(), "rot@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request A: %v", err)
	}
	first := env.lastEmail.Token
	if err := env.svc.Request(context.Background(), "rot@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request B: %v", err)
	}
	second := env.lastEmail.Token

	if _, err := env.svc.Verify(context.Background(), first, db.SessionTypeCookie, "127.0.0.1", "ua"); err == nil {
		t.Fatal("Verify(first) succeeded after rotation")
	}
	res, err := env.svc.Verify(context.Background(), second, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Verify(second): %v", err)
	}
	if res.Session == nil {
		t.Fatal("expected session from second token")
	}
}

func TestMagicLink_ConcurrentRequestsLeaveOneLiveToken(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig()
	cfg.MagicLink.Enabled = true
	store := memstore.New()
	seedUser(t, store, "conc@example.com", true)
	disp := &collectingMagicLinkDispatcher{}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	svc, err := NewService(Dependencies{
		Config:          &cfg,
		Store:           store,
		SessionSvc:      sessSvc,
		EmailDispatcher: disp,
		HookDispatcher:  hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- svc.Request(context.Background(), "conc@example.com", "127.0.0.1", "ua")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Request: %v", err)
		}
	}

	tokens := disp.collected()
	if len(tokens) != n {
		t.Fatalf("dispatched tokens = %d, want %d", len(tokens), n)
	}
	live := 0
	for _, tok := range tokens {
		if _, err := svc.Verify(context.Background(), tok, db.SessionTypeCookie, "127.0.0.1", "ua"); err == nil {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("live tokens = %d, want 1", live)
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
	deleteByHash *int
}

func (s *spyMagicLinkStore) DeleteByHash(ctx context.Context, tokenHash []byte) error {
	*s.deleteByHash++
	return s.MagicLinkTokenStore.DeleteByHash(ctx, tokenHash)
}

// spyStore derives its token store from the wrapped Store, counting
// DeleteByHash calls made through it (including inside transactions).
type spyStore struct {
	db.Store
	deleteByHash *int
}

func (s *spyStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return &spyMagicLinkStore{
		MagicLinkTokenStore: s.Store.MagicLinkTokens(),
		deleteByHash:        s.deleteByHash,
	}
}

func (s *spyStore) Transaction(ctx context.Context, fn func(tx db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&spyStore{Store: tx, deleteByHash: s.deleteByHash})
	})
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
			user := seedUser(t, store, "carol@example.com", true)
			pendingHash := []byte("pending-token-minted-before-request")
			if err := store.MagicLinkTokens().Create(context.Background(), &db.MagicLinkToken{
				ID:        uuid.New(),
				UserID:    user.ID,
				Email:     user.Email,
				TokenHash: pendingHash,
				ExpiresAt: time.Now().Add(time.Hour),
				CreatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("seed pending token: %v", err)
			}
			deleteByHash := 0
			wrappedStore := &spyStore{Store: store, deleteByHash: &deleteByHash}

			sessSvc, err := session.NewServiceWithStore(store, &cfg)
			if err != nil {
				t.Fatalf("session.NewServiceWithStore: %v", err)
			}
			hookDisp := hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil)
			t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })

			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           wrappedStore,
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
			if deleteByHash != 1 {
				t.Fatalf("DeleteByHash calls = %d, want 1", deleteByHash)
			}
			// Rotation on request deletes the pre-existing token even
			// though dispatch then fails.
			if _, err := store.MagicLinkTokens().ConsumeByHash(context.Background(), pendingHash, time.Now().UTC()); err == nil {
				t.Fatal("pre-existing pending token survived rotation")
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

// errorStore fails token consumption on the store the service derives its
// token store from.
type errorStore struct {
	db.Store
	err error
}

func (s *errorStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return errorMagicLinkStore{
		MagicLinkTokenStore: s.Store.MagicLinkTokens(),
		err:                 s.err,
	}
}

func (s *errorStore) Transaction(ctx context.Context, fn func(tx db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&errorStore{Store: tx, err: s.err})
	})
}

type recordingAuditLogs struct {
	entries []*db.AuditLog
}

func (r *recordingAuditLogs) Create(_ context.Context, entry *db.AuditLog) error {
	r.entries = append(r.entries, entry)
	return nil
}

func (r *recordingAuditLogs) List(context.Context, db.AuditLogFilter) ([]*db.AuditLog, error) {
	return r.entries, nil
}

type auditRecordingStore struct {
	db.Store
	logs *recordingAuditLogs
}

func (s *auditRecordingStore) AuditLogs() db.AuditLogStore { return s.logs }

type capturingAudit struct {
	entries []*db.AuditLog
}

func (c *capturingAudit) Record(_ context.Context, entry *db.AuditLog) error {
	c.entries = append(c.entries, entry)
	return nil
}

func (c *capturingAudit) RecordTx(_ context.Context, _ db.AuditLogStore, entry *db.AuditLog) error {
	c.entries = append(c.entries, entry)
	return nil
}

func (c *capturingAudit) LogRecorded(_ context.Context, _ *db.AuditLog) {}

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
			auditLogs := &recordingAuditLogs{}
			auditSvc, err := audit.NewService(&auditRecordingStore{Store: store, logs: auditLogs})
			if err != nil {
				t.Fatalf("audit.NewService: %v", err)
			}

			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           &errorStore{Store: store, err: tc.storeErr},
				SessionSvc:      sessSvc,
				EmailDispatcher: disp,
				HookDispatcher:  hookDisp,
				AuditSvc:        auditSvc,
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
			if errors.Is(tc.storeErr, storeErr) && !errors.Is(err, storeErr) {
				t.Fatalf("Verify() error = %v, want original cause preserved", err)
			}
			if len(auditLogs.entries) != 1 {
				t.Fatalf("audit entries = %d, want 1", len(auditLogs.entries))
			}
			entry := auditLogs.entries[0]
			if entry.UserID != uuid.Nil {
				t.Fatalf("failure audit user = %s, want anonymous", entry.UserID)
			}
			if meta := entry.Metadata; !strings.Contains(meta, tc.wantReason) {
				t.Fatalf("audit metadata = %q, want reason %q", meta, tc.wantReason)
			}
		})
	}
}

type failingClaimStore struct {
	db.Store
	err error
}

func (s failingClaimStore) ClaimedEmails() db.ClaimedEmailStore {
	return &failingClaim{ClaimedEmailStore: s.Store.ClaimedEmails(), err: s.err}
}

func (s failingClaimStore) Transaction(ctx context.Context, fn func(tx db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(failingClaimStore{Store: tx, err: s.err})
	})
}

type failingClaim struct {
	db.ClaimedEmailStore
	err error
}

func (f *failingClaim) Claim(context.Context, string, uuid.UUID, bool) error { return f.err }

func TestMagicLink_VerifyMailboxProofErrorShape(t *testing.T) {
	t.Parallel()

	storeErr := errors.New("connection reset by peer")
	cases := []struct {
		name     string
		claimErr error
		wantCode autherr.Code
		wantIs   error
	}{
		{"address claimed", autherr.ErrEmailClaimed, autherr.CodeEmailAlreadyExists, autherr.ErrEmailClaimed},
		{"database outage", storeErr, autherr.CodeDatabaseError, storeErr},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.MagicLink.Enabled = true
			store := memstore.New()
			user := seedUser(t, store, "dana@example.com", false)

			sessSvc, err := session.NewServiceWithStore(store, &cfg)
			if err != nil {
				t.Fatalf("session.NewServiceWithStore: %v", err)
			}
			disp := email.NewAsyncDispatcher(email.DispatcherConfig{BaseURL: "https://app.example.com"}, nil)
			t.Cleanup(func() { _ = disp.Shutdown(context.Background()) })
			hookDisp := hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil)
			t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })

			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           failingClaimStore{Store: store, err: tc.claimErr},
				SessionSvc:      sessSvc,
				EmailDispatcher: disp,
				HookDispatcher:  hookDisp,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}

			rawToken, hash, err := crypto.GenerateToken()
			if err != nil {
				t.Fatalf("GenerateToken: %v", err)
			}
			if err := store.MagicLinkTokens().Create(context.Background(), &db.MagicLinkToken{
				ID:        uuid.New(),
				UserID:    user.ID,
				Email:     user.Email,
				TokenHash: hash[:],
				ExpiresAt: time.Now().Add(time.Minute),
				CreatedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("Create: %v", err)
			}

			_, err = svc.Verify(context.Background(), rawToken, db.SessionTypeCookie, "127.0.0.1", "ua")
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != tc.wantCode {
				t.Fatalf("Verify() error = %v, want code %s", err, tc.wantCode)
			}
			if !errors.Is(err, tc.wantIs) {
				t.Fatalf("Verify() error = %v, want %v in chain", err, tc.wantIs)
			}
		})
	}
}

type stubTOTP struct {
	enabled   bool
	challenge string
	statusID  uuid.UUID
}

func (s *stubTOTP) Enroll(context.Context, uuid.UUID) (*totp.EnrollmentResponse, error) {
	return nil, nil
}

func (s *stubTOTP) ConfirmEnrollment(context.Context, uuid.UUID, string) ([]string, error) {
	return nil, nil
}

func (s *stubTOTP) CreateChallengeToken(_ context.Context, userID uuid.UUID) (string, error) {
	s.statusID = userID
	return s.challenge, nil
}

func (s *stubTOTP) ValidateChallengeToken(context.Context, string) (*db.TwoFactorToken, error) {
	return nil, nil
}

func (s *stubTOTP) RecordTokenAttempt(context.Context, string) (int, error) { return 0, nil }

func (s *stubTOTP) VerifyCode(context.Context, uuid.UUID, string, string) error { return nil }

func (s *stubTOTP) VerifyBackupCode(context.Context, uuid.UUID, string, string) error { return nil }

func (s *stubTOTP) ConsumeChallengeToken(context.Context, string) (*db.UserView, error) {
	return nil, nil
}

func (s *stubTOTP) DisableTOTP(context.Context, uuid.UUID, string, string) error { return nil }

func (s *stubTOTP) Status(_ context.Context, userID uuid.UUID) (bool, error) {
	s.statusID = userID
	return s.enabled, nil
}

func (s *stubTOTP) RetryAfter(uuid.UUID) time.Duration { return 0 }

// TestMagicLink_IssuedTokenVerifiesViaStore: the token store is derived
// solely from Store, so a Request-issued token verifies on the same store.
func TestMagicLink_IssuedTokenVerifiesViaStore(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultConfig()
	cfg.MagicLink.Enabled = true
	store := memstore.New()
	seedUser(t, store, "split@example.com", true)
	disp := &collectingMagicLinkDispatcher{}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	svc, err := NewService(Dependencies{
		Config:          &cfg,
		Store:           store,
		SessionSvc:      sessSvc,
		EmailDispatcher: disp,
		HookDispatcher:  hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Request(context.Background(), "split@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	tokens := disp.collected()
	if len(tokens) != 1 {
		t.Fatalf("dispatched tokens = %d, want 1", len(tokens))
	}
	if _, err := svc.Verify(context.Background(), tokens[0], db.SessionTypeCookie, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Verify issued token: %v", err)
	}
}

func TestMagicLink_VerifyClaimsMailboxOnce(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	ctx := context.Background()
	user := seedUser(t, env.store, "dave@example.com", false)

	_, oldRaw, err := env.sessSvc.CreateSession(ctx, user.ID, user.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := env.store.OAuthAccounts().Create(ctx, &db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         user.ID,
		ProviderID:     "google",
		ProviderUserID: "google-1",
		Email:          user.Email,
		Verified:       false,
	}); err != nil {
		t.Fatalf("OAuthAccounts().Create: %v", err)
	}

	if err := env.svc.Request(ctx, "dave@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	if _, err := env.svc.Verify(ctx, env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reloaded, err := env.store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if !reloaded.EmailVerified {
		t.Fatal("expected EmailVerified after magic link verification")
	}
	if reloaded.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion = %d, want 1", reloaded.CredentialVersion)
	}
	if _, err := env.sessSvc.GetSession(ctx, oldRaw); err == nil {
		t.Fatal("expected prior session to be invalidated")
	}
	links, err := env.store.OAuthAccounts().GetByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("OAuthAccounts().GetByUserID: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("unverified oauth links = %d, want 0", len(links))
	}

	// A second login must not rotate the credential again.
	if err := env.svc.Request(ctx, "dave@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("second Request: %v", err)
	}
	if _, err := env.svc.Verify(ctx, env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("second Verify: %v", err)
	}
	again, err := env.store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if again.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion after second login = %d, want 1", again.CredentialVersion)
	}
}

func TestMagicLink_VerifyTOTPAfterClaim(t *testing.T) {
	t.Parallel()
	totpStub := &stubTOTP{enabled: true, challenge: "challenge-token"}
	env := newTestEnv(t, true, totpStub)
	ctx := context.Background()
	user := seedUser(t, env.store, "erin@example.com", false)

	if err := env.svc.Request(ctx, "erin@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	res, err := env.svc.Verify(ctx, env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.RequiresTOTP || res.ChallengeToken != "challenge-token" {
		t.Fatalf("Verify result = %+v, want TOTP challenge", res)
	}
	if totpStub.statusID != user.ID {
		t.Fatalf("TOTP status user = %v, want %v", totpStub.statusID, user.ID)
	}
	reloaded, err := env.store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if reloaded.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion = %d, want 1", reloaded.CredentialVersion)
	}
}

type serviceHarness struct {
	svc       Service
	lastEmail email.MagicLinkEmailPayload
}

func newServiceHarness(t *testing.T, store db.Store, auditSvc audit.Service) *serviceHarness {
	t.Helper()
	h := &serviceHarness{}
	cfg := config.DefaultConfig()
	cfg.MagicLink.Enabled = true

	disp := email.NewAsyncDispatcher(email.DispatcherConfig{
		BaseURL:                   "https://app.example.com",
		DisableAsyncEmailDispatch: true,
		SendMagicLinkEmail: func(_ context.Context, p email.MagicLinkEmailPayload) error {
			h.lastEmail = p
			return nil
		},
	}, nil)
	t.Cleanup(func() { _ = disp.Shutdown(context.Background()) })

	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	hookDisp := hooks.NewDispatcher(hooks.Hooks{}, hooks.ModeBlocking, 0, nil)
	t.Cleanup(func() { _ = hookDisp.Shutdown(context.Background()) })

	h.svc, err = NewService(Dependencies{
		Config:          &cfg,
		Store:           store,
		SessionSvc:      sessSvc,
		EmailDispatcher: disp,
		HookDispatcher:  hookDisp,
		AuditSvc:        auditSvc,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return h
}

// addressChangingStore commits an address change right after the unlocked
// read, simulating a concurrent profile update before the proof transaction.
type addressChangingStore struct {
	db.Store
	newEmail     string
	markVerified bool
	changed      bool
}

func (s *addressChangingStore) Users() db.UserStore {
	return &addressChangingUserStore{UserStore: s.Store.Users(), parent: s}
}

type addressChangingUserStore struct {
	db.UserStore
	parent *addressChangingStore
}

func (u *addressChangingUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	user, err := u.UserStore.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.parent.changed {
		return user, nil
	}
	u.parent.changed = true
	stale := *user
	user.Email = db.NormalizeEmail(u.parent.newEmail)
	user.EmailVerified = u.parent.markVerified
	if err := u.parent.Store.Users().Update(ctx, user); err != nil {
		return nil, err
	}
	return &stale, nil
}

func TestMagicLink_VerifyRechecksAddressInsideProof(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := memstore.New()
	user := seedUser(t, base, "gina@example.com", false)
	auditCapture := &capturingAudit{}
	h := newServiceHarness(t, base, auditCapture)

	if err := h.svc.Request(ctx, "gina@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}

	raced := &addressChangingStore{Store: base, newEmail: "mallory@example.com"}
	racedSvc := newServiceHarness(t, raced, auditCapture)
	if _, err := racedSvc.svc.Verify(ctx, h.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua"); !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("Verify() error = %v, want CodeMagicLinkTokenInvalid", err)
	}

	reloaded, err := base.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if reloaded.EmailVerified {
		t.Fatal("address-changed proof must not verify the mailbox")
	}
	if reloaded.CredentialVersion != 0 {
		t.Fatalf("CredentialVersion = %d, want 0", reloaded.CredentialVersion)
	}
	var sawAddressChanged bool
	for _, entry := range auditCapture.entries {
		if strings.Contains(entry.Metadata, `"reason":"address_changed"`) {
			sawAddressChanged = true
		}
	}
	if !sawAddressChanged {
		t.Fatal("expected address_changed failure audit")
	}
}

func TestMagicLink_VerifyRejectsVerifiedOwnerWithChangedAddress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := memstore.New()
	user := seedUser(t, base, "gina@example.com", false)
	auditCapture := &capturingAudit{}
	h := newServiceHarness(t, base, auditCapture)

	if err := h.svc.Request(ctx, "gina@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}

	// The unlocked read still says unverified, so the proof transaction runs;
	// under the lock the owner is already verified for a different address.
	raced := &addressChangingStore{
		Store:        base,
		newEmail:     "mallory@example.com",
		markVerified: true,
	}
	racedSvc := newServiceHarness(t, raced, auditCapture)
	res, err := racedSvc.svc.Verify(ctx, h.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("Verify() error = %v, want CodeMagicLinkTokenInvalid", err)
	}
	if res != nil {
		t.Fatalf("Verify() result = %+v, want nil (no session)", res)
	}

	sessions, err := base.Sessions().ListByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListByUserID: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions = %d, want 0", len(sessions))
	}
}

// staleReadStore makes the next unlocked user read look like it happened
// before another proof committed, without requiring a real database race.
type staleReadStore struct {
	db.Store
	stale *db.User
	used  bool
}

func (s *staleReadStore) Users() db.UserStore {
	return &staleReadUserStore{UserStore: s.Store.Users(), parent: s}
}

type staleReadUserStore struct {
	db.UserStore
	parent *staleReadStore
}

func (u *staleReadUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	if !u.parent.used {
		u.parent.used = true
		stale := *u.parent.stale
		return &stale, nil
	}
	return u.UserStore.GetByID(ctx, id)
}

func TestMagicLink_SecondProofDoesNotRotateOrPurge(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	ctx := context.Background()
	user := seedUser(t, env.store, "hank@example.com", false)

	createToken := func() string {
		t.Helper()
		raw, hash, err := crypto.GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken: %v", err)
		}
		if err := env.store.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
			ID:        uuid.New(),
			UserID:    user.ID,
			Email:     user.Email,
			TokenHash: hash[:],
			ExpiresAt: time.Now().Add(time.Minute),
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("Create token: %v", err)
		}
		return raw
	}

	first, err := env.svc.Verify(ctx, createToken(), db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if first.RawSessionToken == "" {
		t.Fatal("expected first proof to create a session")
	}

	stale := &db.User{ID: user.ID, Email: user.Email, EmailVerified: false}
	staleSvc := newServiceHarness(t, &staleReadStore{Store: env.store, stale: stale}, nil)
	if _, err := staleSvc.svc.Verify(ctx, createToken(), db.SessionTypeCookie, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("second Verify: %v", err)
	}

	again, err := env.store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if again.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion = %d, want 1 after two proofs", again.CredentialVersion)
	}
	if _, err := env.sessSvc.GetSession(ctx, first.RawSessionToken); err != nil {
		t.Fatalf("first session was purged by the second proof: %v", err)
	}
}

// staleEmailStore returns a pre-change snapshot from the first unlocked
// GetByEmail, simulating a request that read the user before an email change.
type staleEmailStore struct {
	db.Store
	stale *db.User
	used  bool
}

func (s *staleEmailStore) Users() db.UserStore {
	return &staleEmailUserStore{UserStore: s.Store.Users(), parent: s}
}

type staleEmailUserStore struct {
	db.UserStore
	parent *staleEmailStore
}

func (u *staleEmailUserStore) GetByEmail(ctx context.Context, addr string) (*db.User, error) {
	if !u.parent.used {
		u.parent.used = true
		stale := *u.parent.stale
		return &stale, nil
	}
	return u.UserStore.GetByEmail(ctx, addr)
}

func TestMagicLink_StaleRequestDoesNotDeleteFresherToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := memstore.New()
	user := seedUser(t, base, "old@example.com", true)

	// Email changes, then a fresher request mints a live token for the
	// new address.
	user.Email = db.NormalizeEmail("new@example.com")
	if err := base.Users().Update(ctx, user); err != nil {
		t.Fatalf("Users().Update: %v", err)
	}
	rawB, hashB, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if err := base.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		Email:     user.Email,
		TokenHash: hashB[:],
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Create fresher token: %v", err)
	}

	stale := &db.User{ID: user.ID, Email: "old@example.com", EmailVerified: true}
	h := newServiceHarness(t, &staleEmailStore{Store: base, stale: stale}, nil)

	if err := h.svc.Request(ctx, "old@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("stale Request: %v", err)
	}
	if h.lastEmail.Token != "" {
		t.Fatal("stale request dispatched a magic link to the old address")
	}
	res, err := h.svc.Verify(ctx, rawB, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Verify fresher token: %v", err)
	}
	if res.Session == nil {
		t.Fatal("expected session from fresher token")
	}
}

func TestMagicLink_VerifyRejectsTokenAfterAddressChange(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true, nil)
	ctx := context.Background()
	user := seedUser(t, env.store, "frank@example.com", true)

	if err := env.svc.Request(ctx, "frank@example.com", "127.0.0.1", "ua"); err != nil {
		t.Fatalf("Request: %v", err)
	}

	user.Email = db.NormalizeEmail("mallory@example.com")
	user.EmailVerified = false
	if err := env.store.Users().Update(ctx, user); err != nil {
		t.Fatalf("Users().Update: %v", err)
	}

	_, err := env.svc.Verify(ctx, env.lastEmail.Token, db.SessionTypeCookie, "127.0.0.1", "ua")
	if !errors.Is(err, autherr.New(autherr.CodeMagicLinkTokenInvalid, "", nil)) {
		t.Fatalf("Verify() error = %v, want CodeMagicLinkTokenInvalid", err)
	}
}

// retryStore runs a transaction callback once per entry in lockEmails,
// each in its own underlying transaction, with the locked user showing
// that attempt's email. It models a store that retries after a transient
// commit failure.
type retryStore struct {
	db.Store
	lockEmails []string
}

func (s *retryStore) Transaction(
	ctx context.Context,
	fn func(tx db.Store) error,
) error {
	for _, email := range s.lockEmails {
		err := s.Store.Transaction(ctx, func(tx db.Store) error {
			return fn(&retryTxStore{Store: tx, lockEmail: email})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

type retryTxStore struct {
	db.Store
	lockEmail string
}

func (s *retryTxStore) Users() db.UserStore {
	return &retryUserStore{
		UserStore: s.Store.Users(),
		email:     s.lockEmail,
	}
}

type retryUserStore struct {
	db.UserStore
	email string
}

func (u *retryUserStore) GetByIDExclusive(
	ctx context.Context,
	id uuid.UUID,
) (*db.User, error) {
	user, err := u.UserStore.GetByIDExclusive(ctx, id)
	if err != nil {
		return nil, err
	}
	user.Email = db.NormalizeEmail(u.email)
	return user, nil
}

func TestMagicLink_RequestTransactionRetry(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		lockEmails []string
		wantEmail  bool
	}{
		{
			name:       "superseded then matched dispatches",
			lockEmails: []string{"other@example.com", "retry@example.com"},
			wantEmail:  true,
		},
		{
			name:       "matched then superseded dispatches nothing",
			lockEmails: []string{"retry@example.com", "other@example.com"},
			wantEmail:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			base := memstore.New()
			seedUser(t, base, "retry@example.com", true)
			disp := &collectingMagicLinkDispatcher{}
			cfg := config.DefaultConfig()
			cfg.MagicLink.Enabled = true
			store := &retryStore{Store: base, lockEmails: tc.lockEmails}
			sessSvc, err := session.NewServiceWithStore(base, &cfg)
			if err != nil {
				t.Fatalf("session.NewServiceWithStore: %v", err)
			}
			svc, err := NewService(Dependencies{
				Config:          &cfg,
				Store:           store,
				SessionSvc:      sessSvc,
				EmailDispatcher: disp,
				HookDispatcher: hooks.NewDispatcher(
					hooks.Hooks{}, hooks.ModeBlocking, 0, nil,
				),
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if err := svc.Request(
				ctx, "retry@example.com", "127.0.0.1", "ua",
			); err != nil {
				t.Fatalf("Request: %v", err)
			}
			tokens := disp.collected()
			if tc.wantEmail {
				if len(tokens) != 1 || tokens[0] == "" {
					t.Fatalf("dispatched = %v, want 1 token", tokens)
				}
				if _, err := svc.Verify(
					ctx, tokens[0], db.SessionTypeCookie,
					"127.0.0.1", "ua",
				); err != nil {
					t.Fatalf("Verify dispatched token: %v", err)
				}
			} else if len(tokens) != 0 {
				t.Fatalf("dispatched = %v, want none", tokens)
			}
		})
	}
}
