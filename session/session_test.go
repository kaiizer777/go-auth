package session

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

func setupTestStore(t *testing.T) *memstore.Store {
	t.Helper()
	return memstore.New()
}

func mustNewService(t *testing.T, store db.Store, cfg *config.Config) Service {
	t.Helper()
	svc, err := NewServiceWithStore(store, cfg)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}
	return svc
}

func testConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Session.IdleTimeout = 30 * time.Minute
	cfg.Session.AbsoluteMaxAge = 24 * time.Hour
	return &cfg
}

func seedTestUser(t *testing.T, store db.Store, userID uuid.UUID) {
	t.Helper()
	if err := store.Users().Create(context.Background(), &db.User{
		ID:                userID,
		Email:             userID.String() + "@seed.example",
		PasswordHash:      "hash",
		CredentialVersion: 0,
	}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}
}

type bumpBeforeDeleteStore struct {
	base      db.Store
	sessStore db.SessionStore
}

var _ db.Store = (*bumpBeforeDeleteStore)(nil)

func (s *bumpBeforeDeleteStore) Users() db.UserStore       { return s.base.Users() }
func (s *bumpBeforeDeleteStore) Sessions() db.SessionStore { return s.sessStore }
func (s *bumpBeforeDeleteStore) VerificationTokens() db.VerificationTokenStore {
	return s.base.VerificationTokens()
}
func (s *bumpBeforeDeleteStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.base.PasswordResetTokens()
}
func (s *bumpBeforeDeleteStore) OAuthAccounts() db.OAuthAccountStore { return s.base.OAuthAccounts() }
func (s *bumpBeforeDeleteStore) TOTP() db.TOTPStore                  { return s.base.TOTP() }
func (s *bumpBeforeDeleteStore) ClaimedEmails() db.ClaimedEmailStore { return s.base.ClaimedEmails() }
func (s *bumpBeforeDeleteStore) AuditLogs() db.AuditLogStore         { return s.base.AuditLogs() }
func (s *bumpBeforeDeleteStore) WebAuthn() db.WebAuthnStore          { return s.base.WebAuthn() }
func (s *bumpBeforeDeleteStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return s.base.MagicLinkTokens()
}
func (s *bumpBeforeDeleteStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.base.Transaction(ctx, fn)
}
func (s *bumpBeforeDeleteStore) Ping(ctx context.Context) error { return s.base.Ping(ctx) }
func (s *bumpBeforeDeleteStore) Close() error                   { return s.base.Close() }

type bumpBeforeDeleteSessionStore struct {
	base   db.SessionStore
	bumped bool
}

var _ db.SessionStore = (*bumpBeforeDeleteSessionStore)(nil)

func (s *bumpBeforeDeleteSessionStore) Create(ctx context.Context, sess *db.Session) error {
	return s.base.Create(ctx, sess)
}
func (s *bumpBeforeDeleteSessionStore) GetByID(ctx context.Context, id uuid.UUID) (*db.Session, error) {
	return s.base.GetByID(ctx, id)
}
func (s *bumpBeforeDeleteSessionStore) GetByIDHash(ctx context.Context, idHash string) (*db.Session, error) {
	return s.base.GetByIDHash(ctx, idHash)
}
func (s *bumpBeforeDeleteSessionStore) ListByUserID(ctx context.Context, userID uuid.UUID) ([]*db.Session, error) {
	return s.base.ListByUserID(ctx, userID)
}
func (s *bumpBeforeDeleteSessionStore) UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error {
	return s.base.UpdateLastActive(ctx, id, lastActive)
}
func (s *bumpBeforeDeleteSessionStore) Delete(ctx context.Context, id uuid.UUID) (int64, error) {
	return s.base.Delete(ctx, id)
}
func (s *bumpBeforeDeleteSessionStore) DeleteByIDHash(ctx context.Context, idHash string) (int64, error) {
	return s.base.DeleteByIDHash(ctx, idHash)
}
func (s *bumpBeforeDeleteSessionStore) DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error) {
	if !s.bumped {
		s.bumped = true
		_ = s.base.UpdateLastActive(ctx, id, time.Now().UTC())
	}
	return s.base.DeleteIfStale(ctx, id, lastActive)
}
func (s *bumpBeforeDeleteSessionStore) DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error) {
	if !s.bumped {
		s.bumped = true
		if sess, err := s.base.GetByIDHash(ctx, idHash); err == nil {
			_ = s.base.UpdateLastActive(ctx, sess.ID, time.Now().UTC())
		}
	}
	return s.base.DeleteIfStaleByIDHash(ctx, idHash, lastActive)
}
func (s *bumpBeforeDeleteSessionStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	return s.base.DeleteByUserID(ctx, userID)
}
func (s *bumpBeforeDeleteSessionStore) DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error) {
	return s.base.DeleteExpired(ctx, now, idleCutoff)
}
func (s *bumpBeforeDeleteSessionStore) DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error) {
	return s.base.DeleteExpiredByUserID(ctx, userID, now, idleCutoff)
}

func TestGenerateRawID_Entropy(t *testing.T) {
	const count = 1000
	seen := make(map[string]struct{}, count)

	for i := 0; i < count; i++ {
		id, err := generateRawID()
		if err != nil {
			t.Fatalf("generateRawID failed: %v", err)
		}

		if len(id) != 32 {
			t.Fatalf("expected len 32, got %d for %q", len(id), id)
		}

		decoded, err := hex.DecodeString(id)
		if err != nil {
			t.Fatalf("expected valid hex string, got %v for %q", err, id)
		}
		if len(decoded) != 16 {
			t.Fatalf("expected 16 decoded bytes, got %d", len(decoded))
		}

		if _, exists := seen[id]; exists {
			t.Fatalf("collision detected at iteration %d: %q", i, id)
		}
		seen[id] = struct{}{}
	}
}

func TestHashID_Deterministic(t *testing.T) {
	id1 := "0123456789abcdef0123456789abcdef"
	id2 := "fedcba9876543210fedcba9876543210"

	h1 := HashID(id1)
	h1Repeat := HashID(id1)
	h2 := HashID(id2)

	if h1 != h1Repeat {
		t.Fatalf("expected deterministic hash, got %q != %q", h1, h1Repeat)
	}

	if h1 == h2 {
		t.Fatalf("expected distinct hashes for distinct IDs, got identical %q", h1)
	}

	if len(h1) != 64 {
		t.Fatalf("expected 64 chars, got %d", len(h1))
	}

	if _, err := hex.DecodeString(h1); err != nil {
		t.Fatalf("expected valid hex hash, got %v", err)
	}
}

func TestHashID_PreimageSeparation(t *testing.T) {
	t.Parallel()
	rawBytes := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	hexStr := "0123456789abcdef0123456789abcdef"

	// Session HashID hashes the hex string, not the raw bytes.
	if HashID(hexStr) == HashID(string(rawBytes)) {
		t.Fatal("expected distinct digests for hex-string preimage vs raw-byte preimage")
	}
}

func TestNewService_NilGuards(t *testing.T) {
	cfg := testConfig()

	t.Run("nil DB returns error", func(t *testing.T) {
		svc, err := NewServiceWithStore(nil, cfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("typed-nil DB returns error", func(t *testing.T) {
		var typedNil *memstore.Store
		svc, err := NewServiceWithStore(typedNil, cfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("nil cfg defaults", func(t *testing.T) {
		store := setupTestStore(t)
		svc, err := NewServiceWithStore(store, nil)
		if err != nil {
			t.Fatalf("NewServiceWithStore(store, nil): %v", err)
		}
		if svc == nil {
			t.Fatalf("expected non-nil service")
		}
		seedID := uuid.New()
		seedTestUser(t, store, seedID)
		sess, rawID, err := svc.CreateSession(context.Background(), seedID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("CreateSession with defaulted config failed: %v", err)
		}
		if sess == nil || rawID == "" {
			t.Fatalf("unexpected empty session or rawID")
		}
	})
}

func TestCreateSession_StoresHash(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)
	sess, rawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if len(rawID) != 32 {
		t.Fatalf("expected rawID len 32, got %d", len(rawID))
	}

	expectedHash := HashID(rawID)
	if sess.IDHash != expectedHash {
		t.Fatalf("expected domain IDHash %q, got %q", expectedHash, sess.IDHash)
	}

	row, err := store.Sessions().GetByIDHash(context.Background(), expectedHash)
	if err != nil {
		t.Fatalf("failed to query session by hash: %v", err)
	}

	if row.IDHash != expectedHash {
		t.Fatalf("expected DB id_hash %q, got %q", expectedHash, row.IDHash)
	}
	if row.UserID != userID {
		t.Fatalf("expected DB user_id %s, got %s", userID, row.UserID)
	}
	if row.IPAddress != "127.0.0.1" || row.UserAgent != "test-agent" {
		t.Fatalf("unexpected metadata: ip=%q, ua=%q", row.IPAddress, row.UserAgent)
	}

	now := time.Now().UTC()
	if row.LastActiveAt.Before(now.Add(-2*time.Second)) || row.LastActiveAt.After(now.Add(2*time.Second)) {
		t.Fatalf("unexpected LastActiveAt: %v", row.LastActiveAt)
	}
	expectedExpiry := now.Add(cfg.Session.AbsoluteMaxAge)
	if row.AbsoluteExpiresAt.Before(expectedExpiry.Add(-2*time.Second)) || row.AbsoluteExpiresAt.After(expectedExpiry.Add(2*time.Second)) {
		t.Fatalf("unexpected AbsoluteExpiresAt: %v", row.AbsoluteExpiresAt)
	}
}

func TestCreateSession_SessionTypeValidation(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)

	if _, _, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent"); err != nil {
		t.Fatalf("CreateSession(cookie) failed: %v", err)
	}
	if _, _, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.1", "agent"); err != nil {
		t.Fatalf("CreateSession(bearer) failed: %v", err)
	}

	invalidTypes := []db.SessionType{"", "header", "jwt", "unsupported"}
	for _, it := range invalidTypes {
		sess, rawID, err := svc.CreateSession(context.Background(), userID, 0, it, "127.0.0.1", "agent")
		if sess != nil || rawID != "" {
			t.Errorf("expected nil sess and empty rawID for %q, got sess=%+v, rawID=%q", it, sess, rawID)
		}
		if !errors.Is(err, autherr.ErrSessionInvalid) {
			t.Errorf("expected ErrSessionInvalid for %q, got %v", it, err)
		}
	}
}

func TestCreateSession_RejectsStaleCredentialVersion(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	if err := store.Users().Create(context.Background(), &db.User{
		ID:                userID,
		Email:             "stale-mint@example.com",
		PasswordHash:      "hash",
		CredentialVersion: 1,
	}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}

	sess, rawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if sess != nil || rawID != "" {
		t.Fatalf("expected nil sess and empty rawID, got sess=%+v rawID=%q", sess, rawID)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}

	list, err := store.Sessions().ListByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected no session persisted on stale mint, found %d", len(list))
	}
}

func TestCreateSession_RejectsMissingUser(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	missingID := uuid.New()
	sess, rawID, err := svc.CreateSession(context.Background(), missingID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if sess != nil || rawID != "" {
		t.Fatalf("expected nil sess and empty rawID, got sess=%+v rawID=%q", sess, rawID)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
	list, err := store.Sessions().ListByUserID(context.Background(), missingID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected no orphan session persisted, found %d", len(list))
	}
}

func TestGetSession_RejectsMissingUser(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	orphanID := uuid.New()
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}
	now := time.Now().UTC()
	if err := store.Sessions().Create(context.Background(), &db.Session{
		ID:                uuid.New(),
		UserID:            orphanID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		CredentialVersion: 0,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now,
	}); err != nil {
		t.Fatalf("failed to seed orphan session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected nil session for missing user, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), HashID(rawID)); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected orphan session purged, err = %v", err)
	}
}

func TestRotateSession_RejectsMissingUser(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	orphanID := uuid.New()
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}
	now := time.Now().UTC()
	if err := store.Sessions().Create(context.Background(), &db.Session{
		ID:                uuid.New(),
		UserID:            orphanID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		CredentialVersion: 0,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now,
	}); err != nil {
		t.Fatalf("failed to seed orphan session: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), rawID, "2.2.2.2", "agent-new")
	if newSess != nil || newRawID != "" {
		t.Fatalf("expected nil sess and empty rawID, got sess=%+v rawID=%q", newSess, newRawID)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), HashID(rawID)); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected orphan session purged, err = %v", err)
	}
}

func TestRotateSession_CredentialMismatch(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	if err := store.Users().Create(context.Background(), &db.User{
		ID:                userID,
		Email:             "rotate-mismatch@example.com",
		PasswordHash:      "hash",
		CredentialVersion: 0,
	}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}
	_, oldRawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "1.1.1.1", "agent-old")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if _, err := store.Users().IncrementCredentialVersion(context.Background(), userID); err != nil {
		t.Fatalf("failed to bump credential version: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), oldRawID, "2.2.2.2", "agent-new")
	if newSess != nil || newRawID != "" {
		t.Fatalf("expected nil sess and empty rawID, got sess=%+v rawID=%q", newSess, newRawID)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), HashID(oldRawID)); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected stale session row purged, err = %v", err)
	}

	perUser, err := store.Sessions().ListByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("failed to list user sessions: %v", err)
	}
	if len(perUser) != 0 {
		t.Fatalf("expected no sessions remain for user, found %d", len(perUser))
	}
}

func TestGetSession_CredentialMismatch(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	if err := store.Users().Create(context.Background(), &db.User{
		ID:                userID,
		Email:             "get-mismatch@example.com",
		PasswordHash:      "hash",
		CredentialVersion: 0,
	}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}
	_, rawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "1.1.1.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if _, err := store.Users().IncrementCredentialVersion(context.Background(), userID); err != nil {
		t.Fatalf("failed to bump credential version: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected nil session on version mismatch, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), HashID(rawID)); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected stale session row purged, err = %v", err)
	}
}

func TestGetSession_IdleTimeout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(-cfg.Session.IdleTimeout - 2*time.Second),
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now.Add(-cfg.Session.IdleTimeout - 2*time.Second),
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected nil session, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), row.IDHash); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected expired session to be deleted, got err=%v", err)
	}
}

func TestGetSession_IdleCheckDoesNotEvictRefreshedSession(t *testing.T) {
	baseStore := setupTestStore(t)
	cfg := testConfig()
	store := &bumpBeforeDeleteStore{
		base:      baseStore,
		sessStore: &bumpBeforeDeleteSessionStore{base: baseStore.Sessions()},
	}
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, baseStore, userID)
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}

	now := time.Now().UTC()
	staleActive := now.Add(-cfg.Session.IdleTimeout - 5*time.Minute)
	seed := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		IPAddress:         "127.0.0.1",
		UserAgent:         "agent",
		LastActiveAt:      staleActive,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         staleActive,
	}
	if err := baseStore.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if err != nil {
		t.Fatalf("expected active refreshed session, got error: %v", err)
	}
	if sess == nil || sess.IDHash != seed.IDHash {
		t.Fatalf("expected valid session, got %+v", sess)
	}

	if _, err := baseStore.Sessions().GetByID(context.Background(), seed.ID); err != nil {
		t.Fatalf("expected session row to be retained, got err: %v", err)
	}
}

func TestGetSession_AbsoluteTimeout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(-2 * time.Second),
		CreatedAt:         now.Add(-25 * time.Hour),
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected nil session, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), row.IDHash); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected absolute-expired session to be deleted, got err=%v", err)
	}
}

func TestGetSession_Valid(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}

	now := time.Now().UTC()
	initialLastActive := now.Add(-5 * time.Minute).Truncate(time.Second)
	seed := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		IPAddress:         "127.0.0.1",
		UserAgent:         "agent",
		LastActiveAt:      initialLastActive,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now.Add(-10 * time.Minute),
	}
	if err := store.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}

	if sess.IDHash != seed.IDHash {
		t.Fatalf("expected IDHash %q, got %q", seed.IDHash, sess.IDHash)
	}
	if sess.UserID != userID {
		t.Fatalf("expected UserID %s, got %s", userID, sess.UserID)
	}

	// Poll with a bounded timeout for the asynchronous LastActiveAt update to finish
	var row *db.Session
	var updated bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := store.Sessions().GetByIDHash(context.Background(), sess.IDHash); err == nil {
			row = r
			if r.LastActiveAt.After(initialLastActive) {
				updated = true
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !updated {
		t.Fatalf("expected LastActiveAt to be updated past %v within deadline, got %v", initialLastActive, row.LastActiveAt)
	}
}

func TestGetSession_MonotonicLastActiveAtUpdate(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}

	now := time.Now().UTC()
	futureActive := now.Add(10 * time.Minute).Truncate(time.Second)
	seed := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		IPAddress:         "127.0.0.1",
		UserAgent:         "agent",
		LastActiveAt:      futureActive,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now.Add(-10 * time.Minute),
	}
	if err := store.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	if _, err := svc.GetSession(context.Background(), rawID); err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}

	// Wait briefly for background goroutine to complete
	time.Sleep(50 * time.Millisecond)

	row, err := store.Sessions().GetByIDHash(context.Background(), seed.IDHash)
	if err != nil {
		t.Fatalf("failed to query row: %v", err)
	}
	if row.LastActiveAt.Before(futureActive) {
		t.Fatalf("expected LastActiveAt not to regress backward, got %v < %v", row.LastActiveAt, futureActive)
	}
}

func TestGetSession_LastActiveAtThrottling(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}

	now := time.Now().UTC()
	recentActive := now.Add(-10 * time.Second).Truncate(time.Second)
	seed := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		IPAddress:         "127.0.0.1",
		UserAgent:         "agent",
		LastActiveAt:      recentActive,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now.Add(-10 * time.Minute),
	}
	if err := store.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if sess == nil {
		t.Fatal("expected non-nil session")
	}

	row, err := store.Sessions().GetByIDHash(context.Background(), seed.IDHash)
	if err != nil {
		t.Fatalf("failed to query row: %v", err)
	}
	if !row.LastActiveAt.Equal(recentActive) {
		t.Fatalf("expected last_active_at to be unchanged (%v), got %v", recentActive, row.LastActiveAt)
	}

	staleActive := now.Add(-2 * time.Minute).Truncate(time.Second)
	deleted, err := store.Sessions().Delete(context.Background(), seed.ID)
	if err != nil || deleted != 1 {
		t.Fatalf("delete seeded session: count=%d, err=%v", deleted, err)
	}
	missing, err := store.Sessions().Delete(context.Background(), seed.ID)
	if err != nil || missing != 0 {
		t.Fatalf("delete missing session: count=%d, err=%v", missing, err)
	}
	seed.LastActiveAt = staleActive
	if err := store.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to re-seed row with staleActive: %v", err)
	}

	sess2, err := svc.GetSession(context.Background(), rawID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if sess2 == nil {
		t.Fatal("expected non-nil session")
	}

	row, err = store.Sessions().GetByIDHash(context.Background(), seed.IDHash)
	if err != nil {
		t.Fatalf("failed to query row: %v", err)
	}
	if !row.LastActiveAt.After(staleActive) {
		t.Fatalf("expected last_active_at to be updated past %v, got %v", staleActive, row.LastActiveAt)
	}
}

func TestRawIDValidation_MalformedInputs(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	malformedIDs := []struct {
		name  string
		rawID string
	}{
		{"empty", ""},
		{"too short (31 chars)", "0123456789abcdef0123456789abcde"},
		{"too long (33 chars)", "0123456789abcdef0123456789abcdef0"},
		{"non-hex character", "0123456789abcdef0123456789abcdeg"},
	}

	for _, tc := range malformedIDs {
		t.Run(tc.name, func(t *testing.T) {
			sess, err := svc.GetSession(context.Background(), tc.rawID)
			if sess != nil {
				t.Errorf("GetSession(%q): expected nil session, got %+v", tc.rawID, sess)
			}
			if !errors.Is(err, autherr.ErrSessionInvalid) {
				t.Errorf("GetSession(%q): expected ErrSessionInvalid, got %v", tc.rawID, err)
			}

			if err := svc.InvalidateSession(context.Background(), tc.rawID); !errors.Is(err, autherr.ErrSessionInvalid) {
				t.Errorf("InvalidateSession(%q): expected ErrSessionInvalid, got %v", tc.rawID, err)
			}

			rotSess, newRawID, err := svc.RotateSession(context.Background(), tc.rawID, "127.0.0.1", "agent")
			if rotSess != nil || newRawID != "" {
				t.Errorf("RotateSession(%q): expected nil session and empty rawID, got sess=%+v, newRawID=%q", tc.rawID, rotSess, newRawID)
			}
			if !errors.Is(err, autherr.ErrSessionInvalid) {
				t.Errorf("RotateSession(%q): expected ErrSessionInvalid, got %v", tc.rawID, err)
			}
		})
	}
}

func TestGetSession_UnknownToken(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	sess, err := svc.GetSession(context.Background(), "0123456789abcdef0123456789abcdef")
	if sess != nil {
		t.Fatalf("expected nil session, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
}

func TestInvalidateSession_DeletesRow(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	invID := uuid.New()
	seedTestUser(t, store, invID)
	_, rawID, err := svc.CreateSession(context.Background(), invID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if err := svc.InvalidateSession(context.Background(), rawID); err != nil {
		t.Fatalf("InvalidateSession failed: %v", err)
	}

	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected nil session after invalidation, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
}

func TestInvalidateSession_Idempotent(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	invID2 := uuid.New()
	seedTestUser(t, store, invID2)
	_, rawID, err := svc.CreateSession(context.Background(), invID2, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if err := svc.InvalidateSession(context.Background(), rawID); err != nil {
		t.Fatalf("first InvalidateSession failed: %v", err)
	}
	if err := svc.InvalidateSession(context.Background(), rawID); err != nil {
		t.Fatalf("second InvalidateSession failed (must be idempotent): %v", err)
	}
}

func TestInvalidateAllUserSessions(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userA := uuid.New()
	userB := uuid.New()
	seedTestUser(t, store, userA)
	seedTestUser(t, store, userB)

	var tokensA []string
	for i := 0; i < 3; i++ {
		_, rawID, err := svc.CreateSession(context.Background(), userA, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("CreateSession userA failed: %v", err)
		}
		tokensA = append(tokensA, rawID)
	}

	var tokensB []string
	for i := 0; i < 2; i++ {
		_, rawID, err := svc.CreateSession(context.Background(), userB, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("CreateSession userB failed: %v", err)
		}
		tokensB = append(tokensB, rawID)
	}

	if err := svc.InvalidateAllUserSessions(context.Background(), userA); err != nil {
		t.Fatalf("InvalidateAllUserSessions failed: %v", err)
	}

	for _, token := range tokensA {
		_, err := svc.GetSession(context.Background(), token)
		if !errors.Is(err, autherr.ErrSessionInvalid) {
			t.Fatalf("expected ErrSessionInvalid for invalidated userA session, got %v", err)
		}
	}

	for _, token := range tokensB {
		sess, err := svc.GetSession(context.Background(), token)
		if err != nil || sess == nil {
			t.Fatalf("expected userB session to remain valid, got err=%v", err)
		}
	}
}

func TestRotateSession_Transaction(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)
	_, oldRawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "1.1.1.1", "agent-old")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), oldRawID, "2.2.2.2", "agent-new")
	if err != nil {
		t.Fatalf("RotateSession failed: %v", err)
	}

	if newRawID == oldRawID {
		t.Fatal("expected newRawID to differ from oldRawID")
	}
	if len(newRawID) != 32 {
		t.Fatalf("expected newRawID len 32, got %d", len(newRawID))
	}
	if newSess.UserID != userID {
		t.Fatalf("expected preserved UserID %s, got %s", userID, newSess.UserID)
	}
	if newSess.IPAddress != "2.2.2.2" || newSess.UserAgent != "agent-new" {
		t.Fatalf("unexpected rotated metadata: ip=%q, ua=%q", newSess.IPAddress, newSess.UserAgent)
	}

	// Old raw ID must now return ErrSessionInvalid
	oldSess, err := svc.GetSession(context.Background(), oldRawID)
	if oldSess != nil {
		t.Fatalf("expected nil session for oldRawID, got %+v", oldSess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for oldRawID, got %v", err)
	}

	// New raw ID must be valid
	validSess, err := svc.GetSession(context.Background(), newRawID)
	if err != nil || validSess == nil {
		t.Fatalf("expected newRawID to be valid, got err=%v", err)
	}
	if validSess.IDHash != HashID(newRawID) {
		t.Fatalf("expected IDHash %q, got %q", HashID(newRawID), validSess.IDHash)
	}
}

func TestRotateSession_Expired_IdleTimeout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(-cfg.Session.IdleTimeout - 2*time.Second),
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now.Add(-cfg.Session.IdleTimeout - 2*time.Second),
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, newRawID, err := svc.RotateSession(context.Background(), rawID, "1.1.1.1", "agent")
	if sess != nil || newRawID != "" {
		t.Fatalf("expected nil session and empty rawID, got sess=%+v, rawID=%q", sess, newRawID)
	}
	if !errors.Is(err, autherr.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), row.IDHash); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected expired session to be deleted, got err=%v", err)
	}
}

func TestRotateSession_IdleCheckDoesNotEvictRefreshedSession(t *testing.T) {
	baseStore := setupTestStore(t)
	cfg := testConfig()
	store := &bumpBeforeDeleteStore{
		base:      baseStore,
		sessStore: &bumpBeforeDeleteSessionStore{base: baseStore.Sessions()},
	}
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, baseStore, userID)
	rawID, err := generateRawID()
	if err != nil {
		t.Fatalf("generateRawID failed: %v", err)
	}

	now := time.Now().UTC()
	staleActive := now.Add(-cfg.Session.IdleTimeout - 5*time.Minute)
	seed := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		IPAddress:         "127.0.0.1",
		UserAgent:         "agent-old",
		LastActiveAt:      staleActive,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         staleActive,
	}
	if err := baseStore.Sessions().Create(context.Background(), seed); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), rawID, "2.2.2.2", "agent-new")
	if err != nil {
		t.Fatalf("expected RotateSession to succeed on refreshed session, got error: %v", err)
	}
	if newSess == nil || newRawID == "" {
		t.Fatalf("expected rotated session, got sess=%+v, rawID=%q", newSess, newRawID)
	}
}

func TestRotateSession_Expired_AbsoluteTimeout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(-2 * time.Second),
		CreatedAt:         now.Add(-25 * time.Hour),
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	sess, newRawID, err := svc.RotateSession(context.Background(), rawID, "1.1.1.1", "agent")
	if sess != nil || newRawID != "" {
		t.Fatalf("expected nil session and empty rawID, got sess=%+v, rawID=%q", sess, newRawID)
	}
	if !errors.Is(err, autherr.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	if _, err := store.Sessions().GetByIDHash(context.Background(), row.IDHash); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected expired session to be deleted, got err=%v", err)
	}
}

func TestRotateSession_UnknownToken(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	sess, newRawID, err := svc.RotateSession(context.Background(), "0123456789abcdef0123456789abcdef", "1.1.1.1", "agent")
	if sess != nil || newRawID != "" {
		t.Fatalf("expected nil session, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
}

func TestRotateSession_ConcurrentOrDoubleRotate(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	dblID := uuid.New()
	seedTestUser(t, store, dblID)
	_, oldRawID, err := svc.CreateSession(context.Background(), dblID, 0, db.SessionTypeCookie, "1.1.1.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	// First rotation succeeds
	sess1, newRawID1, err1 := svc.RotateSession(context.Background(), oldRawID, "2.2.2.2", "agent-2")
	if err1 != nil || sess1 == nil || newRawID1 == "" {
		t.Fatalf("first rotation failed: %v", err1)
	}

	// Double rotation with the already-deleted old token fails with ErrSessionInvalid
	sess2, newRawID2, err2 := svc.RotateSession(context.Background(), oldRawID, "3.3.3.3", "agent-3")
	if sess2 != nil || newRawID2 != "" {
		t.Fatalf("second rotation should fail, got sess=%+v, newRawID=%q", sess2, newRawID2)
	}
	if !errors.Is(err2, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for double-rotation, got %v", err2)
	}
}

func TestRotateSession_PreservesAbsoluteExpiresAt(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	// Set absolute expiry to 3 hours from now (less than default 24h)
	initialAbsoluteExpiry := now.Add(3 * time.Hour).Truncate(time.Second)
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: initialAbsoluteExpiry,
		CreatedAt:         now.Add(-2 * time.Hour),
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), rawID, "2.2.2.2", "agent-rot")
	if err != nil {
		t.Fatalf("RotateSession failed: %v", err)
	}
	if newRawID == "" {
		t.Fatal("expected non-empty newRawID")
	}

	if !newSess.AbsoluteExpiresAt.Equal(initialAbsoluteExpiry) {
		t.Fatalf("expected preserved AbsoluteExpiresAt %v, got %v", initialAbsoluteExpiry, newSess.AbsoluteExpiresAt)
	}

	dbRow, err := store.Sessions().GetByIDHash(context.Background(), HashID(newRawID))
	if err != nil {
		t.Fatalf("failed to query new session: %v", err)
	}
	if !dbRow.AbsoluteExpiresAt.Equal(initialAbsoluteExpiry) {
		t.Fatalf("expected DB AbsoluteExpiresAt %v, got %v", initialAbsoluteExpiry, dbRow.AbsoluteExpiresAt)
	}
}

func TestRotateSession_PreservesCreatedAt(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	rawID, _ := generateRawID()
	now := time.Now().UTC()
	initialCreatedAt := now.Add(-5 * time.Hour).Truncate(time.Second)
	userID := uuid.New()
	seedTestUser(t, store, userID)
	row := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         initialCreatedAt,
	}
	if err := store.Sessions().Create(context.Background(), row); err != nil {
		t.Fatalf("failed to seed session: %v", err)
	}

	newSess, newRawID, err := svc.RotateSession(context.Background(), rawID, "2.2.2.2", "agent-rot")
	if err != nil {
		t.Fatalf("RotateSession failed: %v", err)
	}

	if !newSess.CreatedAt.Equal(initialCreatedAt) {
		t.Fatalf("expected preserved domain CreatedAt %v, got %v", initialCreatedAt, newSess.CreatedAt)
	}

	dbRow, err := store.Sessions().GetByIDHash(context.Background(), HashID(newRawID))
	if err != nil {
		t.Fatalf("failed to query new session: %v", err)
	}
	if !dbRow.CreatedAt.Equal(initialCreatedAt) {
		t.Fatalf("expected preserved DB CreatedAt %v, got %v", initialCreatedAt, dbRow.CreatedAt)
	}
}

func TestRotateSession_ExpiryWindowGuard(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	t.Run("fails when absolute timeout elapses right at rotation", func(t *testing.T) {
		rawID, _ := generateRawID()
		now := time.Now().UTC()
		userID := uuid.New()
		seedTestUser(t, store, userID)
		row := &db.Session{
			ID:                uuid.New(),
			UserID:            userID,
			IDHash:            HashID(rawID),
			SessionType:       db.SessionTypeCookie,
			LastActiveAt:      now,
			AbsoluteExpiresAt: now.Add(1 * time.Millisecond),
			CreatedAt:         now.Add(-24 * time.Hour),
		}
		if err := store.Sessions().Create(context.Background(), row); err != nil {
			t.Fatalf("failed to seed session: %v", err)
		}

		time.Sleep(5 * time.Millisecond)

		sess, newRawID, err := svc.RotateSession(context.Background(), rawID, "1.1.1.1", "agent")
		if sess != nil || newRawID != "" {
			t.Fatalf("expected nil session and empty rawID, got sess=%+v, rawID=%q", sess, newRawID)
		}
		if !errors.Is(err, autherr.ErrSessionExpired) {
			t.Fatalf("expected ErrSessionExpired, got %v", err)
		}
	})

	t.Run("fails when idle timeout elapses right at rotation", func(t *testing.T) {
		rawID, _ := generateRawID()
		now := time.Now().UTC()
		userID := uuid.New()
		seedTestUser(t, store, userID)
		row := &db.Session{
			ID:                uuid.New(),
			UserID:            userID,
			IDHash:            HashID(rawID),
			SessionType:       db.SessionTypeCookie,
			LastActiveAt:      now.Add(-cfg.Session.IdleTimeout).Add(1 * time.Millisecond),
			AbsoluteExpiresAt: now.Add(24 * time.Hour),
			CreatedAt:         now.Add(-1 * time.Hour),
		}
		if err := store.Sessions().Create(context.Background(), row); err != nil {
			t.Fatalf("failed to seed session: %v", err)
		}

		time.Sleep(5 * time.Millisecond)

		sess, newRawID, err := svc.RotateSession(context.Background(), rawID, "1.1.1.1", "agent")
		if sess != nil || newRawID != "" {
			t.Fatalf("expected nil session and empty rawID, got sess=%+v, rawID=%q", sess, newRawID)
		}
		if !errors.Is(err, autherr.ErrSessionExpired) {
			t.Fatalf("expected ErrSessionExpired, got %v", err)
		}
	})
}

func TestService_ListSessions_PurgesExpired(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)
	userID := uuid.New()
	seedTestUser(t, store, userID)
	ctx := context.Background()

	// 1 active session
	sessActive, _, err := svc.CreateSession(ctx, userID, 0, db.SessionTypeCookie, "127.0.0.1", "active")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// 1 expired by absolute max age
	rawIDExp1, _ := generateRawID()
	expiredRow1 := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawIDExp1),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC().Add(-2 * time.Hour),
		AbsoluteExpiresAt: time.Now().UTC().Add(-1 * time.Hour),
		CreatedAt:         time.Now().UTC().Add(-25 * time.Hour),
	}
	if err := store.Sessions().Create(ctx, expiredRow1); err != nil {
		t.Fatalf("failed to seed expired row: %v", err)
	}

	// 1 expired by idle timeout
	rawIDExp2, _ := generateRawID()
	expiredRow2 := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawIDExp2),
		SessionType:       db.SessionTypeBearer,
		LastActiveAt:      time.Now().UTC().Add(-2 * cfg.Session.IdleTimeout),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC().Add(-1 * time.Hour),
	}
	if err := store.Sessions().Create(ctx, expiredRow2); err != nil {
		t.Fatalf("failed to seed idle expired row: %v", err)
	}

	sessions, err := svc.ListSessions(ctx, userID)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}

	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session, got %d", len(sessions))
	}
	if sessions[0].ID != sessActive.ID {
		t.Errorf("expected session %v, got %v", sessActive.ID, sessions[0].ID)
	}

	// Assert expired sessions were purged from DB
	remaining, err := store.Sessions().ListByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list remaining sessions: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("expected 1 row remaining in DB after purge, found %d", len(remaining))
	}
}

type noopDeleteSessionStore struct {
	base db.SessionStore
}

var _ db.SessionStore = (*noopDeleteSessionStore)(nil)

func (s *noopDeleteSessionStore) Create(ctx context.Context, sess *db.Session) error {
	return s.base.Create(ctx, sess)
}
func (s *noopDeleteSessionStore) GetByID(ctx context.Context, id uuid.UUID) (*db.Session, error) {
	return s.base.GetByID(ctx, id)
}
func (s *noopDeleteSessionStore) GetByIDHash(ctx context.Context, idHash string) (*db.Session, error) {
	return s.base.GetByIDHash(ctx, idHash)
}
func (s *noopDeleteSessionStore) ListByUserID(ctx context.Context, userID uuid.UUID) ([]*db.Session, error) {
	return s.base.ListByUserID(ctx, userID)
}
func (s *noopDeleteSessionStore) UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error {
	return s.base.UpdateLastActive(ctx, id, lastActive)
}
func (s *noopDeleteSessionStore) Delete(ctx context.Context, id uuid.UUID) (int64, error) {
	return s.base.Delete(ctx, id)
}
func (s *noopDeleteSessionStore) DeleteByIDHash(ctx context.Context, idHash string) (int64, error) {
	return s.base.DeleteByIDHash(ctx, idHash)
}
func (s *noopDeleteSessionStore) DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error) {
	return s.base.DeleteIfStale(ctx, id, lastActive)
}
func (s *noopDeleteSessionStore) DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error) {
	return s.base.DeleteIfStaleByIDHash(ctx, idHash, lastActive)
}
func (s *noopDeleteSessionStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	return s.base.DeleteByUserID(ctx, userID)
}
func (s *noopDeleteSessionStore) DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error) {
	return s.base.DeleteExpired(ctx, now, idleCutoff)
}
func (s *noopDeleteSessionStore) DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error) {
	return 0, nil
}

type noopDeleteStore struct {
	base      db.Store
	sessStore db.SessionStore
}

var _ db.Store = (*noopDeleteStore)(nil)

func (s *noopDeleteStore) Users() db.UserStore       { return s.base.Users() }
func (s *noopDeleteStore) Sessions() db.SessionStore { return s.sessStore }
func (s *noopDeleteStore) VerificationTokens() db.VerificationTokenStore {
	return s.base.VerificationTokens()
}
func (s *noopDeleteStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.base.PasswordResetTokens()
}
func (s *noopDeleteStore) OAuthAccounts() db.OAuthAccountStore     { return s.base.OAuthAccounts() }
func (s *noopDeleteStore) TOTP() db.TOTPStore                      { return s.base.TOTP() }
func (s *noopDeleteStore) ClaimedEmails() db.ClaimedEmailStore     { return s.base.ClaimedEmails() }
func (s *noopDeleteStore) AuditLogs() db.AuditLogStore             { return s.base.AuditLogs() }
func (s *noopDeleteStore) WebAuthn() db.WebAuthnStore              { return s.base.WebAuthn() }
func (s *noopDeleteStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.base.MagicLinkTokens() }
func (s *noopDeleteStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.base.Transaction(ctx, fn)
}
func (s *noopDeleteStore) Ping(ctx context.Context) error { return s.base.Ping(ctx) }
func (s *noopDeleteStore) Close() error                   { return s.base.Close() }

func TestService_ListSessions_DefensivelyFiltersExpiredAndIdle(t *testing.T) {
	baseStore := setupTestStore(t)
	cfg := testConfig()
	wrappedStore := &noopDeleteStore{
		base:      baseStore,
		sessStore: &noopDeleteSessionStore{base: baseStore.Sessions()},
	}
	svc := mustNewService(t, wrappedStore, cfg)
	userID := uuid.New()
	seedTestUser(t, baseStore, userID)
	ctx := context.Background()

	sessActive, _, err := svc.CreateSession(ctx, userID, 0, db.SessionTypeCookie, "127.0.0.1", "active")
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	rawIDExp1, _ := generateRawID()
	expiredRow1 := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawIDExp1),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC().Add(-2 * time.Hour),
		AbsoluteExpiresAt: time.Now().UTC().Add(-1 * time.Hour),
		CreatedAt:         time.Now().UTC().Add(-25 * time.Hour),
	}
	if err := baseStore.Sessions().Create(ctx, expiredRow1); err != nil {
		t.Fatalf("failed to seed expired row: %v", err)
	}

	rawIDExp2, _ := generateRawID()
	expiredRow2 := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawIDExp2),
		SessionType:       db.SessionTypeBearer,
		LastActiveAt:      time.Now().UTC().Add(-2 * cfg.Session.IdleTimeout),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC().Add(-1 * time.Hour),
	}
	if err := baseStore.Sessions().Create(ctx, expiredRow2); err != nil {
		t.Fatalf("failed to seed idle expired row: %v", err)
	}

	sessions, err := svc.ListSessions(ctx, userID)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}

	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session after defensive filtering, got %d", len(sessions))
	}
	if sessions[0].ID != sessActive.ID {
		t.Errorf("expected session %v, got %v", sessActive.ID, sessions[0].ID)
	}

	allRows, err := baseStore.Sessions().ListByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}
	if len(allRows) != 3 {
		t.Fatalf("expected 3 rows remaining in DB, found %d", len(allRows))
	}
}

func TestInvalidateAllUserSessions_BumpsCredentialVersion(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	userID := uuid.New()
	seedTestUser(t, store, userID)

	for i := 0; i < 2; i++ {
		_, _, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
		if err != nil {
			t.Fatalf("CreateSession failed: %v", err)
		}
	}

	if err := svc.InvalidateAllUserSessions(context.Background(), userID); err != nil {
		t.Fatalf("InvalidateAllUserSessions failed: %v", err)
	}

	remaining, err := store.Sessions().ListByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected sessions deleted, found %d", len(remaining))
	}

	user, err := store.Users().GetByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("failed to load user: %v", err)
	}
	if user.CredentialVersion != 1 {
		t.Fatalf("expected credential_version 1 after revoke, got %d", user.CredentialVersion)
	}

	// Read-time backstop: an escaped stale-version row is rejected.
	rawID, _ := generateRawID()
	now := time.Now().UTC()
	if err := store.Sessions().Create(context.Background(), &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       db.SessionTypeCookie,
		CredentialVersion: 0,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now,
	}); err != nil {
		t.Fatalf("failed to seed escaped session: %v", err)
	}
	sess, err := svc.GetSession(context.Background(), rawID)
	if sess != nil {
		t.Fatalf("expected escaped stale session rejected, got %+v", sess)
	}
	if !errors.Is(err, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
}

func TestInvalidateAllUserSessions_MissingUserNoOp(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)

	missingID := uuid.New()
	if err := svc.InvalidateAllUserSessions(context.Background(), missingID); err != nil {
		t.Fatalf("expected no-op success for missing user, got %v", err)
	}

	if _, err := store.Users().GetByID(context.Background(), missingID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected no user row created, got err = %v", err)
	}
}

func TestService_ListSessions_Limit50(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)
	userID := uuid.New()
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 60; i++ {
		rawID, _ := generateRawID()
		row := &db.Session{
			ID:                uuid.New(),
			UserID:            userID,
			IDHash:            HashID(rawID),
			SessionType:       db.SessionTypeCookie,
			LastActiveAt:      now.Add(time.Duration(i) * time.Minute),
			AbsoluteExpiresAt: now.Add(24 * time.Hour),
			CreatedAt:         now,
		}
		if err := store.Sessions().Create(ctx, row); err != nil {
			t.Fatalf("failed to seed session %d: %v", i, err)
		}
	}

	sessions, err := svc.ListSessions(ctx, userID)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}

	if len(sessions) != 50 {
		t.Fatalf("expected 50 sessions (capped by limit), got %d", len(sessions))
	}
}

func TestService_PurgeExpired(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)
	userA := uuid.New()
	userB := uuid.New()
	ctx := context.Background()

	now := time.Now().UTC()
	// 1. Active session
	rawActive, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userA,
		IDHash:            HashID(rawActive),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         now,
	})

	// 2. Idle expired session
	rawIdleExpired, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userA,
		IDHash:            HashID(rawIdleExpired),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(-2 * cfg.Session.IdleTimeout),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         now.Add(-2 * cfg.Session.IdleTimeout),
	})

	// 3. Absolute expired session
	rawAbsExpired, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userB,
		IDHash:            HashID(rawAbsExpired),
		SessionType:       db.SessionTypeBearer,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(-1 * time.Hour),
		CreatedAt:         now.Add(-25 * time.Hour),
	})

	purged, err := svc.PurgeExpired(ctx)
	if err != nil {
		t.Fatalf("PurgeExpired failed: %v", err)
	}
	if purged != 2 {
		t.Fatalf("expected 2 purged sessions, got %d", purged)
	}

	remainingA, _ := store.Sessions().ListByUserID(ctx, userA)
	remainingB, _ := store.Sessions().ListByUserID(ctx, userB)
	if len(remainingA) != 1 || len(remainingB) != 0 {
		t.Fatalf("expected 1 remaining session for userA and 0 for userB, got %d and %d", len(remainingA), len(remainingB))
	}
	if remainingA[0].IDHash != HashID(rawActive) {
		t.Fatalf("expected active session to remain, got %s", remainingA[0].IDHash)
	}
}

func TestService_ListSessions_DefensiveFilter(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)
	userID := uuid.New()
	ctx := context.Background()

	now := time.Now().UTC()
	// Active
	rawActive, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawActive),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         now,
	})

	// Idle expired
	rawIdle, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawIdle),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(-2 * cfg.Session.IdleTimeout),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         now.Add(-2 * cfg.Session.IdleTimeout),
	})

	// Absolute expired
	rawAbs, _ := generateRawID()
	_ = store.Sessions().Create(ctx, &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawAbs),
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(-1 * time.Hour),
		CreatedAt:         now.Add(-25 * time.Hour),
	})

	sessions, err := svc.ListSessions(ctx, userID)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected exactly 1 active session in list, got %d", len(sessions))
	}
	if sessions[0].IDHash != HashID(rawActive) {
		t.Fatalf("expected active session in list, got %s", sessions[0].IDHash)
	}
}

func TestRotateSession_HighConcurrencyRace(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc := mustNewService(t, store, cfg)
	userID := uuid.New()
	seedTestUser(t, store, userID)

	_, rawID, err := svc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	concurrency := 20
	successCount := 0
	invalidCount := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	startCh := make(chan struct{})

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			_, _, rerr := svc.RotateSession(context.Background(), rawID, "127.0.0.1", "agent")
			mu.Lock()
			defer mu.Unlock()
			if rerr == nil {
				successCount++
			} else if errors.Is(rerr, autherr.ErrSessionInvalid) {
				invalidCount++
			}
		}()
	}

	close(startCh)
	wg.Wait()

	if successCount != 1 {
		t.Fatalf("expected strictly 1 successful rotation, got %d (invalid: %d)", successCount, invalidCount)
	}
	if invalidCount != concurrency-1 {
		t.Fatalf("expected %d invalid errors, got %d", concurrency-1, invalidCount)
	}
}
