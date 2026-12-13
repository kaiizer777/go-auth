package memstore

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

var _ db.Store = (*Store)(nil)

func TestTransactionRollbackAndNested(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	sentinelErr := errors.New("abort tx")
	u := &db.User{Email: "Alice@Example.com", PasswordHash: "hash"}

	err := s.Transaction(ctx, func(tx db.Store) error {
		if err := tx.Users().Create(ctx, u); err != nil {
			return err
		}
		if err := tx.ClaimedEmails().Claim(ctx, u.Email, u.ID, true); err != nil {
			return err
		}
		return sentinelErr
	})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr, got %v", err)
	}
	if _, err := s.Users().GetByID(ctx, u.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after rollback, got %v", err)
	}
	if _, err := s.ClaimedEmails().Get(ctx, u.Email); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected claimed email rollback, got %v", err)
	}

	// Panic inside transaction must roll back.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = s.Transaction(ctx, func(tx db.Store) error {
			_ = tx.Users().Create(ctx, &db.User{Email: "panic@example.com", PasswordHash: "h"})
			panic("boom")
		})
	}()
	if _, err := s.Users().GetByEmail(ctx, "panic@example.com"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected rollback on panic, got %v", err)
	}

	// Nested transaction must not deadlock and commits atomically.
	err = s.Transaction(ctx, func(tx1 db.Store) error {
		return tx1.Transaction(ctx, func(tx2 db.Store) error {
			return tx2.Users().Create(ctx, &db.User{Email: "nested@example.com", PasswordHash: "h"})
		})
	})
	if err != nil {
		t.Fatalf("nested transaction failed: %v", err)
	}
	if _, err := s.Users().GetByEmail(ctx, "nested@example.com"); err != nil {
		t.Fatalf("expected committed user, got %v", err)
	}
}

func TestClaimedEmails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()
	owner1 := uuid.New()
	owner2 := uuid.New()

	if err := s.ClaimedEmails().Claim(ctx, "   ", owner1, true); err != nil {
		t.Fatalf("empty email claim should succeed, got %v", err)
	}
	if err := s.ClaimedEmails().Claim(ctx, "not-an-email", owner1, true); !errors.Is(err, autherr.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}
	if err := s.ClaimedEmails().Claim(ctx, "User@Example.com", owner1, false); err != nil {
		t.Fatalf("initial claim failed: %v", err)
	}
	if err := s.ClaimedEmails().Claim(ctx, "user@example.com", owner2, true); !errors.Is(err, autherr.ErrEmailClaimed) {
		t.Fatalf("expected ErrEmailClaimed, got %v", err)
	}
	// Promote false -> true for same owner.
	if err := s.ClaimedEmails().Claim(ctx, "user@example.com", owner1, true); err != nil {
		t.Fatalf("promotion failed: %v", err)
	}
	got, err := s.ClaimedEmails().Get(ctx, "USER@example.com")
	if err != nil || !got.Verified {
		t.Fatalf("expected verified=true, got %+v, err=%v", got, err)
	}
	// Never demote true -> false.
	if err := s.ClaimedEmails().Claim(ctx, "user@example.com", owner1, false); err != nil {
		t.Fatalf("idempotent claim failed: %v", err)
	}
	got, err = s.ClaimedEmails().Get(ctx, "user@example.com")
	if err != nil || !got.Verified {
		t.Fatalf("expected verified to remain true, got %+v, err=%v", got, err)
	}
	// Release by non-owner is a no-op.
	if err := s.ClaimedEmails().Release(ctx, "user@example.com", owner2); err != nil {
		t.Fatalf("release failed: %v", err)
	}
	if _, err := s.ClaimedEmails().Get(ctx, "user@example.com"); err != nil {
		t.Fatalf("claim should remain after non-owner release: %v", err)
	}
	if err := s.ClaimedEmails().Release(ctx, "user@example.com", owner1); err != nil {
		t.Fatalf("owner release failed: %v", err)
	}
	if _, err := s.ClaimedEmails().Get(ctx, "user@example.com"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after release, got %v", err)
	}
}

func TestOAuthTokensCASAndConcurrency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()
	userID := uuid.New()

	acc := &db.OAuthAccount{
		UserID:           userID,
		ProviderID:       "google",
		ProviderTenantID: "",
		ProviderUserID:   "sub-1",
		Email:            "u@example.com",
	}
	if err := s.OAuthAccounts().Create(ctx, acc); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	// Duplicate composite key rejected.
	dup := &db.OAuthAccount{
		UserID:           userID,
		ProviderID:       "google",
		ProviderTenantID: "",
		ProviderUserID:   "sub-1",
		Email:            "u@example.com",
	}
	if err := s.OAuthAccounts().Create(ctx, dup); !errors.Is(err, autherr.ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got %v", err)
	}

	// Empty expectation never matches on SaveOAuthTokensCAS / ClearOAuthRefresh / SaveOAuthRefreshIfUnset.
	if ok, err := s.OAuthAccounts().SaveOAuthTokensCAS(ctx, acc.ID, "", db.OAuthTokenRecord{RefreshTokenFingerprint: "fp1"}); err != nil || ok {
		t.Fatalf("expected (false, nil) for empty expectation, got (%v, %v)", ok, err)
	}
	if ok, err := s.OAuthAccounts().ClearOAuthRefresh(ctx, acc.ID, ""); err != nil || ok {
		t.Fatalf("expected (false, nil) for empty expectation, got (%v, %v)", ok, err)
	}
	if ok, err := s.OAuthAccounts().SaveOAuthRefreshIfUnset(ctx, acc.ID, db.OAuthTokenRecord{}); err != nil || ok {
		t.Fatalf("expected (false, nil) for empty rec fingerprint, got (%v, %v)", ok, err)
	}

	// Concurrent SaveOAuthTokensIfUnset: exactly one winner.
	const workers = 16
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			won, err := s.OAuthAccounts().SaveOAuthTokensIfUnset(ctx, acc.ID, db.OAuthTokenRecord{
				AccessTokenCiphertext:   "acc",
				RefreshTokenCiphertext:  "ref",
				RefreshTokenFingerprint: "fp-" + string(rune('a'+idx)),
			})
			if err != nil {
				t.Errorf("SaveOAuthTokensIfUnset error: %v", err)
				return
			}
			if won {
				wins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner, got %d", wins.Load())
	}
}

func TestDeepCopyAndTotpRewrap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	sec := &db.TOTPSecret{
		UserID:          uuid.New(),
		EncryptedSecret: []byte("cipher-v1"),
		Enabled:         true,
	}
	if err := s.TOTP().CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	// Mutating caller's slice must not affect stored secret.
	sec.EncryptedSecret[0] = 'X'
	got, err := s.TOTP().GetSecretByUserID(ctx, sec.UserID)
	if err != nil {
		t.Fatalf("GetSecretByUserID failed: %v", err)
	}
	if string(got.EncryptedSecret) != "cipher-v1" {
		t.Fatalf("expected deep-copied secret, got %q", got.EncryptedSecret)
	}

	empty, err := s.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 0)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty slice for limit <= 0, got %v, err=%v", empty, err)
	}
	list, err := s.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 secret, got %d, err=%v", len(list), err)
	}
	ok, err := s.TOTP().UpdateSecretForRewrap(ctx, sec.ID, []byte("cipher-v1"), []byte("cipher-v2"), "kid-2")
	if err != nil || !ok {
		t.Fatalf("UpdateSecretForRewrap failed: ok=%v err=%v", ok, err)
	}
	list, err = s.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil || len(list) != 1 || list[0].SecretKid != "kid-2" || string(list[0].EncryptedSecret) != "cipher-v2" {
		t.Fatalf("unexpected rewrap row: %+v, err=%v", list, err)
	}

	// Duplicate used code rejected.
	uc := &db.TOTPUsedCode{UserID: sec.UserID, CodeHash: []byte("code1"), UsedAt: time.Now().UTC()}
	if err := s.TOTP().RecordUsedCode(ctx, uc); err != nil {
		t.Fatalf("RecordUsedCode failed: %v", err)
	}
	if err := s.TOTP().RecordUsedCode(ctx, &db.TOTPUsedCode{UserID: sec.UserID, CodeHash: []byte("code1"), UsedAt: time.Now().UTC()}); !errors.Is(err, autherr.ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got %v", err)
	}

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("idempotent Close failed: %v", err)
	}
}

func TestContextCancellationAndNilContext(t *testing.T) {
	t.Parallel()
	s := New()

	// Nil context must not panic and must succeed.
	//nolint:staticcheck // SA1012: intentionally testing nil context safety
	if err := s.Users().Create(nil, &db.User{Email: "nilctx@example.com", PasswordHash: "h"}); err != nil {
		t.Fatalf("Create with nil ctx failed: %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	if err := s.Users().Create(canceled, &db.User{Email: "c@example.com", PasswordHash: "h"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Users.Create: got %v, want context.Canceled", err)
	}
	if _, err := s.Users().GetByEmail(canceled, "nilctx@example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Users.GetByEmail: got %v, want context.Canceled", err)
	}
	if err := s.Sessions().Create(canceled, &db.Session{UserID: uuid.New(), IDHash: "h"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Sessions.Create: got %v, want context.Canceled", err)
	}
	if err := s.VerificationTokens().Create(canceled, &db.VerificationToken{UserID: uuid.New(), TokenHash: []byte("vt")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerificationTokens.Create: got %v, want context.Canceled", err)
	}
	if err := s.PasswordResetTokens().Create(canceled, &db.PasswordResetToken{UserID: uuid.New(), TokenHash: []byte("prt")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PasswordResetTokens.Create: got %v, want context.Canceled", err)
	}
	if err := s.OAuthAccounts().Create(canceled, &db.OAuthAccount{UserID: uuid.New(), ProviderID: "g", ProviderUserID: "1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("OAuthAccounts.Create: got %v, want context.Canceled", err)
	}
	if err := s.TOTP().CreateSecret(canceled, &db.TOTPSecret{UserID: uuid.New()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Totp.CreateSecret: got %v, want context.Canceled", err)
	}
	if err := s.ClaimedEmails().Claim(canceled, "c@example.com", uuid.New(), true); !errors.Is(err, context.Canceled) {
		t.Fatalf("ClaimedEmails.Claim: got %v, want context.Canceled", err)
	}
}

func TestUserDeleteCascadesAndCountHelpers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	target := &db.User{Email: "target@example.com", PasswordHash: "h"}
	other := &db.User{Email: "other@example.com", PasswordHash: "h"}
	if err := s.Users().Create(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := s.Users().Create(ctx, other); err != nil {
		t.Fatal(err)
	}

	for _, u := range []*db.User{target, other} {
		if err := s.ClaimedEmails().Claim(ctx, u.Email, u.ID, true); err != nil {
			t.Fatal(err)
		}
		if err := s.Sessions().Create(ctx, &db.Session{UserID: u.ID, IDHash: "sess-" + u.ID.String()}); err != nil {
			t.Fatal(err)
		}
		if err := s.VerificationTokens().Create(ctx, &db.VerificationToken{UserID: u.ID, TokenHash: []byte("vt-" + u.ID.String())}); err != nil {
			t.Fatal(err)
		}
		if err := s.PasswordResetTokens().Create(ctx, &db.PasswordResetToken{UserID: u.ID, TokenHash: []byte("prt-" + u.ID.String())}); err != nil {
			t.Fatal(err)
		}
		if err := s.OAuthAccounts().Create(ctx, &db.OAuthAccount{UserID: u.ID, ProviderID: "google", ProviderUserID: u.ID.String()}); err != nil {
			t.Fatal(err)
		}
		if err := s.TOTP().CreateSecret(ctx, &db.TOTPSecret{UserID: u.ID, EncryptedSecret: []byte("sec")}); err != nil {
			t.Fatal(err)
		}
		if err := s.TOTP().RecordUsedCode(ctx, &db.TOTPUsedCode{UserID: u.ID, CodeHash: []byte("code"), UsedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if err := s.TOTP().CreateTwoFactorToken(ctx, &db.TwoFactorToken{UserID: u.ID, TokenHash: []byte("2fa-" + u.ID.String())}); err != nil {
			t.Fatal(err)
		}
		if err := s.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
			UserID:    u.ID,
			TokenHash: []byte("ml-" + u.ID.String()),
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.Users().Delete(ctx, target.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if s.CountUsers() != 1 || s.CountClaimedEmails() != 1 || s.CountSessions() != 1 || s.CountOAuthAccounts() != 1 || s.CountPasswordResetTokens() != 1 {
		t.Fatalf("unexpected counts after delete: users=%d claims=%d sessions=%d oauth=%d prt=%d",
			s.CountUsers(), s.CountClaimedEmails(), s.CountSessions(), s.CountOAuthAccounts(), s.CountPasswordResetTokens())
	}
	if s.CountVerificationTokensByUserID(target.ID) != 0 || s.CountVerificationTokensByUserID(other.ID) != 1 {
		t.Fatalf("unexpected verification token counts: target=%d other=%d",
			s.CountVerificationTokensByUserID(target.ID), s.CountVerificationTokensByUserID(other.ID))
	}
	if _, err := s.TOTP().GetSecretByUserID(ctx, target.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected target TOTP secret deleted, got %v", err)
	}
	if ok, err := s.TOTP().HasUsedCode(ctx, target.ID, []byte("code"), time.Time{}); err != nil || ok {
		t.Fatalf("expected target used code deleted, got ok=%v err=%v", ok, err)
	}
	if _, err := s.TOTP().GetTwoFactorToken(ctx, []byte("2fa-"+target.ID.String())); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected target 2FA token deleted, got %v", err)
	}
	now := time.Now().UTC()
	if _, err := s.MagicLinkTokens().ConsumeByHash(ctx, []byte("ml-"+target.ID.String()), now); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected target magic link token deleted, got %v", err)
	}
	if _, err := s.MagicLinkTokens().ConsumeByHash(ctx, []byte("ml-"+other.ID.String()), now); err != nil {
		t.Fatalf("expected other magic link token kept, got %v", err)
	}
}

func TestIncrementCredentialVersion_Bounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	u := &db.User{Email: "credver@example.com", PasswordHash: "h"}
	if err := s.Users().Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	ver, err := s.Users().IncrementCredentialVersion(ctx, u.ID)
	if err != nil || ver != 1 {
		t.Fatalf("IncrementCredentialVersion = (%d, %v), want (1, nil)", ver, err)
	}

	tests := []struct {
		name    string
		initial uint32
	}{
		{name: "max int32", initial: math.MaxInt32},
		{name: "max uint32", initial: math.MaxUint32},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s.mu.Lock()
			s.data.users[u.ID].CredentialVersion = tc.initial
			s.mu.Unlock()

			got, err := s.Users().IncrementCredentialVersion(ctx, u.ID)
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError || got != 0 {
				t.Fatalf("IncrementCredentialVersion(%d) = (%d, %v), want (0, CodeDatabaseError)", tc.initial, got, err)
			}
		})
	}
}

func TestMemStore_ExclusiveReadDoesNotMutateUpdatedAt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	now := time.Now().UTC().Truncate(time.Millisecond)
	u := &db.User{
		ID:        uuid.New(),
		Email:     "exclusive@example.com",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Users().Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := s.Users().GetByIDExclusive(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByIDExclusive: %v", err)
	}
	if !got.UpdatedAt.Equal(now) {
		t.Fatalf("UpdatedAt mutated on exclusive read: got %v, want %v", got.UpdatedAt, now)
	}
}

func TestMemStore_UsersUpdatePreservesImmutableFields(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	u := &db.User{
		ID:        uuid.New(),
		Email:     "before@example.com",
		CreatedAt: created,
		UpdatedAt: created,
	}
	if err := s.Users().Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	updatedAt := time.Now().UTC().Truncate(time.Millisecond)
	u.Email = "after@example.com"
	u.EmailVerified = true
	u.UpdatedAt = updatedAt
	if err := s.Users().Update(ctx, u); err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, err := s.Users().GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Email != "after@example.com" || !got.EmailVerified {
		t.Fatalf("Update did not persist mutable fields: %+v", got)
	}
	if !got.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt changed: got %v, want %v", got.CreatedAt, created)
	}
}

func TestExclusiveRead_ConcurrentSerialization(t *testing.T) {
	s := New()
	ctx := context.Background()

	u := &db.User{
		ID:        uuid.New(),
		Email:     "serial-mem@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := s.Users().Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Transaction(ctx, func(tx db.Store) error {
				cur, err := tx.Users().GetByIDExclusive(ctx, u.ID)
				if err != nil {
					return err
				}
				cur.CredentialVersion++
				return tx.Users().Update(ctx, cur)
			})
			if err != nil {
				t.Errorf("Transaction: %v", err)
			}
		}()
	}
	wg.Wait()

	got, err := s.Users().GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.CredentialVersion != workers {
		t.Fatalf("CredentialVersion = %d, want %d", got.CredentialVersion, workers)
	}
}
