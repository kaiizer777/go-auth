package memstore

import (
	"context"
	stderrors "errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/db"
	apperrors "github.com/kaiizer777/go-auth/errors"
)

var _ db.Store = (*Store)(nil)

func TestTransactionRollbackAndNested(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := New()

	sentinelErr := stderrors.New("abort tx")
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
	if !stderrors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr, got %v", err)
	}
	if _, err := s.Users().GetByID(ctx, u.ID); !apperrors.Is(err, apperrors.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after rollback, got %v", err)
	}
	if _, err := s.ClaimedEmails().Get(ctx, u.Email); !apperrors.Is(err, apperrors.ErrNotFound) {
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
	if _, err := s.Users().GetByEmail(ctx, "panic@example.com"); !apperrors.Is(err, apperrors.ErrNotFound) {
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
	if err := s.ClaimedEmails().Claim(ctx, "not-an-email", owner1, true); !apperrors.Is(err, apperrors.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}
	if err := s.ClaimedEmails().Claim(ctx, "User@Example.com", owner1, false); err != nil {
		t.Fatalf("initial claim failed: %v", err)
	}
	if err := s.ClaimedEmails().Claim(ctx, "user@example.com", owner2, true); !apperrors.Is(err, apperrors.ErrEmailClaimed) {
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
	if _, err := s.ClaimedEmails().Get(ctx, "user@example.com"); !apperrors.Is(err, apperrors.ErrNotFound) {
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
	if err := s.OAuthAccounts().Create(ctx, dup); !apperrors.Is(err, apperrors.ErrDuplicateKey) {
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

	sec := &db.TotpSecret{
		UserID:          uuid.New(),
		EncryptedSecret: []byte("cipher-v1"),
		Enabled:         true,
	}
	if err := s.Totp().CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	// Mutating caller's slice must not affect stored secret.
	sec.EncryptedSecret[0] = 'X'
	got, err := s.Totp().GetSecretByUserID(ctx, sec.UserID)
	if err != nil {
		t.Fatalf("GetSecretByUserID failed: %v", err)
	}
	if string(got.EncryptedSecret) != "cipher-v1" {
		t.Fatalf("expected deep-copied secret, got %q", got.EncryptedSecret)
	}

	empty, err := s.Totp().ListSecretsForRewrap(ctx, uuid.Nil, 0)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty slice for limit <= 0, got %v, err=%v", empty, err)
	}
	list, err := s.Totp().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 secret, got %d, err=%v", len(list), err)
	}
	ok, err := s.Totp().UpdateSecretForRewrap(ctx, sec.ID, []byte("cipher-v1"), []byte("cipher-v2"), "kid-2")
	if err != nil || !ok {
		t.Fatalf("UpdateSecretForRewrap failed: ok=%v err=%v", ok, err)
	}
	list, err = s.Totp().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil || len(list) != 1 || list[0].SecretKid != "kid-2" || string(list[0].EncryptedSecret) != "cipher-v2" {
		t.Fatalf("unexpected rewrap row: %+v, err=%v", list, err)
	}

	// Duplicate used code rejected.
	uc := &db.TotpUsedCode{UserID: sec.UserID, CodeHash: []byte("code1"), UsedAt: time.Now().UTC()}
	if err := s.Totp().RecordUsedCode(ctx, uc); err != nil {
		t.Fatalf("RecordUsedCode failed: %v", err)
	}
	if err := s.Totp().RecordUsedCode(ctx, &db.TotpUsedCode{UserID: sec.UserID, CodeHash: []byte("code1"), UsedAt: time.Now().UTC()}); !apperrors.Is(err, apperrors.ErrDuplicateKey) {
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
