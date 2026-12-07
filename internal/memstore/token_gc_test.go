package memstore

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/db"
)

func TestTokenStores_DeleteExpired_RetentionAndIdempotency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	userID := uuid.New()

	t.Run("verification tokens", func(t *testing.T) {
		t.Parallel()
		s := New()
		store := s.VerificationTokens()

		expiredPast := []byte("verify-past")
		expiredBoundary := []byte("verify-boundary")
		liveFuture := []byte("verify-live")

		for _, tc := range []struct {
			hash    []byte
			expires time.Time
		}{
			{expiredPast, now.Add(-time.Minute)},
			{expiredBoundary, now},
			{liveFuture, now.Add(time.Minute)},
		} {
			if err := store.Create(ctx, &db.VerificationToken{
				UserID:    userID,
				TokenHash: tc.hash,
				ExpiresAt: tc.expires,
			}); err != nil {
				t.Fatalf("create verification token: %v", err)
			}
		}

		deleted, err := store.DeleteExpired(ctx, now)
		if err != nil {
			t.Fatalf("DeleteExpired: %v", err)
		}
		if deleted != 2 {
			t.Fatalf("deleted = %d, want 2", deleted)
		}

		if _, err := store.GetByTokenHash(ctx, liveFuture); err != nil {
			t.Fatalf("expected live token to be retained: %v", err)
		}
		if _, err := store.GetByTokenHash(ctx, expiredPast); err == nil {
			t.Fatal("expected past-expired token to be deleted")
		}
		if _, err := store.GetByTokenHash(ctx, expiredBoundary); err == nil {
			t.Fatal("expected boundary-expired token to be deleted")
		}

		again, err := store.DeleteExpired(ctx, now)
		if err != nil {
			t.Fatalf("second DeleteExpired: %v", err)
		}
		if again != 0 {
			t.Fatalf("second DeleteExpired = %d, want 0", again)
		}
	})

	t.Run("password reset tokens", func(t *testing.T) {
		t.Parallel()
		s := New()
		store := s.PasswordResetTokens()

		expiredPast := []byte("reset-past")
		expiredBoundary := []byte("reset-boundary")
		liveFuture := []byte("reset-live")

		for _, tc := range []struct {
			hash    []byte
			expires time.Time
		}{
			{expiredPast, now.Add(-time.Minute)},
			{expiredBoundary, now},
			{liveFuture, now.Add(time.Minute)},
		} {
			if err := store.Create(ctx, &db.PasswordResetToken{
				UserID:    userID,
				TokenHash: tc.hash,
				ExpiresAt: tc.expires,
			}); err != nil {
				t.Fatalf("create password reset token: %v", err)
			}
		}

		deleted, err := store.DeleteExpired(ctx, now)
		if err != nil {
			t.Fatalf("DeleteExpired: %v", err)
		}
		if deleted != 2 {
			t.Fatalf("deleted = %d, want 2", deleted)
		}

		if _, err := store.GetByTokenHash(ctx, liveFuture); err != nil {
			t.Fatalf("expected live token to be retained: %v", err)
		}
		if _, err := store.GetByTokenHash(ctx, expiredPast); err == nil {
			t.Fatal("expected past-expired token to be deleted")
		}
		if _, err := store.GetByTokenHash(ctx, expiredBoundary); err == nil {
			t.Fatal("expected boundary-expired token to be deleted")
		}

		again, err := store.DeleteExpired(ctx, now)
		if err != nil {
			t.Fatalf("second DeleteExpired: %v", err)
		}
		if again != 0 {
			t.Fatalf("second DeleteExpired = %d, want 0", again)
		}
	})

	t.Run("two factor tokens", func(t *testing.T) {
		t.Parallel()
		s := New()
		store := s.TOTP()

		expiredPast := []byte("2fa-past")
		expiredBoundary := []byte("2fa-boundary")
		liveFuture := []byte("2fa-live")

		for _, tc := range []struct {
			hash    []byte
			expires time.Time
		}{
			{expiredPast, now.Add(-time.Minute)},
			{expiredBoundary, now},
			{liveFuture, now.Add(time.Minute)},
		} {
			if err := store.CreateTwoFactorToken(ctx, &db.TwoFactorToken{
				ID:        uuid.New(),
				UserID:    userID,
				TokenHash: tc.hash,
				ExpiresAt: tc.expires,
			}); err != nil {
				t.Fatalf("create two factor token: %v", err)
			}
		}

		deleted, err := store.DeleteExpiredTwoFactorTokens(ctx, now)
		if err != nil {
			t.Fatalf("DeleteExpiredTwoFactorTokens: %v", err)
		}
		if deleted != 2 {
			t.Fatalf("deleted = %d, want 2", deleted)
		}

		if _, err := store.GetTwoFactorToken(ctx, liveFuture); err != nil {
			t.Fatalf("expected live token to be retained: %v", err)
		}
		if _, err := store.GetTwoFactorToken(ctx, expiredPast); err == nil {
			t.Fatal("expected past-expired token to be deleted")
		}
		if _, err := store.GetTwoFactorToken(ctx, expiredBoundary); err == nil {
			t.Fatal("expected boundary-expired token to be deleted")
		}

		again, err := store.DeleteExpiredTwoFactorTokens(ctx, now)
		if err != nil {
			t.Fatalf("second DeleteExpiredTwoFactorTokens: %v", err)
		}
		if again != 0 {
			t.Fatalf("second DeleteExpiredTwoFactorTokens = %d, want 0", again)
		}
	})
}
