package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
)

// TestService_ResetPassword_DBErrors covers DB errors on cheap-gate lookup,
// RowsAffected==0 sub-branches (expired count>0 and count==0), and password
// hash update error in the transaction.
func TestService_ResetPassword_DBErrors(t *testing.T) {
	t.Run("cheap-gate lookup DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, nil)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		rawToken, _, gerr := crypto.GenerateToken()
		if gerr != nil {
			t.Fatalf("failed to generate token: %v", gerr)
		}

		faults.failResetGet = true

		_, err = svc.ResetPassword(context.Background(), db.PasswordResetConfirmRequest{
			Token:       rawToken,
			NewPassword: "BrandNewPassword#2026!",
		})
		if err == nil {
			t.Fatal("expected error on reset token lookup failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("expired token (count>0 path) returns CodeTokenExpired", func(t *testing.T) {
		store := setupTestStore(t)
		cfg := testConfig()
		var rawToken string
		dispatcher := &fakeEmailDispatcher{
			onPasswordReset: func(_ context.Context, payload email.PasswordResetEmailPayload) {
				rawToken = payload.Token
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "expiredtx@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		if err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
			Email: "expiredtx@example.com",
		}); err != nil {
			t.Fatalf("RequestPasswordReset failed: %v", err)
		}

		rawBytes, _ := hex.DecodeString(rawToken)
		tokenHash := sha256.Sum256(rawBytes)

		tok, err := store.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:])
		if err != nil {
			t.Fatalf("failed to get reset token: %v", err)
		}
		_, _ = store.PasswordResetTokens().Delete(ctx, tokenHash[:])
		tok.ExpiresAt = time.Now().UTC().Add(-1 * time.Hour)
		if err := store.PasswordResetTokens().Create(ctx, tok); err != nil {
			t.Fatalf("failed to re-create expired token: %v", err)
		}

		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
			Token:       rawToken,
			NewPassword: "BrandNewPassword#2026!",
		})
		if err == nil {
			t.Fatal("expected CodeTokenExpired, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeTokenExpired {
			t.Fatalf("expected CodeTokenExpired, got %v", err)
		}
	})

	t.Run("consumed token (count==0 path) returns CodeInvalidToken", func(t *testing.T) {
		store := setupTestStore(t)
		cfg := testConfig()
		var rawToken string
		dispatcher := &fakeEmailDispatcher{
			onPasswordReset: func(_ context.Context, payload email.PasswordResetEmailPayload) {
				rawToken = payload.Token
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "concurrentreset@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		if err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
			Email: "concurrentreset@example.com",
		}); err != nil {
			t.Fatalf("RequestPasswordReset failed: %v", err)
		}

		// First ResetPassword succeeds and purges the token.
		if _, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
			Token:       rawToken,
			NewPassword: "BrandNewPassword#2026!",
		}); err != nil {
			t.Fatalf("first ResetPassword failed: %v", err)
		}

		// Second attempt: token is gone -> CodeInvalidToken.
		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
			Token:       rawToken,
			NewPassword: "AnotherNewPassword#2026!",
		})
		if err == nil {
			t.Fatal("expected CodeInvalidToken on replay, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken, got %v", err)
		}
	})

	t.Run("password hash update error in transaction returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		var rawToken string
		dispatcher := &fakeEmailDispatcher{
			onPasswordReset: func(_ context.Context, payload email.PasswordResetEmailPayload) {
				rawToken = payload.Token
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "hashupdateerr@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		if err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
			Email: "hashupdateerr@example.com",
		}); err != nil {
			t.Fatalf("RequestPasswordReset failed: %v", err)
		}

		faults.failUserUpdatePassword = true

		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
			Token:       rawToken,
			NewPassword: "BrandNewPassword#2026!",
		})
		if err == nil {
			t.Fatal("expected error when password update fails, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})
}
