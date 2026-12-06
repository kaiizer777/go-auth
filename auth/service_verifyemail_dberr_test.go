package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
)

// TestService_VerifyEmail_DBErrors covers DB error on lookup, user update error,
// and RowsAffected==0 (concurrent token consumption).
func TestService_VerifyEmail_DBErrors(t *testing.T) {
	t.Run("token lookup DB error returns CodeDatabaseError", func(t *testing.T) {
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

		faults.failVerifyGet = true

		_, err = svc.VerifyEmail(context.Background(), db.VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected error on token lookup failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("user update DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		var rawToken string
		dispatcher := &fakeEmailDispatcher{
			onVerification: func(_ context.Context, p email.VerificationEmailPayload) {
				rawToken = p.Token
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "updateerr@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		faults.failUserSetEmailVerified = true

		_, err = svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected error when user email_verified update fails, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("RowsAffected==0 on delete returns CodeInvalidToken (token pre-consumed)", func(t *testing.T) {
		store := setupTestStore(t)
		cfg := testConfig()
		var rawToken string
		dispatcher := &fakeEmailDispatcher{
			onVerification: func(_ context.Context, p email.VerificationEmailPayload) {
				rawToken = p.Token
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "concurrentverify@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		// Verify once: succeeds, token deleted.
		if _, verr := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken}); verr != nil {
			t.Fatalf("first VerifyEmail failed unexpectedly: %v", verr)
		}

		// Second attempt: token is gone -> CodeInvalidToken.
		_, err = svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected CodeInvalidToken on replay, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken, got %v", err)
		}
	})
}
