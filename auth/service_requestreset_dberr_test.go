package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
)

// TestService_RequestPasswordReset_DBErrors covers DB errors on user lookup
// and token creation.
func TestService_RequestPasswordReset_DBErrors(t *testing.T) {
	t.Run("user lookup DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		faults.failUserGetByEmail = true

		_, err = svc.RequestPasswordReset(context.Background(), db.PasswordResetRequest{
			Email: "anyone@example.com",
		})
		if err == nil {
			t.Fatal("expected error on user lookup failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("token create DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		ctx := context.Background()

		_, _, err = svc.Signup(ctx, db.SignupRequest{
			Email:    "tokcreateerr@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		faults.failResetCreate = true

		_, err = svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
			Email: "tokcreateerr@example.com",
		})
		if err == nil {
			t.Fatal("expected error on reset token create failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})
}
