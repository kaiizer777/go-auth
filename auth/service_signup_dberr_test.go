package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
)

// TestService_Signup_DBErrors covers the DB-error and transaction-failure branches
// in Signup that are not reachable via happy-path or validation tests.
func TestService_Signup_DBErrors(t *testing.T) {
	t.Run("initial lookup DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		faults.failUserGetByEmail = true

		_, _, err = svc.Signup(context.Background(), db.SignupRequest{
			Email:    "dberr@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err == nil {
			t.Fatal("expected error on user lookup failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("transaction failure with no concurrent user returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		faults.failVerifyCreate = true

		_, _, err = svc.Signup(context.Background(), db.SignupRequest{
			Email:    "txerr@example.com",
			Password: "SecureAlpha#2026!",
		})
		if err == nil {
			t.Fatal("expected error on verification token create failure, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})
}
