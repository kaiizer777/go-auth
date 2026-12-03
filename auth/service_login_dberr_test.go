package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
)

// TestService_Login_DBErrors covers the non-NotFound DB error on the user lookup.
func TestService_Login_DBErrors(t *testing.T) {
	t.Run("user lookup DB error returns CodeDatabaseError", func(t *testing.T) {
		store, faults := newFaultStore()
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		faults.failUserGetByEmail = true

		_, err = svc.Login(context.Background(), db.LoginRequest{
			Email:    "anyone@example.com",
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
}
