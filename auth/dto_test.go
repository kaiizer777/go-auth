package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
)

func TestRequestDTOValidation(t *testing.T) {
	t.Parallel()
	validToken := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("SignupRequest", func(t *testing.T) {
		if err := (SignupRequest{Email: "user@example.com", Password: "SecurePassword123"}).Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var appErr *autherr.Error
		if err := (SignupRequest{Email: "invalid-email", Password: "SecurePassword123"}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("got %v, want CodeInvalidEmail", err)
		}
		if err := (SignupRequest{Email: "user@example.com", Password: ""}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeValidationError {
			t.Fatalf("got %v, want CodeValidationError", err)
		}
	})

	t.Run("LoginRequest", func(t *testing.T) {
		if err := (LoginRequest{Email: "user@example.com", Password: "SecurePassword123"}).Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var appErr *autherr.Error
		if err := (LoginRequest{Email: "invalid-email", Password: "SecurePassword123"}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("got %v, want CodeInvalidEmail", err)
		}
		if err := (LoginRequest{Email: "user@example.com", Password: ""}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeValidationError {
			t.Fatalf("got %v, want CodeValidationError", err)
		}
	})

	t.Run("VerifyEmailRequest", func(t *testing.T) {
		if err := (VerifyEmailRequest{Token: validToken}).Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var appErr *autherr.Error
		if err := (VerifyEmailRequest{Token: "short-token"}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("got %v, want CodeInvalidToken", err)
		}
	})

	t.Run("PasswordResetRequest", func(t *testing.T) {
		if err := (PasswordResetRequest{Email: "user@example.com"}).Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var appErr *autherr.Error
		if err := (PasswordResetRequest{Email: "invalid-email"}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("got %v, want CodeInvalidEmail", err)
		}
	})

	t.Run("PasswordResetConfirmRequest", func(t *testing.T) {
		if err := (PasswordResetConfirmRequest{Token: validToken, NewPassword: "NewSecurePassword123"}).Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var appErr *autherr.Error
		if err := (PasswordResetConfirmRequest{Token: strings.Repeat("z", 64), NewPassword: "NewSecurePassword123"}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("got %v, want CodeInvalidToken", err)
		}
		if err := (PasswordResetConfirmRequest{Token: validToken, NewPassword: ""}).Validate(); !errors.As(err, &appErr) || appErr.Code() != autherr.CodeValidationError {
			t.Fatalf("got %v, want CodeValidationError", err)
		}
	})
}

func TestRequestDTONormalize(t *testing.T) {
	t.Parallel()

	sReq := SignupRequest{Email: "  Alice@Example.COM  ", Password: "Password123"}
	if got := sReq.NormalizedEmail(); got != "alice@example.com" {
		t.Fatalf("SignupRequest.NormalizedEmail() = %q; want alice@example.com", got)
	}
	sReq.Normalize()
	if sReq.Email != "alice@example.com" {
		t.Fatalf("SignupRequest.Normalize() = %q; want alice@example.com", sReq.Email)
	}

	lReq := LoginRequest{Email: "  Bob@Example.COM  ", Password: "Password123"}
	if got := lReq.NormalizedEmail(); got != "bob@example.com" {
		t.Fatalf("LoginRequest.NormalizedEmail() = %q; want bob@example.com", got)
	}
	lReq.Normalize()
	if lReq.Email != "bob@example.com" {
		t.Fatalf("LoginRequest.Normalize() = %q; want bob@example.com", lReq.Email)
	}

	pReq := PasswordResetRequest{Email: "  Charlie@Example.COM  "}
	if got := pReq.NormalizedEmail(); got != "charlie@example.com" {
		t.Fatalf("PasswordResetRequest.NormalizedEmail() = %q; want charlie@example.com", got)
	}
	pReq.Normalize()
	if pReq.Email != "charlie@example.com" {
		t.Fatalf("PasswordResetRequest.Normalize() = %q; want charlie@example.com", pReq.Email)
	}
}
