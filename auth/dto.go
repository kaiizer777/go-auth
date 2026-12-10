package auth

import (
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

// SignupRequest represents the payload for user registration.
type SignupRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Validate validates the signup request fields.
func (r SignupRequest) Validate() error {
	if err := db.ValidateClaimableEmail(r.Email); err != nil {
		return err
	}
	if r.Password == "" {
		return autherr.New(autherr.CodeValidationError, "password is required", nil)
	}
	return nil
}

// NormalizedEmail returns the trimmed, lowercase email address.
func (r SignupRequest) NormalizedEmail() string {
	return db.NormalizeEmail(r.Email)
}

// Normalize trims and lowercases the email address in-place.
func (r *SignupRequest) Normalize() {
	r.Email = db.NormalizeEmail(r.Email)
}

// LoginRequest represents the payload for user login.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Validate validates the login request fields.
func (r LoginRequest) Validate() error {
	if err := db.ValidateEmail(r.Email); err != nil {
		return err
	}
	if r.Password == "" {
		return autherr.New(autherr.CodeValidationError, "password is required", nil)
	}
	return nil
}

// NormalizedEmail returns the trimmed, lowercase email address.
func (r LoginRequest) NormalizedEmail() string {
	return db.NormalizeEmail(r.Email)
}

// Normalize trims and lowercases the email address in-place.
func (r *LoginRequest) Normalize() {
	r.Email = db.NormalizeEmail(r.Email)
}

// VerifyEmailRequest represents the payload for email verification.
type VerifyEmailRequest struct {
	Token string `json:"token"`
}

// Validate validates the email verification request fields.
func (r VerifyEmailRequest) Validate() error {
	return db.ValidateToken(r.Token)
}

// PasswordResetRequest represents the payload for requesting a password reset.
type PasswordResetRequest struct {
	Email string `json:"email"`
}

// Validate validates the password reset request fields.
func (r PasswordResetRequest) Validate() error {
	return db.ValidateEmail(r.Email)
}

// NormalizedEmail returns the trimmed, lowercase email address.
func (r PasswordResetRequest) NormalizedEmail() string {
	return db.NormalizeEmail(r.Email)
}

// Normalize trims and lowercases the email address in-place.
func (r *PasswordResetRequest) Normalize() {
	r.Email = db.NormalizeEmail(r.Email)
}

// ResendVerificationRequest represents the payload for re-sending a verification email.
// Assumption: Validate uses db.ValidateEmail (mirroring PasswordResetRequest),
// not ValidateClaimableEmail, so unclaimable-but-stored addresses stay silent-safe.
type ResendVerificationRequest struct {
	Email string `json:"email"`
}

// Validate validates the resend verification request fields.
func (r ResendVerificationRequest) Validate() error {
	return db.ValidateEmail(r.Email)
}

// NormalizedEmail returns the trimmed, lowercase email address.
func (r ResendVerificationRequest) NormalizedEmail() string {
	return db.NormalizeEmail(r.Email)
}

// Normalize trims and lowercases the email address in-place.
func (r *ResendVerificationRequest) Normalize() {
	r.Email = db.NormalizeEmail(r.Email)
}

// PasswordResetConfirmRequest represents the payload for confirming a password reset.
type PasswordResetConfirmRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// Validate validates the password reset confirmation request fields.
func (r PasswordResetConfirmRequest) Validate() error {
	if err := db.ValidateToken(r.Token); err != nil {
		return err
	}
	if r.NewPassword == "" {
		return autherr.New(autherr.CodeValidationError, "new password is required", nil)
	}
	return nil
}
