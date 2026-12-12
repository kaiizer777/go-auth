package email

import (
	"context"
	"net/url"
	"time"
)

// VerificationEmailPayload contains parameters needed to deliver an email verification link.
type VerificationEmailPayload struct {
	UserID    string    `json:"user_id"`
	To        string    `json:"to"`
	Token     string    `json:"token"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PasswordResetEmailPayload contains parameters needed to deliver a password reset link.
type PasswordResetEmailPayload struct {
	UserID    string    `json:"user_id"`
	To        string    `json:"to"`
	Token     string    `json:"token"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// MagicLinkEmailPayload contains parameters needed to deliver a magic link sign-in email.
type MagicLinkEmailPayload struct {
	UserID    string    `json:"user_id"`
	To        string    `json:"to"`
	Token     string    `json:"token"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SendVerificationEmailFunc is the callback provided by the consuming app.
type SendVerificationEmailFunc func(ctx context.Context, payload VerificationEmailPayload) error

// SendPasswordResetEmailFunc is the callback provided by the consuming app.
type SendPasswordResetEmailFunc func(ctx context.Context, payload PasswordResetEmailPayload) error

// SendMagicLinkEmailFunc is the callback provided by the consuming app.
type SendMagicLinkEmailFunc func(ctx context.Context, payload MagicLinkEmailPayload) error

// BuildVerificationURL constructs the verification link URL.
// The token rides in the fragment: browsers never send it to the server, so it
// stays out of request lines, access logs, and Referer.
func BuildVerificationURL(baseURL, token string) string {
	return baseURL + "/auth/verify/email#token=" + url.QueryEscape(token)
}

// BuildResetURL constructs the password reset link URL.
func BuildResetURL(baseURL, token string) string {
	return baseURL + "/auth/password/reset#token=" + url.QueryEscape(token)
}

// BuildMagicLinkURL constructs the magic link sign-in URL.
// The token rides in the fragment so browsers never send it in request lines or Referer.
func BuildMagicLinkURL(baseURL, token string) string {
	return baseURL + "/auth/magic-link/verify#token=" + url.QueryEscape(token)
}

// DispatcherConfig holds email dispatcher settings owned by the email package.
type DispatcherConfig struct {
	BaseURL                   string
	DisableAsyncEmailDispatch bool
	EmailDispatchTimeout      time.Duration
	SendVerificationEmail     SendVerificationEmailFunc
	SendPasswordResetEmail    SendPasswordResetEmailFunc
	SendMagicLinkEmail        SendMagicLinkEmailFunc
}
