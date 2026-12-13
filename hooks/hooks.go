package hooks

import (
	"context"
	"time"
)

// Mode controls whether lifecycle hooks execute synchronously or asynchronously.
type Mode int

const (
	// ModeNonBlocking dispatches hooks via a bounded worker pool without blocking callers.
	ModeNonBlocking Mode = iota
	// ModeBlocking executes hooks synchronously in the caller's goroutine.
	ModeBlocking
)

// Event carries non-secret metadata for a lifecycle hook invocation.
type Event struct {
	UserID    string
	SessionID string
	Provider  string
	IP        string
	UserAgent string
	Timestamp time.Time
}

// Func is the callback signature for all lifecycle hooks.
type Func func(ctx context.Context, event Event) error

// Hooks configures optional lifecycle callbacks for authentication events.
type Hooks struct {
	OnSignup                 Func
	OnLogin                  Func
	OnLoginFailed            Func
	OnLogout                 Func
	OnPasswordResetRequested Func
	OnPasswordReset          Func
	OnEmailVerified          Func
	OnOAuthLogin             Func
	OnOAuthLinked            Func
	OnTOTPEnabled            Func
	OnTOTPDisabled           Func
	OnTOTPVerified           Func
	OnSessionCreated         Func
	OnSessionInvalidated     Func
	OnPasskeyRegistered      Func
	OnPasskeyDeleted         Func
	OnPasskeyLogin           Func
	OnPasskeyCloneDetected   Func
	OnMagicLinkRequested     Func
	OnMagicLinkVerified      Func
	OnMagicLinkFailed        Func
}
