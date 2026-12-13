package hooks

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	defaultHookTimeout   = 5 * time.Second
	hookDispatchSemSize  = 128
	hookDispatchPendSize = 256
)

// Dispatcher executes lifecycle hooks in blocking or bounded non-blocking mode.
type Dispatcher struct {
	hooks      Hooks
	mode       Mode
	timeout    time.Duration
	logger     *slog.Logger
	sem        chan struct{}
	pendingSem chan struct{}
	wg         sync.WaitGroup
	mu         sync.RWMutex
	closed     bool
}

// NewDispatcher constructs a Dispatcher for h with the given mode, timeout, and logger.
func NewDispatcher(h Hooks, mode Mode, timeout time.Duration, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if timeout <= 0 {
		timeout = defaultHookTimeout
	}
	return &Dispatcher{
		hooks:      h,
		mode:       mode,
		timeout:    timeout,
		logger:     logger,
		sem:        make(chan struct{}, hookDispatchSemSize),
		pendingSem: make(chan struct{}, hookDispatchPendSize),
	}
}

// Dispatch invokes fn with event if fn is non-nil.
// In blocking mode it runs synchronously; in non-blocking mode it queues onto a bounded pool.
func (d *Dispatcher) Dispatch(ctx context.Context, name string, fn Func, event Event) error {
	if d == nil || fn == nil {
		return nil
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	if d.mode == ModeBlocking {
		d.mu.RLock()
		closed := d.closed
		d.mu.RUnlock()
		if closed {
			d.logger.Warn("hook dispatch ignored: dispatcher is closed", "hook", name)
			return nil
		}
		return d.run(ctx, name, fn, event)
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		d.logger.Warn("hook dispatch ignored: dispatcher is closed", "hook", name)
		return nil
	}

	select {
	case d.pendingSem <- struct{}{}:
	default:
		d.mu.RUnlock()
		d.logger.Warn("hook dispatch dropped: pending queue full", "hook", name)
		return nil
	}

	d.wg.Add(1)
	d.mu.RUnlock()

	go func(baseCtx context.Context) {
		defer d.wg.Done()
		defer func() { <-d.pendingSem }()

		d.sem <- struct{}{}
		defer func() { <-d.sem }()

		hookCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), d.timeout)
		defer cancel()
		_ = d.run(hookCtx, name, fn, event)
	}(ctx)
	return nil
}

func (d *Dispatcher) run(ctx context.Context, name string, fn Func, event Event) (err error) {
	defer func() {
		if r := recover(); r != nil {
			d.logger.Error("hook panicked", "hook", name)
			err = fmt.Errorf("hook %s panicked", name)
		}
	}()
	if callErr := fn(ctx, event); callErr != nil {
		d.logger.Error("hook returned error", "hook", name)
		return callErr
	}
	return nil
}

// Shutdown stops accepting new hooks and waits for in-flight hooks until ctx expires.
func (d *Dispatcher) Shutdown(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// OnSignup dispatches the OnSignup lifecycle hook.
func (d *Dispatcher) OnSignup(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnSignup", d.hooks.OnSignup, e)
	}
	return nil
}

// OnLogin dispatches the OnLogin lifecycle hook.
func (d *Dispatcher) OnLogin(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnLogin", d.hooks.OnLogin, e)
	}
	return nil
}

// OnLoginFailed dispatches the OnLoginFailed lifecycle hook.
func (d *Dispatcher) OnLoginFailed(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnLoginFailed", d.hooks.OnLoginFailed, e)
	}
	return nil
}

// OnLogout dispatches the OnLogout lifecycle hook.
func (d *Dispatcher) OnLogout(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnLogout", d.hooks.OnLogout, e)
	}
	return nil
}

// OnPasswordResetRequested dispatches the OnPasswordResetRequested lifecycle hook.
func (d *Dispatcher) OnPasswordResetRequested(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnPasswordResetRequested", d.hooks.OnPasswordResetRequested, e)
	}
	return nil
}

// OnPasswordReset dispatches the OnPasswordReset lifecycle hook.
func (d *Dispatcher) OnPasswordReset(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnPasswordReset", d.hooks.OnPasswordReset, e)
	}
	return nil
}

// OnEmailVerified dispatches the OnEmailVerified lifecycle hook.
func (d *Dispatcher) OnEmailVerified(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnEmailVerified", d.hooks.OnEmailVerified, e)
	}
	return nil
}

// OnOAuthLogin dispatches the OnOAuthLogin lifecycle hook.
func (d *Dispatcher) OnOAuthLogin(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnOAuthLogin", d.hooks.OnOAuthLogin, e)
	}
	return nil
}

// OnOAuthLinked dispatches the OnOAuthLinked lifecycle hook.
func (d *Dispatcher) OnOAuthLinked(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnOAuthLinked", d.hooks.OnOAuthLinked, e)
	}
	return nil
}

// OnTOTPEnabled dispatches the OnTOTPEnabled lifecycle hook.
func (d *Dispatcher) OnTOTPEnabled(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnTOTPEnabled", d.hooks.OnTOTPEnabled, e)
	}
	return nil
}

// OnTOTPDisabled dispatches the OnTOTPDisabled lifecycle hook.
func (d *Dispatcher) OnTOTPDisabled(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnTOTPDisabled", d.hooks.OnTOTPDisabled, e)
	}
	return nil
}

// OnTOTPVerified dispatches the OnTOTPVerified lifecycle hook.
func (d *Dispatcher) OnTOTPVerified(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnTOTPVerified", d.hooks.OnTOTPVerified, e)
	}
	return nil
}

// OnSessionCreated dispatches the OnSessionCreated lifecycle hook.
func (d *Dispatcher) OnSessionCreated(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnSessionCreated", d.hooks.OnSessionCreated, e)
	}
	return nil
}

// OnSessionInvalidated dispatches the OnSessionInvalidated lifecycle hook.
func (d *Dispatcher) OnSessionInvalidated(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnSessionInvalidated", d.hooks.OnSessionInvalidated, e)
	}
	return nil
}

// OnMagicLinkRequested dispatches the OnMagicLinkRequested lifecycle hook.
func (d *Dispatcher) OnMagicLinkRequested(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnMagicLinkRequested", d.hooks.OnMagicLinkRequested, e)
	}
	return nil
}

// OnMagicLinkVerified dispatches the OnMagicLinkVerified lifecycle hook.
func (d *Dispatcher) OnMagicLinkVerified(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnMagicLinkVerified", d.hooks.OnMagicLinkVerified, e)
	}
	return nil
}

// OnMagicLinkFailed dispatches the OnMagicLinkFailed lifecycle hook.
func (d *Dispatcher) OnMagicLinkFailed(ctx context.Context, e Event) error {
	if d != nil {
		return d.Dispatch(ctx, "OnMagicLinkFailed", d.hooks.OnMagicLinkFailed, e)
	}
	return nil
}
