package hooks

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	defaultHookTimeout    = 5 * time.Second
	hookDispatchSemSize   = 128
	hookDispatchPendSize  = 256
)

// Dispatcher executes lifecycle hooks in blocking or bounded non-blocking mode.
type Dispatcher struct {
	hooks        Hooks
	mode         Mode
	timeout      time.Duration
	logger       *slog.Logger
	sem          chan struct{}
	pendingSem   chan struct{}
	shutdownDone chan struct{}
	wg           sync.WaitGroup
	mu           sync.RWMutex
	closed       bool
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
		hooks:        h,
		mode:         mode,
		timeout:      timeout,
		logger:       logger,
		sem:          make(chan struct{}, hookDispatchSemSize),
		pendingSem:   make(chan struct{}, hookDispatchPendSize),
		shutdownDone: make(chan struct{}),
	}
}

// Dispatch invokes fn with event if fn is non-nil.
// In blocking mode it runs synchronously; in non-blocking mode it queues onto a bounded pool.
func (d *Dispatcher) Dispatch(ctx context.Context, name string, fn Func, event Event) {
	if d == nil || fn == nil {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("hook dispatch ignored: dispatcher is closed", "hook", name)
		return
	}

	if d.mode == ModeBlocking {
		d.run(ctx, name, fn, event)
		return
	}

	select {
	case d.pendingSem <- struct{}{}:
	default:
		d.logger.Warn("hook dispatch dropped: pending queue full", "hook", name)
		return
	}

	d.wg.Add(1)
	go func(baseCtx context.Context) {
		defer d.wg.Done()
		defer func() { <-d.pendingSem }()

		select {
		case d.sem <- struct{}{}:
		case <-d.shutdownDone:
			d.logger.Warn("hook dispatch dropped: dispatcher shutting down", "hook", name)
			return
		}
		defer func() { <-d.sem }()

		hookCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), d.timeout)
		defer cancel()
		d.run(hookCtx, name, fn, event)
	}(ctx)
}

func (d *Dispatcher) run(ctx context.Context, name string, fn Func, event Event) {
	defer func() {
		if r := recover(); r != nil {
			d.logger.Error("hook panicked", "hook", name, "panic", r)
		}
	}()
	if err := fn(ctx, event); err != nil {
		d.logger.Error("hook returned error", "hook", name, "error", err)
	}
}

// Shutdown stops accepting new hooks and waits for in-flight hooks until ctx expires.
func (d *Dispatcher) Shutdown(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.shutdownDone)
	}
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

func (d *Dispatcher) OnSignup(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnSignup", d.hooks.OnSignup, e)
	}
}

func (d *Dispatcher) OnLogin(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnLogin", d.hooks.OnLogin, e)
	}
}

func (d *Dispatcher) OnLoginFailed(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnLoginFailed", d.hooks.OnLoginFailed, e)
	}
}

func (d *Dispatcher) OnLogout(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnLogout", d.hooks.OnLogout, e)
	}
}

func (d *Dispatcher) OnPasswordResetRequested(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnPasswordResetRequested", d.hooks.OnPasswordResetRequested, e)
	}
}

func (d *Dispatcher) OnPasswordReset(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnPasswordReset", d.hooks.OnPasswordReset, e)
	}
}

func (d *Dispatcher) OnEmailVerified(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnEmailVerified", d.hooks.OnEmailVerified, e)
	}
}

func (d *Dispatcher) OnOAuthLogin(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnOAuthLogin", d.hooks.OnOAuthLogin, e)
	}
}

func (d *Dispatcher) OnOAuthLinked(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnOAuthLinked", d.hooks.OnOAuthLinked, e)
	}
}

func (d *Dispatcher) OnTOTPEnabled(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnTOTPEnabled", d.hooks.OnTOTPEnabled, e)
	}
}

func (d *Dispatcher) OnTOTPDisabled(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnTOTPDisabled", d.hooks.OnTOTPDisabled, e)
	}
}

func (d *Dispatcher) OnTOTPVerified(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnTOTPVerified", d.hooks.OnTOTPVerified, e)
	}
}

func (d *Dispatcher) OnSessionCreated(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnSessionCreated", d.hooks.OnSessionCreated, e)
	}
}

func (d *Dispatcher) OnSessionInvalidated(ctx context.Context, e Event) {
	if d != nil {
		d.Dispatch(ctx, "OnSessionInvalidated", d.hooks.OnSessionInvalidated, e)
	}
}
