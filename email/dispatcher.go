package email

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

// Dispatcher defines the email dispatch contract. Dispatch methods report
// whether the email was accepted for delivery: a nil error means the hook
// ran (synchronous mode) or was queued to run (async mode); a non-nil error
// means the email was NOT queued and the caller must treat the send as failed.
type Dispatcher interface {
	DispatchVerification(ctx context.Context, payload VerificationEmailPayload) error
	DispatchPasswordReset(ctx context.Context, payload PasswordResetEmailPayload) error
	DispatchMagicLink(ctx context.Context, payload MagicLinkEmailPayload) error
	Shutdown(ctx context.Context) error
}

var _ Dispatcher = (*AsyncDispatcher)(nil)

// ErrDispatcherClosed is returned when attempting to dispatch on a closed dispatcher.
var ErrDispatcherClosed = autherr.New(autherr.CodeInternalError, "email dispatcher is closed", nil)

// emailDispatchSemaphoreSize bounds concurrent async dispatch goroutines.
const emailDispatchSemaphoreSize = 128

// emailDispatchPendingSize bounds queued dispatch waiters when all active slots are occupied.
const emailDispatchPendingSize = 256

// AsyncDispatcher dispatches email hooks asynchronously with panic recovery and timeout.
type AsyncDispatcher struct {
	baseURL           string
	sendVerification  SendVerificationEmailFunc
	sendPasswordReset SendPasswordResetEmailFunc
	sendMagicLink     SendMagicLinkEmailFunc
	timeout           time.Duration
	async             bool
	logger            *slog.Logger
	sem               chan struct{}
	pendingSem        chan struct{}
	shutdownDone      chan struct{}
	wg                sync.WaitGroup
	mu                sync.RWMutex
	closed            bool
}

// NewAsyncDispatcher constructs an AsyncDispatcher from opts.
func NewAsyncDispatcher(opts DispatcherConfig, logger *slog.Logger) *AsyncDispatcher {
	d := &AsyncDispatcher{
		baseURL:      strings.TrimRight(opts.BaseURL, "/"),
		logger:       slog.Default(),
		timeout:      10 * time.Second,
		async:        !opts.DisableAsyncEmailDispatch,
		sem:          make(chan struct{}, emailDispatchSemaphoreSize),
		pendingSem:   make(chan struct{}, emailDispatchPendingSize),
		shutdownDone: make(chan struct{}),
	}
	if logger != nil {
		d.logger = logger
	}
	d.sendVerification = opts.SendVerificationEmail
	d.sendPasswordReset = opts.SendPasswordResetEmail
	d.sendMagicLink = opts.SendMagicLinkEmail
	if opts.EmailDispatchTimeout != 0 {
		d.timeout = opts.EmailDispatchTimeout
	}
	if d.logger == nil {
		d.logger = slog.Default()
	}
	if d.timeout <= 0 {
		d.timeout = 10 * time.Second
	}
	return d
}

// containsControl reports whether s contains ASCII control characters or DEL.
func containsControl(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 32 || b == 127 {
			return true
		}
	}
	return false
}

// DispatchVerification dispatches a verification email hook. It returns nil
// once the hook ran or was queued, and a non-nil error when the email was
// not queued (closed dispatcher, invalid recipient, nil hook, queue
// overflow, or saturation timeout).
func (d *AsyncDispatcher) DispatchVerification(ctx context.Context, payload VerificationEmailPayload) error {
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", "verification")
		return ErrDispatcherClosed
	}

	if containsControl(payload.To) {
		d.logger.Error("email dispatch rejected: invalid recipient address", "op", "verification", "code", string(autherr.CodeInvalidEmail))
		return autherr.New(autherr.CodeInvalidEmail, "email dispatch rejected: invalid recipient address", nil)
	}

	if d.sendVerification == nil {
		d.logger.Warn("email hook is nil", "op", "verification", "code", string(autherr.CodeEmailHookNil))
		return autherr.New(autherr.CodeEmailHookNil, "email hook is nil", nil)
	}

	payload.URL = BuildVerificationURL(d.baseURL, payload.Token)
	return d.dispatch(ctx, "verification", func(c context.Context) error {
		return d.sendVerification(c, payload)
	})
}

// DispatchMagicLink dispatches a magic link email hook. It returns nil once
// the hook ran or was queued, and a non-nil error when the email was not queued.
func (d *AsyncDispatcher) DispatchMagicLink(ctx context.Context, payload MagicLinkEmailPayload) error {
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", "magic_link")
		return ErrDispatcherClosed
	}

	if containsControl(payload.To) {
		d.logger.Error("email dispatch rejected: invalid recipient address", "op", "magic_link", "code", string(autherr.CodeInvalidEmail))
		return autherr.New(autherr.CodeInvalidEmail, "email dispatch rejected: invalid recipient address", nil)
	}

	if d.sendMagicLink == nil {
		d.logger.Warn("email hook is nil", "op", "magic_link", "code", string(autherr.CodeEmailHookNil))
		return autherr.New(autherr.CodeEmailHookNil, "email hook is nil", nil)
	}

	payload.URL = BuildMagicLinkURL(d.baseURL, payload.Token)
	return d.dispatch(ctx, "magic_link", func(c context.Context) error {
		return d.sendMagicLink(c, payload)
	})
}

// DispatchPasswordReset dispatches a password reset email hook. It returns nil
// once the hook ran or was queued, and a non-nil error when the email was
// not queued (closed dispatcher, invalid recipient, nil hook, queue
// overflow, or saturation timeout).
func (d *AsyncDispatcher) DispatchPasswordReset(ctx context.Context, payload PasswordResetEmailPayload) error {
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", "password_reset")
		return ErrDispatcherClosed
	}

	if containsControl(payload.To) {
		d.logger.Error("email dispatch rejected: invalid recipient address", "op", "password_reset", "code", string(autherr.CodeInvalidEmail))
		return autherr.New(autherr.CodeInvalidEmail, "email dispatch rejected: invalid recipient address", nil)
	}

	if d.sendPasswordReset == nil {
		d.logger.Warn("email hook is nil", "op", "password_reset", "code", string(autherr.CodeEmailHookNil))
		return autherr.New(autherr.CodeEmailHookNil, "email hook is nil", nil)
	}

	payload.URL = BuildResetURL(d.baseURL, payload.Token)
	return d.dispatch(ctx, "password_reset", func(c context.Context) error {
		return d.sendPasswordReset(c, payload)
	})
}

// Shutdown gracefully waits for all active email dispatch tasks to finish or until ctx is done.
func (d *AsyncDispatcher) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		go func() {
			d.wg.Wait()
			close(d.shutdownDone)
		}()
	}
	d.mu.Unlock()

	select {
	case <-d.shutdownDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Dispatch dispatches an email operation with panic recovery and timeout.
func (d *AsyncDispatcher) Dispatch(ctx context.Context, op string, run func(context.Context) error) error {
	return d.dispatch(ctx, op, run)
}

func (d *AsyncDispatcher) dispatch(ctx context.Context, op string, run func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		d.logger.Error("email dispatch cancelled before acquisition", "op", op, "err", err)
		return err
	}
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
		return ErrDispatcherClosed
	}
	if d.async {
		select {
		case d.sem <- struct{}{}:
			d.mu.RLock()
			if d.closed {
				d.mu.RUnlock()
				<-d.sem
				d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
				return ErrDispatcherClosed
			}
			d.wg.Add(1)
			d.mu.RUnlock()

			go func() {
				defer d.wg.Done()
				defer func() { <-d.sem }()
				// Async handoff: completion failures are already logged inside
				// execute, and there is no caller waiting to receive them.
				_ = d.runWithRecovery(ctx, op, run)
			}()
			return nil
		default:
		}

		// Bound pending dispatch waiters so a burst queues briefly instead of
		// spawning unbounded goroutines. The caller waits below for at most
		// EmailDispatchTimeout, so saturation surfaces as an error to the
		// caller instead of a silent drop.
		select {
		case d.pendingSem <- struct{}{}:
		default:
			d.logger.Warn("email dispatch queue overflow, dropping", "op", op, "code", string(autherr.CodeEmailDispatchFailed))
			return autherr.New(autherr.CodeEmailDispatchFailed, "email dispatch queue overflow, dropping", nil)
		}

		d.mu.RLock()
		if d.closed {
			d.mu.RUnlock()
			<-d.pendingSem
			d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
			return ErrDispatcherClosed
		}
		d.wg.Add(1)
		d.mu.RUnlock()

		// Synchronous bounded wait for an active slot: the caller blocks for
		// at most EmailDispatchTimeout, then either hands the send off or
		// learns the email was not queued.
		waitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.dispatchTimeout())
		defer cancel()

		select {
		case d.sem <- struct{}{}:
			// Accepted before any close: drain even if Shutdown raced us.
			// Shutdown's wg.Wait already covers this waiter, so dropping
			// here would lose an accepted email while shutdown still waits.
			<-d.pendingSem
			go func() {
				defer d.wg.Done()
				defer func() { <-d.sem }()
				// Async handoff: completion failures are already logged inside
				// execute, and there is no caller waiting to receive them.
				_ = d.runWithRecovery(ctx, op, run)
			}()
			return nil
		case <-waitCtx.Done():
			<-d.pendingSem
			d.wg.Done()
			d.logger.Warn("email dispatch queue saturated, giving up", "op", op, "code", string(autherr.CodeEmailDispatchTimeout))
			return autherr.New(autherr.CodeEmailDispatchTimeout, "email dispatch queue saturated, giving up", waitCtx.Err())
		}
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
		return ErrDispatcherClosed
	}
	d.wg.Add(1)
	d.mu.RUnlock()

	defer d.wg.Done()
	return d.runWithRecovery(ctx, op, run)
}

func (d *AsyncDispatcher) dispatchTimeout() time.Duration {
	if d.timeout <= 0 {
		return 10 * time.Second
	}
	return d.timeout
}

func (d *AsyncDispatcher) runWithRecovery(ctx context.Context, op string, run func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			d.logger.Error("email dispatch panicked", "op", op, "panic", fmt.Sprintf("%T", r), "code", string(autherr.CodeEmailDispatchFailed))
			// A panicking hook sends nothing. Synchronous callers must see
			// the failure instead of a success; async callers already
			// received their acceptance and discard this result. The panic
			// value itself stays out of the error.
			err = autherr.New(autherr.CodeEmailDispatchFailed, "email dispatch panicked", nil)
		}
	}()
	return d.execute(ctx, op, run)
}

func (d *AsyncDispatcher) execute(ctx context.Context, op string, run func(context.Context) error) error {
	timeout := d.dispatchTimeout()
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	err := run(cctx)
	if err == nil {
		return nil
	}
	code := autherr.CodeEmailDispatchFailed
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(cctx.Err(), context.DeadlineExceeded) {
		code = autherr.CodeEmailDispatchTimeout
	}
	d.logger.Error("email dispatch failed", "op", op, "code", string(code), "error_type", fmt.Sprintf("%T", err))
	if code != autherr.CodeEmailDispatchFailed {
		// Surface the computed classification; the cause is preserved so
		// errors.Is against the hook error still holds.
		return autherr.Wrap(err, code, "email dispatch failed")
	}
	return err
}
