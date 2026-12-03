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

// Dispatcher defines the email dispatch contract.
type Dispatcher interface {
	DispatchVerification(ctx context.Context, payload VerificationEmailPayload)
	DispatchPasswordReset(ctx context.Context, payload PasswordResetEmailPayload)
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
	timeout           time.Duration
	async             bool
	logger            *slog.Logger
	sem               chan struct{}
	pendingSem        chan struct{}
	closeChan         chan struct{}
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
		closeChan:    make(chan struct{}),
		shutdownDone: make(chan struct{}),
	}
	if logger != nil {
		d.logger = logger
	}
	d.sendVerification = opts.SendVerificationEmail
	d.sendPasswordReset = opts.SendPasswordResetEmail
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

// DispatchVerification dispatches a verification email hook.
func (d *AsyncDispatcher) DispatchVerification(ctx context.Context, payload VerificationEmailPayload) {
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", "verification")
		return
	}

	if containsControl(payload.To) {
		d.logger.Error("email dispatch rejected: invalid recipient address", "op", "verification", "code", string(autherr.CodeInvalidEmail))
		return
	}

	if d.sendVerification == nil {
		d.logger.Warn("email hook is nil", "op", "verification", "code", string(autherr.CodeEmailHookNil))
		return
	}

	payload.URL = BuildVerificationURL(d.baseURL, payload.Token)
	_ = d.dispatch(ctx, "verification", func(c context.Context) error {
		return d.sendVerification(c, payload)
	})
}

// DispatchPasswordReset dispatches a password reset email hook.
func (d *AsyncDispatcher) DispatchPasswordReset(ctx context.Context, payload PasswordResetEmailPayload) {
	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", "password_reset")
		return
	}

	if containsControl(payload.To) {
		d.logger.Error("email dispatch rejected: invalid recipient address", "op", "password_reset", "code", string(autherr.CodeInvalidEmail))
		return
	}

	if d.sendPasswordReset == nil {
		d.logger.Warn("email hook is nil", "op", "password_reset", "code", string(autherr.CodeEmailHookNil))
		return
	}

	payload.URL = BuildResetURL(d.baseURL, payload.Token)
	_ = d.dispatch(ctx, "password_reset", func(c context.Context) error {
		return d.sendPasswordReset(c, payload)
	})
}

// Shutdown gracefully waits for all active email dispatch tasks to finish or until ctx is done.
func (d *AsyncDispatcher) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.closeChan)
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
				d.runWithRecovery(ctx, op, run)
			}()
			return nil
		default:
		}

		// Bound pending dispatch waiters so callers never block and memory stays capped.
		select {
		case d.pendingSem <- struct{}{}:
		default:
			d.logger.Warn("email dispatch queue overflow, dropping", "op", op, "code", string(autherr.CodeEmailDispatchFailed))
			return nil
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

		go func() {
			defer d.wg.Done()
			pendingReleased := false
			releasePending := func() {
				if !pendingReleased {
					<-d.pendingSem
					pendingReleased = true
				}
			}
			defer releasePending()

			waitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.dispatchTimeout())
			defer cancel()

			select {
			case d.sem <- struct{}{}:
				releasePending()
				defer func() { <-d.sem }()
				d.mu.RLock()
				closed := d.closed
				d.mu.RUnlock()
				if closed {
					d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
					return
				}
				d.runWithRecovery(ctx, op, run)
			case <-d.closeChan:
				d.logger.Warn("email dispatch ignored: dispatcher is closed", "op", op)
			case <-waitCtx.Done():
				d.logger.Warn("email dispatch queue saturated, giving up", "op", op, "code", string(autherr.CodeEmailDispatchTimeout))
			}
		}()
		return nil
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
	d.runWithRecovery(ctx, op, run)
	return nil
}

func (d *AsyncDispatcher) dispatchTimeout() time.Duration {
	if d.timeout <= 0 {
		return 10 * time.Second
	}
	return d.timeout
}

func (d *AsyncDispatcher) runWithRecovery(ctx context.Context, op string, run func(context.Context) error) {
	defer func() {
		if r := recover(); r != nil {
			d.logger.Error("email dispatch panicked", "op", op, "panic", fmt.Sprintf("%T", r), "code", string(autherr.CodeEmailDispatchFailed))
		}
	}()
	d.execute(ctx, op, run)
}

func (d *AsyncDispatcher) execute(ctx context.Context, op string, run func(context.Context) error) {
	timeout := d.dispatchTimeout()
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	err := run(cctx)
	if err == nil {
		return
	}
	code := autherr.CodeEmailDispatchFailed
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(cctx.Err(), context.DeadlineExceeded) {
		code = autherr.CodeEmailDispatchTimeout
	}
	d.logger.Error("email dispatch failed", "op", op, "code", string(code), "error_type", fmt.Sprintf("%T", err))
}
