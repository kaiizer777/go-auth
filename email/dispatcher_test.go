package email

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

func TestDispatch_BoundedWaitOnSaturatedSemaphore_QueueAndDrain(t *testing.T) {
	const capacity = emailDispatchSemaphoreSize // 128
	var startedWg sync.WaitGroup
	var completedWg sync.WaitGroup
	startedWg.Add(capacity)
	completedWg.Add(capacity + 1)
	releaseHooks := make(chan struct{})
	var completed atomic.Int32

	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		if completed.Add(1) <= capacity {
			startedWg.Done()
			<-releaseHooks
		}
		completedWg.Done()
		return nil
	}

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  5 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	payload := VerificationEmailPayload{
		UserID: "user-test",
		To:     "user@example.com",
		Token:  "token-test",
	}

	for i := 0; i < capacity; i++ {
		if err := d.DispatchVerification(context.Background(), payload); err != nil {
			t.Fatalf("dispatch %d failed: %v", i, err)
		}
	}
	startedWg.Wait()

	// 129th dispatch queues in a pending slot and waits (bounded by
	// EmailDispatchTimeout) instead of dropping: it must not return while
	// the active slots are still held.
	dispatchDone := make(chan error, 1)
	go func() {
		dispatchDone <- d.DispatchVerification(context.Background(), payload)
	}()

	select {
	case err := <-dispatchDone:
		t.Fatalf("129th dispatch returned before release: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	close(releaseHooks)
	select {
	case err := <-dispatchDone:
		if err != nil {
			t.Fatalf("129th dispatch failed after release: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("129th dispatch did not complete after release")
	}
	completedWg.Wait()
	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	if got := completed.Load(); got != capacity+1 {
		t.Fatalf("completed = %d, want %d", got, capacity+1)
	}
}

func TestDispatch_SaturationOverflowAndPendingRelease(t *testing.T) {
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	d := NewAsyncDispatcher(DispatcherConfig{
		EmailDispatchTimeout: 200 * time.Millisecond,
	}, slog.New(slog.NewTextHandler(&safeBuffer{buf: &logBuf, mu: &logMu}, nil)))

	// Scale down semaphores for fast, deterministic saturation testing:
	// 2 active slots, 2 pending slots (overflow threshold = 4).
	d.sem = make(chan struct{}, 2)
	d.pendingSem = make(chan struct{}, 2)

	activeBlockCh := make(chan struct{})
	var activeStarted sync.WaitGroup
	activeStarted.Add(2)

	d.sendVerification = func(ctx context.Context, p VerificationEmailPayload) error {
		if strings.HasPrefix(p.To, "active") {
			activeStarted.Done()
			<-activeBlockCh
		}
		return nil
	}

	ctx := context.Background()
	if err := d.DispatchVerification(ctx, VerificationEmailPayload{To: "active1@example.com"}); err != nil {
		t.Fatalf("active1 dispatch failed: %v", err)
	}
	if err := d.DispatchVerification(ctx, VerificationEmailPayload{To: "active2@example.com"}); err != nil {
		t.Fatalf("active2 dispatch failed: %v", err)
	}
	activeStarted.Wait()

	if len(d.sem) != 2 {
		t.Fatalf("expected 2 active slots held, got %d", len(d.sem))
	}

	// Park 2 waiters in the pending slots concurrently: with both active
	// slots held they block (bounded by EmailDispatchTimeout) holding pendingSem.
	pendingErrs := make([]error, 2)
	var pendingWg sync.WaitGroup
	for i, to := range []string{"pending1@example.com", "pending2@example.com"} {
		pendingWg.Add(1)
		go func(i int, to string) {
			defer pendingWg.Done()
			pendingErrs[i] = d.DispatchVerification(ctx, VerificationEmailPayload{To: to})
		}(i, to)
	}

	var pendingHeld bool
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		if len(d.pendingSem) == 2 {
			pendingHeld = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !pendingHeld {
		t.Fatalf("expected 2 pending slots held, got %d", len(d.pendingSem))
	}

	// 5th dispatch exceeds active (2) + pending (2); must fail fast with
	// EMAIL_DISPATCH_FAILED instead of a silent drop.
	var droppedExecuted atomic.Bool
	err := d.Dispatch(ctx, "overflow", func(ctx context.Context) error {
		droppedExecuted.Store(true)
		return nil
	})
	if droppedExecuted.Load() {
		t.Fatal("overflow dispatch should have been rejected immediately")
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeEmailDispatchFailed {
		t.Fatalf("expected EMAIL_DISPATCH_FAILED overflow error, got %v", err)
	}
	logMu.Lock()
	overflowLogs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(overflowLogs, "email dispatch queue overflow, dropping") {
		t.Fatalf("expected overflow drop log, got: %s", overflowLogs)
	}

	close(activeBlockCh)
	pendingWg.Wait()
	for i, perr := range pendingErrs {
		if perr != nil {
			t.Fatalf("pending dispatch %d failed after release: %v", i, perr)
		}
	}
	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if len(d.sem) != 0 || len(d.pendingSem) != 0 {
		t.Fatalf("expected semaphores to drain to 0, got sem=%d, pendingSem=%d", len(d.sem), len(d.pendingSem))
	}
}

func TestDispatch_PendingTimeoutSlotRelease(t *testing.T) {
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	d := NewAsyncDispatcher(DispatcherConfig{
		EmailDispatchTimeout: 50 * time.Millisecond,
	}, slog.New(slog.NewTextHandler(&safeBuffer{buf: &logBuf, mu: &logMu}, nil)))

	d.sem = make(chan struct{}, 1)
	d.pendingSem = make(chan struct{}, 1)

	activeHoldCh := make(chan struct{})
	defer close(activeHoldCh)

	activeStarted := make(chan struct{})
	d.sendVerification = func(ctx context.Context, p VerificationEmailPayload) error {
		if p.To == "active@example.com" {
			close(activeStarted)
			<-activeHoldCh
		}
		return nil
	}

	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "active@example.com"}); err != nil {
		t.Fatalf("active dispatch failed: %v", err)
	}
	<-activeStarted

	// The waiter blocks (bounded by EmailDispatchTimeout) while the active
	// slot is held, then reports the saturation as an error to the caller
	// instead of dropping silently.
	err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "pending@example.com"})
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeEmailDispatchTimeout {
		t.Fatalf("expected EMAIL_DISPATCH_TIMEOUT saturation error, got %v", err)
	}

	var pendingReleased bool
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		if len(d.pendingSem) == 0 {
			pendingReleased = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !pendingReleased {
		t.Fatalf("expected pending slot to be released upon timeout, got pendingSem=%d", len(d.pendingSem))
	}
	logMu.Lock()
	timeoutLogs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(timeoutLogs, "email dispatch queue saturated, giving up") {
		t.Fatalf("expected saturation timeout log, got: %s", timeoutLogs)
	}
}

func TestDispatch_AsyncPanicRecovery(t *testing.T) {
	const secret = "super-secret-panic-token"
	var logBuf bytes.Buffer
	var logMu sync.Mutex

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			panic(secret)
		},
		EmailDispatchTimeout: 2 * time.Second,
	}, slog.New(slog.NewTextHandler(&safeBuffer{buf: &logBuf, mu: &logMu}, nil)))

	d.sem = make(chan struct{}, 4)

	const total = 12
	for i := 0; i < total; i++ {
		if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{
			To:    "panic-user@example.com",
			Token: secret,
		}); err != nil {
			t.Fatalf("panic-hook dispatch %d failed: %v", i, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown hung or failed after async panics: %v", err)
	}

	if len(d.sem) != 0 {
		t.Fatalf("expected semaphore slots released after panics, got %d", len(d.sem))
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, "email dispatch panicked") {
		t.Fatalf("expected panic log, got: %s", logs)
	}
	if !strings.Contains(logs, "string") {
		t.Fatalf("expected panic type in log, got: %s", logs)
	}
	if strings.Contains(logs, secret) || strings.Contains(logs, "panic-user@example.com") {
		t.Fatalf("secret or recipient leaked into panic log: %s", logs)
	}
}

func TestDispatch_ContextDetachedInAsyncExecution(t *testing.T) {
	started := make(chan struct{})
	proceed := make(chan struct{})
	var hookCtxErr atomic.Value

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			close(started)
			<-proceed
			if err := ctx.Err(); err != nil {
				hookCtxErr.Store(err)
			}
			return nil
		},
		EmailDispatchTimeout: 2 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	callerCtx, cancelCaller := context.WithCancel(context.Background())
	if err := d.DispatchVerification(callerCtx, VerificationEmailPayload{To: "detach@example.com"}); err != nil {
		t.Fatalf("detach dispatch failed: %v", err)
	}
	<-started
	cancelCaller()
	close(proceed)

	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if err := hookCtxErr.Load(); err != nil {
		t.Fatalf("expected detached hook context to remain active after caller cancel, got %v", err)
	}
}

type safeBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func TestDispatch_GracefulShutdown(t *testing.T) {
	var inFlight atomic.Int32
	var completed atomic.Int32
	unblock := make(chan struct{})

	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		inFlight.Add(1)
		<-unblock
		completed.Add(1)
		return nil
	}

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  5 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	for i := 0; i < 5; i++ {
		if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "a@b.com"}); err != nil {
			t.Fatalf("dispatch %d failed: %v", i, err)
		}
	}

	// Wait briefly for jobs to start
	for i := 0; i < 50; i++ {
		if inFlight.Load() == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- d.Shutdown(context.Background())
	}()

	// Ensure shutdown is waiting for in-flight jobs
	select {
	case err := <-shutdownDone:
		t.Fatalf("shutdown returned before in-flight tasks completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Unblock workers
	close(unblock)

	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("unexpected shutdown error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown timed out")
	}

	if got := completed.Load(); got != 5 {
		t.Fatalf("completed = %d; want 5", got)
	}

	// Post-shutdown dispatch is ignored
	var postCalled atomic.Bool
	d.sendVerification = func(ctx context.Context, p VerificationEmailPayload) error {
		postCalled.Store(true)
		return nil
	}
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "post@b.com"}); !errors.Is(err, ErrDispatcherClosed) {
		t.Fatalf("expected ErrDispatcherClosed for post-shutdown dispatch, got %v", err)
	}
	if postCalled.Load() {
		t.Fatal("expected post-shutdown dispatch to be ignored")
	}
}

func TestDispatcherInterface_Shutdown(t *testing.T) {
	var d Dispatcher = NewAsyncDispatcher(DispatcherConfig{}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		t.Fatalf("expected nil shutdown error via Dispatcher interface, got %v", err)
	}
}

func TestDispatch_ShutdownTimeout(t *testing.T) {
	block := make(chan struct{})
	defer close(block)

	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		<-block
		return nil
	}

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  5 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "a@b.com"}); err != nil {
		t.Fatalf("dispatch failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err := d.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestDispatch_RecipientCRLFInjectionRejected(t *testing.T) {
	tests := []struct {
		name string
		to   string
	}{
		{"CRLF injection", "victim@example.com\r\nBcc: attacker@example.com"},
		{"LF injection", "victim@example.com\nBcc: attacker@example.com"},
		{"Null byte", "victim@example.com\x00extra"},
		{"Tab in address", "victim\texample.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var called bool
			hook := func(ctx context.Context, p VerificationEmailPayload) error {
				called = true
				return nil
			}
			var logBuf bytes.Buffer
			logger := captureLogger(&logBuf)
			d := NewAsyncDispatcher(DispatcherConfig{
				SendVerificationEmail:     hook,
				DisableAsyncEmailDispatch: true,
			}, logger)

			err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: tt.to})
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
				t.Fatalf("expected INVALID_EMAIL error for %q, got %v", tt.to, err)
			}

			if called {
				t.Fatalf("hook should not have been called for invalid recipient %q", tt.to)
			}
			if !strings.Contains(logBuf.String(), "INVALID_EMAIL") {
				t.Fatalf("expected INVALID_EMAIL in log, got: %s", logBuf.String())
			}

			// Password reset payload check
			var resetCalled bool
			resetHook := func(ctx context.Context, p PasswordResetEmailPayload) error {
				resetCalled = true
				return nil
			}
			d.sendPasswordReset = resetHook
			resetErr := d.DispatchPasswordReset(context.Background(), PasswordResetEmailPayload{To: tt.to})
			var resetAppErr *autherr.Error
			if !errors.As(resetErr, &resetAppErr) || resetAppErr.Code() != autherr.CodeInvalidEmail {
				t.Fatalf("expected INVALID_EMAIL error for %q, got %v", tt.to, resetErr)
			}
			if resetCalled {
				t.Fatalf("password reset hook should not have been called for %q", tt.to)
			}
		})
	}
}

func TestDispatch_ErrorTypeLoggedWithoutSecret(t *testing.T) {
	var logBuf bytes.Buffer
	logger := captureLogger(&logBuf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			return errors.New("smtp auth failed: secret-pwd-123")
		},
		DisableAsyncEmailDispatch: true,
	}, logger)

	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "a@b.com"}); err == nil {
		t.Fatal("expected hook error from sync dispatch, got nil")
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "error_type") {
		t.Fatalf("expected error_type in log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, "*errors.errorString") {
		t.Fatalf("expected *errors.errorString in log, got: %s", logOutput)
	}
	if strings.Contains(logOutput, "secret-pwd-123") {
		t.Fatalf("secret password leaked into log: %s", logOutput)
	}
}

func TestDispatch_ConcurrentDispatchAndShutdown(t *testing.T) {
	const numCallers = 40
	const dispatchesPerCaller = 50

	var executed atomic.Int64
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		executed.Add(1)
		time.Sleep(time.Duration(10+executed.Load()%30) * time.Microsecond)
		return nil
	}

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  2 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	var startWg sync.WaitGroup
	startWg.Add(1)
	var callersWg sync.WaitGroup
	callersWg.Add(numCallers)

	for i := 0; i < numCallers; i++ {
		go func(callerID int) {
			defer callersWg.Done()
			startWg.Wait()
			for j := 0; j < dispatchesPerCaller; j++ {
				if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{
					To: fmt.Sprintf("user-%d-%d@example.com", callerID, j),
				}); err != nil {
					if errors.Is(err, ErrDispatcherClosed) {
						// Lost the race with Shutdown: the email was not
						// queued and the caller learns it instead of a
						// silent drop. Any other error is a real failure.
						return
					}
					t.Errorf("concurrent dispatch failed: %v", err)
					return
				}
			}
		}(i)
	}

	startWg.Done()

	// Concurrently trigger shutdown while dispatchers are actively submitting
	time.Sleep(5 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := d.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	callersWg.Wait()

	// Post-shutdown dispatch must return ErrDispatcherClosed
	err := d.Dispatch(context.Background(), "test", func(ctx context.Context) error {
		t.Fatal("hook should not run after shutdown")
		return nil
	})
	if !errors.Is(err, ErrDispatcherClosed) {
		t.Fatalf("expected ErrDispatcherClosed, got %v", err)
	}
}

func TestDispatch_ConcurrentShutdown(t *testing.T) {
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			time.Sleep(10 * time.Millisecond)
			return nil
		},
		EmailDispatchTimeout: 2 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	for i := 0; i < 10; i++ {
		if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "concurrent@example.com"}); err != nil {
			t.Fatalf("concurrent dispatch %d failed: %v", i, err)
		}
	}

	const shutdownCallers = 8
	var wg sync.WaitGroup
	wg.Add(shutdownCallers)
	errs := make([]error, shutdownCallers)

	for i := 0; i < shutdownCallers; i++ {
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			errs[idx] = d.Shutdown(ctx)
		}(i)
	}

	wg.Wait()
	for idx, err := range errs {
		if err != nil {
			t.Fatalf("shutdown caller %d returned error: %v", idx, err)
		}
	}
}

func TestDispatch_PreCancelledContextAsync(t *testing.T) {
	var hookCalled bool
	var logBuf bytes.Buffer
	logger := captureLogger(&logBuf)

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			hookCalled = true
			return nil
		},
	}, logger)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := d.Dispatch(ctx, "test-op-async", func(c context.Context) error {
		hookCalled = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if err := d.DispatchVerification(ctx, VerificationEmailPayload{To: "precancelled@example.com"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for pre-cancelled dispatch, got %v", err)
	}

	if hookCalled {
		t.Fatal("expected hook not to be called for pre-cancelled context in async mode")
	}

	if !strings.Contains(logBuf.String(), "email dispatch cancelled before acquisition") {
		t.Fatalf("expected cancellation log, got: %s", logBuf.String())
	}
}

func TestDispatch_PreCancelledContextSync(t *testing.T) {
	var hookCalled bool
	var logBuf bytes.Buffer
	logger := captureLogger(&logBuf)

	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: func(ctx context.Context, p VerificationEmailPayload) error {
			hookCalled = true
			return nil
		},
		DisableAsyncEmailDispatch: true,
	}, logger)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := d.Dispatch(ctx, "test-op-sync", func(c context.Context) error {
		hookCalled = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if err := d.DispatchVerification(ctx, VerificationEmailPayload{To: "precancelled-sync@example.com"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for pre-cancelled sync dispatch, got %v", err)
	}

	if hookCalled {
		t.Fatal("expected hook not to be called for pre-cancelled context in sync mode")
	}

	if !strings.Contains(logBuf.String(), "email dispatch cancelled before acquisition") {
		t.Fatalf("expected cancellation log, got: %s", logBuf.String())
	}
}

func TestDispatch_NilHookShortCircuitsWithoutQueueing(t *testing.T) {
	var logBuf bytes.Buffer
	d := NewAsyncDispatcher(DispatcherConfig{}, captureLogger(&logBuf))

	// Saturate semaphores so any accidental dispatch attempt would overflow/drop instead of logging nil hook.
	for i := 0; i < cap(d.sem); i++ {
		d.sem <- struct{}{}
	}
	for i := 0; i < cap(d.pendingSem); i++ {
		d.pendingSem <- struct{}{}
	}
	defer func() {
		for len(d.sem) > 0 {
			<-d.sem
		}
		for len(d.pendingSem) > 0 {
			<-d.pendingSem
		}
	}()

	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "a@example.com", Token: "t1"}); err == nil {
		t.Fatal("expected hook-nil error from verification dispatch, got nil")
	}
	if err := d.DispatchPasswordReset(context.Background(), PasswordResetEmailPayload{To: "b@example.com", Token: "t2"}); err == nil {
		t.Fatal("expected hook-nil error from password-reset dispatch, got nil")
	}

	logs := logBuf.String()
	if strings.Count(logs, "email hook is nil") != 2 {
		t.Fatalf("expected 2 nil-hook warnings, got: %s", logs)
	}
	if strings.Contains(logs, "queue overflow") {
		t.Fatalf("nil-hook dispatch should not reach queue: %s", logs)
	}
}

func TestDispatch_ClosedWithFullQueuesReturnsErrDispatcherClosed(t *testing.T) {
	d := NewAsyncDispatcher(DispatcherConfig{}, captureLogger(&bytes.Buffer{}))

	for i := 0; i < cap(d.sem); i++ {
		d.sem <- struct{}{}
	}
	for i := 0; i < cap(d.pendingSem); i++ {
		d.pendingSem <- struct{}{}
	}
	defer func() {
		for len(d.sem) > 0 {
			<-d.sem
		}
		for len(d.pendingSem) > 0 {
			<-d.pendingSem
		}
	}()

	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	err := d.Dispatch(context.Background(), "overflow-closed", func(ctx context.Context) error {
		return nil
	})
	if !errors.Is(err, ErrDispatcherClosed) {
		t.Fatalf("expected ErrDispatcherClosed, got %v", err)
	}
}

func TestDispatch_PendingWorkerDrainsCallbackIfClosedAfterAccept(t *testing.T) {
	d := NewAsyncDispatcher(DispatcherConfig{
		EmailDispatchTimeout: 2 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	for i := 0; i < cap(d.sem); i++ {
		d.sem <- struct{}{}
	}

	var called atomic.Bool
	dispatchErrCh := make(chan error, 1)
	go func() {
		dispatchErrCh <- d.Dispatch(context.Background(), "pending-close-race", func(ctx context.Context) error {
			called.Store(true)
			return nil
		})
	}()

	// Wait until the waiter holds the pending slot (accepted), then mark
	// closed: the accepted waiter must still drain once d.sem opens.
	deadline := time.Now().Add(2 * time.Second)
	for len(d.pendingSem) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pending waiter to hold pendingSem")
		}
		time.Sleep(time.Millisecond)
	}

	// Mark closed after acceptance so the pending worker still drains once d.sem opens.
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()

	<-d.sem
	if err := <-dispatchErrCh; err != nil {
		t.Fatalf("accepted dispatch failed after release: %v", err)
	}
	d.wg.Wait()

	for len(d.sem) > 0 {
		<-d.sem
	}

	if !called.Load() {
		t.Fatal("expected pending worker to drain callback when closed after acceptance")
	}
}

func TestDispatch_PendingDrainsOnShutdown(t *testing.T) {
	d := NewAsyncDispatcher(DispatcherConfig{
		EmailDispatchTimeout: 2 * time.Second,
	}, captureLogger(&bytes.Buffer{}))

	d.sem = make(chan struct{}, 1)
	d.pendingSem = make(chan struct{}, 1)

	activeStarted := make(chan struct{})
	releaseActive := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseActive) }) }
	defer release()
	var activeDone, pendingDone atomic.Bool

	d.sendVerification = func(ctx context.Context, p VerificationEmailPayload) error {
		switch p.To {
		case "active@example.com":
			close(activeStarted)
			<-releaseActive
			activeDone.Store(true)
		case "pending@example.com":
			pendingDone.Store(true)
		}
		return nil
	}

	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "active@example.com"}); err != nil {
		t.Fatalf("active dispatch failed: %v", err)
	}
	<-activeStarted

	// Queue the pending waiter concurrently: with the active slot held it
	// blocks (bounded by EmailDispatchTimeout) holding the pending slot.
	pendingErrCh := make(chan error, 1)
	go func() {
		pendingErrCh <- d.DispatchVerification(context.Background(), VerificationEmailPayload{To: "pending@example.com"})
	}()

	// Wait until the waiter holds the pending slot before shutting down.
	deadline := time.Now().Add(2 * time.Second)
	for len(d.pendingSem) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pending waiter to hold pendingSem")
		}
		time.Sleep(time.Millisecond)
	}

	shutdownErrCh := make(chan error, 1)
	go func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownErrCh <- d.Shutdown(shutdownCtx)
	}()

	// Wait until Shutdown has marked the dispatcher closed before releasing the active slot.
	deadline = time.Now().Add(2 * time.Second)
	for {
		d.mu.RLock()
		closed := d.closed
		d.mu.RUnlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for dispatcher to mark closed during shutdown")
		}
		time.Sleep(time.Millisecond)
	}

	if err := d.Dispatch(context.Background(), "post-shutdown", func(ctx context.Context) error {
		return nil
	}); !errors.Is(err, ErrDispatcherClosed) {
		t.Fatalf("expected ErrDispatcherClosed after shutdown started, got %v", err)
	}

	release()

	if err := <-pendingErrCh; err != nil {
		t.Fatalf("accepted pending dispatch failed after release: %v", err)
	}
	if err := <-shutdownErrCh; err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if !activeDone.Load() {
		t.Fatal("expected active dispatch to complete before shutdown returned")
	}
	if !pendingDone.Load() {
		t.Fatal("expected accepted pending dispatch to drain during shutdown")
	}
	if len(d.sem) != 0 || len(d.pendingSem) != 0 {
		t.Fatalf("expected semaphores to drain to 0, got sem=%d, pendingSem=%d", len(d.sem), len(d.pendingSem))
	}
}
