package hooks

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDispatcher_BlockingMode(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	var called atomic.Bool

	d := NewDispatcher(Hooks{}, ModeBlocking, time.Second, logger)
	d.Dispatch(context.Background(), "OnLogin", func(_ context.Context, e Event) error {
		called.Store(true)
		if e.UserID != "u1" {
			t.Fatalf("unexpected userID: %q", e.UserID)
		}
		return errors.New("boom")
	}, Event{UserID: "u1"})

	if !called.Load() {
		t.Fatal("expected blocking hook to run synchronously")
	}
	if !strings.Contains(buf.String(), "hook returned error") {
		t.Fatalf("expected error log, got %q", buf.String())
	}
}

func TestDispatcher_NonBlockingWithoutCancelAndShutdown(t *testing.T) {
	t.Parallel()

	var called atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})

	d := NewDispatcher(Hooks{}, ModeNonBlocking, time.Second, slog.Default())

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Caller context already cancelled; WithoutCancel must keep hook alive.

	d.Dispatch(ctx, "OnSignup", func(hCtx context.Context, _ Event) error {
		close(started)
		if hCtx.Err() != nil {
			t.Errorf("expected non-cancelled hook context, got %v", hCtx.Err())
		}
		<-release
		called.Store(true)
		return nil
	}, Event{UserID: "u2"})

	<-started
	close(release)

	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if !called.Load() {
		t.Fatal("expected non-blocking hook to finish before Shutdown returned")
	}

	// Dispatch after Shutdown must be ignored.
	var afterClose atomic.Bool
	d.Dispatch(context.Background(), "OnSignup", func(_ context.Context, _ Event) error {
		afterClose.Store(true)
		return nil
	}, Event{UserID: "u3"})
	if afterClose.Load() {
		t.Fatal("expected dispatch after Shutdown to be ignored")
	}
}

func TestDispatcher_PanicRecovery(t *testing.T) {
	t.Parallel()

	for _, mode := range []Mode{ModeBlocking, ModeNonBlocking} {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		d := NewDispatcher(Hooks{}, mode, time.Second, logger)

		d.Dispatch(context.Background(), "OnLogout", func(_ context.Context, _ Event) error {
			panic("unexpected nil")
		}, Event{UserID: "u1"})

		if err := d.Shutdown(context.Background()); err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
		if !strings.Contains(buf.String(), "hook panicked") {
			t.Fatalf("expected panic log in mode %v, got %q", mode, buf.String())
		}
	}
}
