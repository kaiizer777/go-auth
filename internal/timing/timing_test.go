package timing

import (
	"context"
	"testing"
	"time"
)

func TestWaitRemainingWaitsForFloor(t *testing.T) {
	t.Parallel()
	start := time.Now()
	WaitRemaining(context.Background(), start, Floor)
	if elapsed := time.Since(start); elapsed < Floor {
		t.Fatalf("elapsed = %v; want >= %v", elapsed, Floor)
	}
}

func TestWaitRemainingRespectsContextCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	WaitRemaining(ctx, start, 5*time.Second)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("WaitRemaining ignored cancelled context, elapsed=%v", elapsed)
	}
}

func TestWaitRemainingAlreadyElapsed(t *testing.T) {
	t.Parallel()
	start := time.Now().Add(-time.Second)
	callStart := time.Now()
	WaitRemaining(context.Background(), start, Floor)
	if elapsed := time.Since(callStart); elapsed > 100*time.Millisecond {
		t.Fatalf("WaitRemaining waited past an elapsed target, elapsed=%v", elapsed)
	}
}
