// Package timing holds the shared anti-enumeration response-time floor.
package timing

import (
	"context"
	"time"
)

// Floor is the minimum response time for timing-sensitive exits.
const Floor = 100 * time.Millisecond

// WaitRemaining waits until target has elapsed since start, returning
// promptly when ctx is cancelled.
func WaitRemaining(ctx context.Context, start time.Time, target time.Duration) {
	remaining := target - time.Since(start)
	if remaining <= 0 {
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}
