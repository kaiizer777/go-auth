package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

func medianDuration(samples []time.Duration) time.Duration {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[mid-1] + sorted[mid]) / 2
	}
	return sorted[mid]
}

func TestRequestPasswordResetTimingParity(t *testing.T) {
	store := setupTestStore(t)
	svc, err := NewWithStore(testConfig(), store, nil)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}

	ctx := context.Background()
	knownEmail := "timing-known@example.com"
	unknownEmail := "timing-unknown@example.com"
	password := "CorrectHorseBatteryStaple1!"

	if _, err := svc.Signup(ctx, SignupRequest{
		Email:    knownEmail,
		Password: password,
	}); err != nil {
		t.Fatalf("Signup: %v", err)
	}

	const warmup = 5
	const samples = 40

	for range warmup {
		_ = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: knownEmail})
		_ = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: unknownEmail})
		_, _ = svc.Login(ctx, LoginRequest{Email: knownEmail, Password: "wrong"})
		_, _ = svc.Login(ctx, LoginRequest{Email: unknownEmail, Password: "wrong"})
	}

	resetKnown := make([]time.Duration, samples)
	resetUnknown := make([]time.Duration, samples)
	loginKnown := make([]time.Duration, samples)
	loginUnknown := make([]time.Duration, samples)

	for i := range samples {
		start := time.Now()
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: knownEmail})
		resetKnown[i] = time.Since(start)
		if err != nil {
			t.Fatalf("RequestPasswordReset(known) error: %v", err)
		}

		start = time.Now()
		err = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: unknownEmail})
		resetUnknown[i] = time.Since(start)
		if err != nil {
			t.Fatalf("RequestPasswordReset(unknown) error: %v", err)
		}

		start = time.Now()
		_, err = svc.Login(ctx, LoginRequest{Email: knownEmail, Password: "wrong"})
		loginKnown[i] = time.Since(start)
		if !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("Login(known, wrong) error = %v, want ErrInvalidCredentials", err)
		}

		start = time.Now()
		_, err = svc.Login(ctx, LoginRequest{Email: unknownEmail, Password: "wrong"})
		loginUnknown[i] = time.Since(start)
		if !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("Login(unknown) error = %v, want ErrInvalidCredentials", err)
		}
	}

	medResetKnown := medianDuration(resetKnown)
	medResetUnknown := medianDuration(resetUnknown)
	medLoginKnown := medianDuration(loginKnown)
	medLoginUnknown := medianDuration(loginUnknown)

	t.Logf("RequestPasswordReset median: known=%v unknown=%v", medResetKnown, medResetUnknown)
	t.Logf("Login baseline median:       known=%v unknown=%v", medLoginKnown, medLoginUnknown)

	// In-memory store operations complete in microseconds; allow a 2ms absolute
	// floor for OS scheduler jitter, otherwise enforce a 3x median ratio bound.
	resetDelta := medResetKnown - medResetUnknown
	if resetDelta < 0 {
		resetDelta = -resetDelta
	}
	if resetDelta > 2*time.Millisecond {
		minMed := min(medResetKnown, medResetUnknown)
		maxMed := max(medResetKnown, medResetUnknown)
		if minMed == 0 || float64(maxMed)/float64(minMed) > 3.0 {
			t.Fatalf("RequestPasswordReset timing asymmetry: known=%v unknown=%v", medResetKnown, medResetUnknown)
		}
	}
}
