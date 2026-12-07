package oauth

import (
	"fmt"
	"testing"
	"time"
)

var _ OIDCProvider = (*AppleProvider)(nil)

func TestSafeRedirect(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		target string
		want   string
	}{
		{"empty", "", "/"},
		{"absolute external", "https://evil.example/cb", "/"},
		{"protocol relative", "//evil.example/cb", "/"},
		{"backslash prefix", `/\evil.example`, "/"},
		{"same-origin relative", "/app/dashboard", "/app/dashboard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := SafeRedirect(tc.target); got != tc.want {
				t.Fatalf("SafeRedirect(%q) = %q, want %q", tc.target, got, tc.want)
			}
		})
	}
}

func TestConsumeStateTokenHardCap(t *testing.T) {
	consumedStates.Lock()
	consumedStates.seen = map[string]time.Time{}
	consumedStates.Unlock()
	t.Cleanup(func() {
		consumedStates.Lock()
		consumedStates.seen = map[string]time.Time{}
		consumedStates.Unlock()
	})

	future := time.Now().Add(time.Minute)
	const capLimit = 8
	for i := 0; i < capLimit; i++ {
		tok := fmt.Sprintf("tok-%d", i)
		if !consumeStateTokenWithCap(tok, future, capLimit) {
			t.Fatalf("expected token %s to be accepted", tok)
		}
	}
	if consumeStateTokenWithCap("tok-overflow", future, capLimit) {
		t.Fatal("expected overflow token to fail closed at hard cap")
	}
}

func TestValidateReplicaPolicy(t *testing.T) {
	t.Parallel()
	if err := ValidateReplicaPolicy(true, false); err == nil {
		t.Fatal("expected error when multiReplica=true and hasSharedStore=false")
	}
	if err := ValidateReplicaPolicy(true, true); err != nil {
		t.Fatalf("unexpected error with shared store: %v", err)
	}
	if err := ValidateReplicaPolicy(false, false); err != nil {
		t.Fatalf("unexpected error for single replica: %v", err)
	}
}
