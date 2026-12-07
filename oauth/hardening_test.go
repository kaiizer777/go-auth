package oauth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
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
	if !consumeStateTokenWithCap("tok-overflow", future, capLimit) {
		t.Fatal("expected overflow token to evict oldest entry instead of failing closed")
	}
	consumedStates.Lock()
	n := len(consumedStates.seen)
	consumedStates.Unlock()
	if n != capLimit {
		t.Fatalf("len(consumedStates.seen) = %d, want %d", n, capLimit)
	}
}

func TestConsumeStateTokenWithCapEvictsOldest(t *testing.T) {
	consumedStates.Lock()
	consumedStates.seen = map[string]time.Time{}
	consumedStates.Unlock()

	now := time.Now()
	if !consumeStateTokenWithCap("tok-1", now.Add(time.Minute), 2) {
		t.Fatal("consumeStateTokenWithCap(tok-1) = false, want true")
	}
	if !consumeStateTokenWithCap("tok-2", now.Add(2*time.Minute), 2) {
		t.Fatal("consumeStateTokenWithCap(tok-2) = false, want true")
	}
	if !consumeStateTokenWithCap("tok-3", now.Add(3*time.Minute), 2) {
		t.Fatal("consumeStateTokenWithCap(tok-3) = false, want true (evict oldest)")
	}
	if consumeStateTokenWithCap("tok-2", now.Add(2*time.Minute), 2) {
		t.Fatal("consumeStateTokenWithCap(tok-2 replay) = true, want false")
	}
}

func TestAppleVerifyIDToken(t *testing.T) {
	t.Parallel()
	key := mustRSAKey(t)
	claims := appleFixtureClaims(true)
	claims["nonce"] = "nonce-ok"
	claims["iat"] = time.Now().Add(-time.Minute).Unix()
	idToken := mintAppleIDToken(t, key, "kid-1", claims)
	_, jwksSrv := appleMockStack(t, key, "kid-1", idToken, nil)
	defer jwksSrv.Close()

	p := NewAppleProvider(appleTestConfig())
	p.jwksURL = jwksSrv.URL

	got, err := p.VerifyIDToken(context.Background(), idToken, "nonce-ok")
	if err != nil {
		t.Fatalf("VerifyIDToken(matching nonce) = %v", err)
	}
	if got.Nonce != "nonce-ok" || got.Subject == "" || got.Issuer != appleIssuer || got.Audience != appleTestConfig().ClientID || got.Expiration == 0 || got.IssuedAt == 0 {
		t.Fatalf("unexpected claims: %+v", got)
	}

	if _, err := p.VerifyIDToken(context.Background(), idToken, "nonce-wrong"); err == nil {
		t.Fatal("VerifyIDToken(mismatched nonce) = nil, want error")
	} else {
		var ae *autherr.Error
		if !errors.As(err, &ae) || ae.Code() != autherr.CodeOAuthIDTokenInvalid {
			t.Fatalf("VerifyIDToken(mismatched nonce) = %v, want %s", err, autherr.CodeOAuthIDTokenInvalid)
		}
	}

	if _, err := p.VerifyIDToken(context.Background(), "", "nonce-ok"); err == nil {
		t.Fatal("VerifyIDToken(empty token) = nil, want error")
	}
}
