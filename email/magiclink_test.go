package email

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

func TestBuildMagicLinkURL(t *testing.T) {
	t.Parallel()

	got := BuildMagicLinkURL("https://app.example.com", "abc+def/=")
	want := "https://app.example.com/auth/magic-link/verify#token=abc%2Bdef%2F%3D"
	if got != want {
		t.Fatalf("BuildMagicLinkURL() = %q, want %q", got, want)
	}
	if strings.Contains(got, "?token=") {
		t.Fatalf("token must be in fragment, not query string: %q", got)
	}
}

func TestAsyncDispatcherDispatchMagicLink(t *testing.T) {
	t.Parallel()

	t.Run("nil callback returns CodeEmailHookNil", func(t *testing.T) {
		t.Parallel()
		d := NewAsyncDispatcher(DispatcherConfig{
			BaseURL:                   "https://app.example.com",
			DisableAsyncEmailDispatch: true,
		}, nil)
		defer func() { _ = d.Shutdown(context.Background()) }()

		err := d.DispatchMagicLink(context.Background(), MagicLinkEmailPayload{
			UserID:    "u1",
			To:        "user@example.com",
			Token:     "tok",
			ExpiresAt: time.Now().Add(15 * time.Minute),
		})
		if !errors.Is(err, autherr.New(autherr.CodeEmailHookNil, "", nil)) {
			t.Fatalf("expected CodeEmailHookNil, got %v", err)
		}
	})

	t.Run("dispatches with fragment url", func(t *testing.T) {
		t.Parallel()
		var got MagicLinkEmailPayload
		d := NewAsyncDispatcher(DispatcherConfig{
			BaseURL:                   "https://app.example.com/",
			DisableAsyncEmailDispatch: true,
			SendMagicLinkEmail: func(_ context.Context, p MagicLinkEmailPayload) error {
				got = p
				return nil
			},
		}, nil)
		defer func() { _ = d.Shutdown(context.Background()) }()

		err := d.DispatchMagicLink(context.Background(), MagicLinkEmailPayload{
			UserID:    "u1",
			To:        "user@example.com",
			Token:     "raw-tok",
			ExpiresAt: time.Now().Add(15 * time.Minute),
		})
		if err != nil {
			t.Fatalf("DispatchMagicLink() unexpected error: %v", err)
		}
		wantURL := "https://app.example.com/auth/magic-link/verify#token=raw-tok"
		if got.URL != wantURL {
			t.Fatalf("payload.URL = %q, want %q", got.URL, wantURL)
		}
	})
}
