package email

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

func captureLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestBuildVerificationURL(t *testing.T) {
	got := BuildVerificationURL("https://example.com", "tok123")
	want := "https://example.com/auth/verify/email#token=tok123"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuildVerificationURL_EscapesToken(t *testing.T) {
	got := BuildVerificationURL("https://example.com", "a b&c=d")
	want := "https://example.com/auth/verify/email#token=a+b%26c%3Dd"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuildResetURL(t *testing.T) {
	got := BuildResetURL("https://example.com", "tok123")
	want := "https://example.com/auth/password/reset#token=tok123"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuildResetURL_EscapesToken(t *testing.T) {
	got := BuildResetURL("https://example.com", "a b&c=d")
	want := "https://example.com/auth/password/reset#token=a+b%26c%3Dd"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuildURLs_TokenOnlyInFragment(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for name, build := range map[string]func() string{
		"verification": func() string { return BuildVerificationURL("https://example.com", token) },
		"reset":        func() string { return BuildResetURL("https://example.com", token) },
	} {
		t.Run(name, func(t *testing.T) {
			raw := build()
			parsed, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("parse %q: %v", raw, err)
			}
			if parsed.RawQuery != "" {
				t.Errorf("query must be empty, got %q", parsed.RawQuery)
			}
			if strings.Contains(parsed.EscapedPath(), token) {
				t.Error("token must not appear in the path")
			}
			if !strings.HasPrefix(parsed.Fragment, "token=") {
				t.Errorf("fragment = %q, want token= prefix", parsed.Fragment)
			}
			// The fragment is client-only: the request line carries no token.
			if got, want := parsed.RequestURI(), parsed.Path; got != want {
				t.Errorf("RequestURI = %q, want %q", got, want)
			}
		})
	}
}

func TestDispatchVerification_PayloadCaptured(t *testing.T) {
	called := make(chan struct{})
	var got VerificationEmailPayload
	var mu sync.Mutex
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		mu.Lock()
		got = p
		mu.Unlock()
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		BaseURL:               "https://example.com",
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  time.Second,
	}, captureLogger(&bytes.Buffer{}))

	expires := time.Now().Add(time.Hour)
	payload := VerificationEmailPayload{
		UserID:    "user-1",
		To:        "user@example.com",
		Token:     "tok-123",
		URL:       BuildVerificationURL("https://example.com", "tok-123"),
		ExpiresAt: expires,
	}
	if err := d.DispatchVerification(context.Background(), payload); err != nil {
		t.Fatalf("verification dispatch failed: %v", err)
	}

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("hook not called")
	}

	mu.Lock()
	defer mu.Unlock()
	if got.UserID != payload.UserID {
		t.Errorf("UserID = %q, want %q", got.UserID, payload.UserID)
	}
	if got.To != payload.To {
		t.Errorf("To = %q, want %q", got.To, payload.To)
	}
	if got.Token != payload.Token {
		t.Errorf("Token = %q, want %q", got.Token, payload.Token)
	}
	if got.URL != payload.URL {
		t.Errorf("URL = %q, want %q", got.URL, payload.URL)
	}
	if !got.ExpiresAt.Equal(payload.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, payload.ExpiresAt)
	}
}

func TestDispatchPasswordReset_PayloadCaptured(t *testing.T) {
	called := make(chan struct{})
	var got PasswordResetEmailPayload
	var mu sync.Mutex
	hook := func(ctx context.Context, p PasswordResetEmailPayload) error {
		mu.Lock()
		got = p
		mu.Unlock()
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		BaseURL:                "https://example.com",
		SendPasswordResetEmail: hook,
		EmailDispatchTimeout:   time.Second,
	}, captureLogger(&bytes.Buffer{}))

	expires := time.Now().Add(30 * time.Minute)
	payload := PasswordResetEmailPayload{
		UserID:    "user-2",
		To:        "user2@example.com",
		Token:     "reset-456",
		URL:       BuildResetURL("https://example.com", "reset-456"),
		ExpiresAt: expires,
	}
	if err := d.DispatchPasswordReset(context.Background(), payload); err != nil {
		t.Fatalf("password-reset dispatch failed: %v", err)
	}

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("hook not called")
	}

	mu.Lock()
	defer mu.Unlock()
	if got.UserID != payload.UserID {
		t.Errorf("UserID = %q, want %q", got.UserID, payload.UserID)
	}
	if got.Token != payload.Token {
		t.Errorf("Token = %q, want %q", got.Token, payload.Token)
	}
	if got.URL != payload.URL {
		t.Errorf("URL = %q, want %q", got.URL, payload.URL)
	}
	if !got.ExpiresAt.Equal(payload.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, payload.ExpiresAt)
	}
}

func TestDispatch_NilHookSync(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{DisableAsyncEmailDispatch: true}, logger)
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); err == nil {
		t.Fatal("expected hook-nil error from sync dispatch, got nil")
	}

	if !strings.Contains(buf.String(), "EMAIL_HOOK_NIL") {
		t.Fatalf("expected EMAIL_HOOK_NIL in log, got: %s", buf.String())
	}
}

func TestDispatch_TypedErrorSync(t *testing.T) {
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		return errors.New("boom")
	}
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, logger)
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{Token: "secret-token"}); err == nil {
		t.Fatal("expected hook error from sync dispatch, got nil")
	}

	if !strings.Contains(buf.String(), "EMAIL_DISPATCH_FAILED") {
		t.Fatalf("expected EMAIL_DISPATCH_FAILED in log, got: %s", buf.String())
	}
	if strings.Contains(buf.String(), "boom") {
		t.Fatalf("hook error leaked into log: %s", buf.String())
	}
}

func TestDispatch_PanicRecovered(t *testing.T) {
	secret := "super-secret-token-value"
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		panic(secret)
	}
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, logger)

	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic escaped dispatcher: %v", r)
			}
		}()
		err := d.DispatchVerification(context.Background(), VerificationEmailPayload{Token: secret})
		if err == nil {
			t.Fatal("expected EMAIL_DISPATCH_FAILED from panic-recovering sync dispatch, got nil")
		}
		var dispatchErr *autherr.Error
		if !errors.As(err, &dispatchErr) || dispatchErr.Code() != autherr.CodeEmailDispatchFailed {
			t.Fatalf("expected EMAIL_DISPATCH_FAILED, got %v", err)
		}
	}()

	if !strings.Contains(buf.String(), "EMAIL_DISPATCH_FAILED") {
		t.Fatalf("expected EMAIL_DISPATCH_FAILED in log, got: %s", buf.String())
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("secret leaked into log: %s", buf.String())
	}
}

func TestDispatch_AsyncDefault(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		close(started)
		<-release
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
	}, captureLogger(&bytes.Buffer{}))

	returned := make(chan struct{})
	go func() {
		if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); err != nil {
			t.Errorf("async dispatch failed: %v", err)
		}
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch blocked")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("hook did not start")
	}
	close(release)
}

func TestDispatch_AsyncNonBlocking(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		close(started)
		<-release
		close(done)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail: hook,
		EmailDispatchTimeout:  time.Second,
	}, captureLogger(&bytes.Buffer{}))

	returned := make(chan struct{})
	go func() {
		if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); err != nil {
			t.Errorf("async dispatch failed: %v", err)
		}
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch blocked")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("hook did not start")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("hook did not finish")
	}
}

func TestDispatch_VerificationBaseURLUsed(t *testing.T) {
	called := make(chan struct{})
	var got string
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		got = p.URL
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		BaseURL:                   "https://example.com/",
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
	}, captureLogger(&bytes.Buffer{}))
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{Token: "tok 123"}); err != nil {
		t.Fatalf("verification dispatch failed: %v", err)
	}

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("hook not called")
	}
	want := "https://example.com/auth/verify/email#token=tok+123"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDispatch_PasswordResetBaseURLUsed(t *testing.T) {
	called := make(chan struct{})
	var got string
	hook := func(ctx context.Context, p PasswordResetEmailPayload) error {
		got = p.URL
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		BaseURL:                   "https://example.com/",
		SendPasswordResetEmail:    hook,
		DisableAsyncEmailDispatch: true,
	}, captureLogger(&bytes.Buffer{}))
	if err := d.DispatchPasswordReset(context.Background(), PasswordResetEmailPayload{Token: "tok 123"}); err != nil {
		t.Fatalf("password-reset dispatch failed: %v", err)
	}

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("hook not called")
	}
	want := "https://example.com/auth/password/reset#token=tok+123"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDispatch_PasswordResetTypedErrorNoSecret(t *testing.T) {
	secret := "reset-secret-token"
	hook := func(ctx context.Context, p PasswordResetEmailPayload) error {
		return errors.New("reset failed: " + secret)
	}
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendPasswordResetEmail:    hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, logger)
	if err := d.DispatchPasswordReset(context.Background(), PasswordResetEmailPayload{Token: secret, URL: "https://example.com/auth/password/reset#token=" + secret}); err == nil {
		t.Fatal("expected hook error from sync dispatch, got nil")
	}

	if !strings.Contains(buf.String(), "EMAIL_DISPATCH_FAILED") {
		t.Fatalf("expected EMAIL_DISPATCH_FAILED in log, got: %s", buf.String())
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("secret leaked into log: %s", buf.String())
	}
}

func TestDispatch_PanicTypeOnly(t *testing.T) {
	// Ensure panic recovery logs type, not value, for non-string panics too.
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		panic(42)
	}
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, logger)
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); err == nil {
		t.Fatal("expected EMAIL_DISPATCH_FAILED from panic-recovering sync dispatch, got nil")
	} else {
		var dispatchErr *autherr.Error
		if !errors.As(err, &dispatchErr) || dispatchErr.Code() != autherr.CodeEmailDispatchFailed {
			t.Fatalf("expected EMAIL_DISPATCH_FAILED, got %v", err)
		}
	}

	if !strings.Contains(buf.String(), "EMAIL_DISPATCH_FAILED") {
		t.Fatalf("expected EMAIL_DISPATCH_FAILED in log, got: %s", buf.String())
	}

	if !strings.Contains(buf.String(), "int") {
		t.Fatalf("expected panic type in log, got: %s", buf.String())
	}
}

func TestDispatch_Timeout(t *testing.T) {
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
			return nil
		}
	}
	var buf bytes.Buffer
	logger := captureLogger(&buf)
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      50 * time.Millisecond,
	}, logger)
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from timed-out dispatch, got %v", err)
	} else {
		var dispatchErr *autherr.Error
		if !errors.As(err, &dispatchErr) || dispatchErr.Code() != autherr.CodeEmailDispatchTimeout {
			t.Fatalf("expected EMAIL_DISPATCH_TIMEOUT classification, got %v", err)
		}
	}

	if !strings.Contains(buf.String(), "EMAIL_DISPATCH_TIMEOUT") {
		t.Fatalf("expected EMAIL_DISPATCH_TIMEOUT in log, got: %s", buf.String())
	}
}

func TestNewAsyncDispatcher_NilLogger(t *testing.T) {
	d := NewAsyncDispatcher(DispatcherConfig{DisableAsyncEmailDispatch: true}, nil)
	if d == nil {
		t.Fatal("nil dispatcher")
	}
	if err := d.DispatchVerification(context.Background(), VerificationEmailPayload{}); err == nil {
		t.Fatal("expected hook-nil error from dispatch without hooks, got nil")
	}
}

func TestDispatch_EmptyUserIDZeroExpiresAt(t *testing.T) {
	called := make(chan struct{})
	var got VerificationEmailPayload
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		got = p
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, captureLogger(&bytes.Buffer{}))
	payload := VerificationEmailPayload{UserID: "", To: "a@b.com", Token: "t", URL: BuildVerificationURL("https://example.com", "t"), ExpiresAt: time.Time{}}
	if err := d.DispatchVerification(context.Background(), payload); err != nil {
		t.Fatalf("dispatch failed: %v", err)
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("hook not called")
	}
	if got.UserID != "" {
		t.Errorf("UserID = %q, want empty", got.UserID)
	}
	if !got.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero", got.ExpiresAt)
	}
}

func TestDispatch_NilContext(t *testing.T) {
	called := make(chan struct{})
	hook := func(ctx context.Context, p VerificationEmailPayload) error {
		close(called)
		return nil
	}
	d := NewAsyncDispatcher(DispatcherConfig{
		SendVerificationEmail:     hook,
		DisableAsyncEmailDispatch: true,
		EmailDispatchTimeout:      time.Second,
	}, captureLogger(&bytes.Buffer{}))

	// Should not panic when ctx is nil (nil via var to satisfy SA1012)
	var ctx context.Context
	if err := d.DispatchVerification(ctx, VerificationEmailPayload{To: "nilctx@example.com"}); err != nil {
		t.Fatalf("dispatch with nil context failed: %v", err)
	}
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("hook not called with nil context")
	}
}

func TestBuildURL_AdversarialEscaping(t *testing.T) {
	baseURL := "https://example.com"

	payloads := []struct {
		name    string
		payload string
	}{
		{
			name:    "SQL injection quote and comment",
			payload: "' OR '1'='1' --",
		},
		{
			name:    "SQL injection union select",
			payload: "1' UNION SELECT 1,2,3--",
		},
		{
			name:    "XSS script tag",
			payload: `<script>alert("xss")</script>`,
		},
		{
			name:    "XSS image onerror event",
			payload: `<img src=x onerror=alert('xss')>`,
		},
		{
			name:    "query parameter injection with ampersand",
			payload: "token123&admin=true&role=superuser",
		},
		{
			name:    "path traversal and fragments",
			payload: "../../etc/passwd#section",
		},
		{
			name:    "whitespace and control characters",
			payload: "token with spaces\r\nand\tcontrol",
		},
		{
			name:    "double quotes and brackets",
			payload: `{"token": "evil"}[0]`,
		},
	}

	for _, tt := range payloads {
		t.Run(tt.name, func(t *testing.T) {
			builders := []struct {
				name  string
				build func() string
			}{
				{"BuildVerificationURL", func() string { return BuildVerificationURL(baseURL, tt.payload) }},
				{"BuildResetURL", func() string { return BuildResetURL(baseURL, tt.payload) }},
			}
			for _, builder := range builders {
				raw := builder.build()
				parsed, err := url.Parse(raw)
				if err != nil {
					t.Fatalf("%s: failed to parse %q: %v", builder.name, raw, err)
				}
				// Injection must not reach the query string, which is sent to the server.
				if parsed.RawQuery != "" {
					t.Errorf("%s: query must be empty, got %q", builder.name, parsed.RawQuery)
				}
				fragmentIndex := strings.Index(raw, "#")
				if fragmentIndex < 0 {
					t.Fatalf("%s: %q has no fragment", builder.name, raw)
				}
				fragment, err := url.ParseQuery(raw[fragmentIndex+1:])
				if err != nil {
					t.Fatalf("%s: failed to parse fragment of %q: %v", builder.name, raw, err)
				}
				if gotToken := fragment.Get("token"); gotToken != tt.payload {
					t.Errorf("%s: token fragment = %q, want %q", builder.name, gotToken, tt.payload)
				}
				if len(fragment) != 1 {
					t.Errorf("%s: expected exactly 1 fragment parameter, got %d: %v", builder.name, len(fragment), fragment)
				}
			}
		})
	}
}
