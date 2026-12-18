package goauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

func TestLifecycleHooks_BlockingAndNonBlocking(t *testing.T) {
	t.Parallel()

	for _, mode := range []hooks.Mode{hooks.ModeBlocking, hooks.ModeNonBlocking} {
		mode := mode
		t.Run(map[hooks.Mode]string{hooks.ModeBlocking: "blocking", hooks.ModeNonBlocking: "non_blocking"}[mode], func(t *testing.T) {
			t.Parallel()

			var mu sync.Mutex
			seen := make(map[string]hooks.Event)
			record := func(name string) hooks.Func {
				return func(_ context.Context, e hooks.Event) error {
					mu.Lock()
					seen[name] = e
					mu.Unlock()
					return nil
				}
			}

			var verifyTok, resetTok string
			cfg := config.DefaultConfig()
			cfg.BaseURL = "https://example.com"
			cfg.DisableAsyncEmailDispatch = true
			cfg.EmailHooks = email.Hooks{
				SendVerificationEmail: func(_ context.Context, _, tok string) error {
					verifyTok = tok
					return nil
				},
				SendPasswordResetEmail: func(_ context.Context, _, tok string) error {
					resetTok = tok
					return nil
				},
			}

			store := memstore.New()
			a, err := NewWithStore(store, cfg,
				WithHookMode(mode),
				WithHooks(hooks.Hooks{
					OnSignup:                 record("OnSignup"),
					OnEmailVerified:          record("OnEmailVerified"),
					OnLogin:                  record("OnLogin"),
					OnLoginFailed:            record("OnLoginFailed"),
					OnLogout:                 record("OnLogout"),
					OnPasswordResetRequested: record("OnPasswordResetRequested"),
					OnPasswordReset:          record("OnPasswordReset"),
					OnSessionCreated:         record("OnSessionCreated"),
					OnSessionInvalidated:     record("OnSessionInvalidated"),
				}),
			)
			if err != nil {
				t.Fatalf("NewWithStore: %v", err)
			}

			ctx := context.Background()
			u, err := a.AuthService().Signup(ctx, auth.SignupRequest{Email: "hook@example.com", Password: "CorrectHorseBatteryStaple99!"})
			if err != nil {
				t.Fatalf("Signup: %v", err)
			}
			uVerified, err := a.AuthService().VerifyEmail(ctx, auth.VerifyEmailRequest{Token: verifyTok})
			if err != nil {
				t.Fatalf("VerifyEmail: %v", err)
			}
			if _, err := a.AuthService().Login(ctx, auth.LoginRequest{Email: "hook@example.com", Password: "CorrectHorseBatteryStaple99!"}); err != nil {
				t.Fatalf("Login: %v", err)
			}

			// Trigger HTTP-level OnLoginFailed.
			csrfRec := httptest.NewRecorder()
			a.Handler().ServeHTTP(csrfRec, httptest.NewRequest(http.MethodGet, "/auth/csrf", nil))
			var csrfCookie *http.Cookie
			for _, c := range csrfRec.Result().Cookies() {
				if c.Name == cfg.CSRF.CookieName {
					csrfCookie = c
				}
			}
			if csrfCookie == nil {
				t.Fatalf("missing %s cookie from GET /auth/csrf", cfg.CSRF.CookieName)
			}

			body, _ := json.Marshal(map[string]string{"email": "hook@example.com", "password": "wrong"})
			req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "hook-test-agent")
			req.AddCookie(csrfCookie)
			req.Header.Set("X-CSRF-Token", csrfCookie.Value)
			rec := httptest.NewRecorder()
			a.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 on failed login, got %d", rec.Code)
			}

			_, rawSess, err := a.SessionService().CreateSession(ctx, u.ID, uVerified.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
			if err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
			if err := a.SessionService().InvalidateSession(ctx, rawSess); err != nil {
				t.Fatalf("InvalidateSession: %v", err)
			}
			if err := a.AuthService().Logout(ctx, rawSess); err != nil {
				t.Fatalf("Logout: %v", err)
			}
			if err := a.AuthService().RequestPasswordReset(ctx, auth.PasswordResetRequest{Email: "hook@example.com"}); err != nil {
				t.Fatalf("RequestPasswordReset: %v", err)
			}
			if _, err := a.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{Token: resetTok, NewPassword: "AnotherStrongPassphrase88!"}); err != nil {
				t.Fatalf("ResetPassword: %v", err)
			}

			if err := a.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			mu.Lock()
			defer mu.Unlock()
			for _, name := range []string{
				"OnSignup", "OnEmailVerified", "OnLogin", "OnLoginFailed",
				"OnLogout", "OnPasswordResetRequested", "OnPasswordReset",
				"OnSessionCreated", "OnSessionInvalidated",
			} {
				ev, ok := seen[name]
				if !ok {
					t.Errorf("expected hook %s to be called", name)
					continue
				}
				if ev.Timestamp.IsZero() {
					t.Errorf("expected non-zero timestamp on %s", name)
				}
			}
			if seen["OnLoginFailed"].UserAgent != "hook-test-agent" {
				t.Errorf("expected UserAgent on OnLoginFailed, got %q", seen["OnLoginFailed"].UserAgent)
			}
			if seen["OnSignup"].UserID != u.ID.String() {
				t.Errorf("expected UserID %s on OnSignup, got %q", u.ID, seen["OnSignup"].UserID)
			}
		})
	}
}

func TestLifecycleHooks_CloseDrainsAsyncAndRecoversPanic(t *testing.T) {
	t.Parallel()

	var completed atomic.Bool
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	a, err := NewWithStore(memstore.New(), cfg,
		WithHookMode(hooks.ModeNonBlocking),
		WithHooks(hooks.Hooks{
			OnSessionCreated: func(_ context.Context, _ hooks.Event) error {
				time.Sleep(20 * time.Millisecond)
				completed.Store(true)
				return nil
			},
			OnSessionInvalidated: func(_ context.Context, _ hooks.Event) error {
				panic("boom")
			},
		}),
	)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}

	ctx := context.Background()
	u, err := a.AuthService().Signup(ctx, auth.SignupRequest{Email: "drain@example.com", Password: "CorrectHorseBatteryStaple99!"})
	if err != nil {
		t.Fatalf("Signup: %v", err)
	}
	_, raw, err := a.SessionService().CreateSession(ctx, u.ID, u.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := a.SessionService().InvalidateSession(ctx, raw); err != nil {
		t.Fatalf("InvalidateSession: %v", err)
	}

	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !completed.Load() {
		t.Fatal("expected Auth.Close() to drain in-flight non-blocking hook")
	}
}
