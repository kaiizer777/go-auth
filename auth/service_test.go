package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/timing"
	"github.com/kaiizer777/go-auth/session"
)

func testConfig() config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://test:test@localhost:5432/test"
	cfg.BaseURL = "http://localhost:8080"
	cfg.Argon2 = config.Argon2Config{
		Memory:      19456, // Fast RFC 9106 test floor
		Time:        2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	cfg.Password.VerificationTokenExpiry = 30 * time.Minute
	cfg.Password.ResetTokenExpiry = 30 * time.Minute
	// These tests exercise unverified password login, so they opt out of the
	// shipped default explicitly instead of inheriting it.
	cfg.Password.DisableEmailVerification = true
	return cfg
}

func TestNewService(t *testing.T) {
	store := setupTestStore(t)

	t.Run("invalid config", func(t *testing.T) {
		cfg := testConfig()
		cfg.BaseURL = ""
		_, err := NewWithStore(cfg, store, nil)
		if err == nil {
			t.Fatal("expected error with missing BaseURL, got nil")
		}
	})

	t.Run("nil store", func(t *testing.T) {
		cfg := testConfig()
		_, err := NewWithStore(cfg, nil, nil)
		if err == nil {
			t.Fatal("expected error with nil store, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("expected CodeInvalidConfig, got %v", err)
		}
	})

	t.Run("typed nil store", func(t *testing.T) {
		cfg := testConfig()
		var typedNil *faultStore
		_, err := NewWithStore(cfg, typedNil, nil)
		if err == nil {
			t.Fatal("expected error with typed nil store, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("expected CodeInvalidConfig, got %v", err)
		}
	})

	t.Run("typed nil dispatcher", func(t *testing.T) {
		cfg := testConfig()
		var typedNilDispatcher *fakeEmailDispatcher
		svc, err := NewWithStore(cfg, store, typedNilDispatcher)
		if err != nil {
			t.Fatalf("unexpected error creating service with typed nil dispatcher: %v", err)
		}
		if _, serr := svc.Signup(context.Background(), SignupRequest{
			Email:    "typed-nil-disp@example.com",
			Password: "SecureAlpha#2026!",
		}); serr != nil {
			t.Fatalf("signup with typed nil dispatcher failed: %v", serr)
		}
	})

	t.Run("valid initialization", func(t *testing.T) {
		cfg := testConfig()
		var mu sync.Mutex
		var tokens []string
		dispatcher := &fakeEmailDispatcher{
			onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
				mu.Lock()
				tokens = append(tokens, p.Token)
				mu.Unlock()
			},
		}
		svc, err := NewWithStore(cfg, store, dispatcher)
		if err != nil {
			t.Fatalf("unexpected error creating service: %v", err)
		}
		if svc == nil {
			t.Fatal("expected non-nil service")
		}
	})
}

func TestService_Signup(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)

	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			hookCh <- hookData{recipient: payload.To, token: payload.Token}
		},
	}

	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("invalid email", func(t *testing.T) {
		_, err := svc.Signup(ctx, SignupRequest{Email: "invalid-email", Password: "SecureAlpha#2026!"})
		if err == nil {
			t.Fatal("expected error for invalid email, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("expected CodeInvalidEmail, got %v", err)
		}
	})

	t.Run("weak password too short", func(t *testing.T) {
		_, err := svc.Signup(ctx, SignupRequest{Email: "user@example.com", Password: "short"})
		if err == nil {
			t.Fatal("expected error for short password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooShort {
			t.Fatalf("expected CodePasswordTooShort, got %v", err)
		}
	})

	t.Run("common password blocklist", func(t *testing.T) {
		_, err := svc.Signup(ctx, SignupRequest{Email: "user@example.com", Password: "password"})
		if err == nil {
			t.Fatal("expected error for common password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooCommon {
			t.Fatalf("expected CodePasswordTooCommon, got %v", err)
		}
	})

	t.Run("successful signup", func(t *testing.T) {
		user, err := svc.Signup(ctx, SignupRequest{Email: "User@Example.com", Password: "SecureAlpha#2026!"})
		if err != nil {
			t.Fatalf("unexpected error on signup: %v", err)
		}
		if user == nil {
			t.Fatal("expected user to be returned, got nil")
		}
		var token string
		select {
		case hd := <-hookCh:
			token = hd.token
		case <-time.After(time.Second):
			t.Fatal("expected verification email hook to fire")
		}
		if len(token) != 64 {
			t.Fatalf("expected 64-char token, got len %d: %q", len(token), token)
		}
		if user.EmailVerified {
			t.Fatal("expected EmailVerified to be false initially")
		}

		// Verify DB persistence
		dbUser, err := store.Users().GetByEmail(ctx, "user@example.com")
		if err != nil {
			t.Fatalf("failed to query user in db: %v", err)
		}

		rawBytes, _ := hex.DecodeString(token)
		expectedHash := sha256.Sum256(rawBytes)
		dbTok, err := store.VerificationTokens().GetByTokenHash(ctx, expectedHash[:])
		if err != nil {
			t.Fatalf("failed to query verification token in db: %v", err)
		}
		if dbTok.UserID != dbUser.ID {
			t.Fatalf("token UserID = %v, want %v", dbTok.UserID, dbUser.ID)
		}
	})

	t.Run("duplicate email silent success anti-enumeration", func(t *testing.T) {
		existing, err := store.Users().GetByEmail(ctx, "user@example.com")
		if err != nil {
			t.Fatalf("expected user row to exist, got %v", err)
		}
		beforeHash := existing.PasswordHash
		beforeVersion := existing.CredentialVersion
		beforeTokens := store.CountVerificationTokensByUserID(existing.ID)

		user, err := svc.Signup(ctx, SignupRequest{Email: "user@example.com", Password: "DifferentAlpha#2026!"})
		if err != nil {
			t.Fatalf("unexpected error on duplicate signup: %v", err)
		}
		if user != nil {
			t.Fatalf("expected nil user for duplicate email, got user=%v", user)
		}

		after, err := store.Users().GetByID(ctx, existing.ID)
		if err != nil {
			t.Fatalf("expected user row to exist, got %v", err)
		}
		if after.PasswordHash != beforeHash {
			t.Fatal("duplicate signup must not rewrite the stored password hash")
		}
		if after.CredentialVersion != beforeVersion {
			t.Fatalf("credential version changed from %d to %d", beforeVersion, after.CredentialVersion)
		}
		if got := store.CountVerificationTokensByUserID(existing.ID); got != beforeTokens {
			t.Fatalf("verification token count changed from %d to %d", beforeTokens, got)
		}
	})

	t.Run("duplicate email race condition during insertion returns silent success", func(t *testing.T) {
		raceEmail := "race_user@example.com"
		var wg sync.WaitGroup
		type signupResult struct {
			user *db.UserView
			err  error
		}
		results := make([]signupResult, 2)

		wg.Add(2)
		for i := 0; i < 2; i++ {
			go func(idx int) {
				defer wg.Done()
				u, err := svc.Signup(ctx, SignupRequest{
					Email:    raceEmail,
					Password: "SecureAlpha#2026!",
				})
				results[idx] = signupResult{user: u, err: err}
			}(i)
		}
		wg.Wait()

		for i, res := range results {
			if res.err != nil {
				t.Fatalf("goroutine %d returned unexpected error: %v", i, res.err)
			}
		}

		var successCount int
		for _, res := range results {
			if res.user != nil {
				successCount++
			}
		}

		if successCount != 1 {
			t.Fatalf("expected exactly 1 signup call to create user, got %d", successCount)
		}

		if _, err := store.Users().GetByEmail(ctx, raceEmail); err != nil {
			t.Fatalf("expected user row in db, got %v", err)
		}
	})
}

func TestService_Login(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	_, err = svc.Signup(ctx, SignupRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
	if err != nil {
		t.Fatalf("failed to create test user: %v", err)
	}

	t.Run("non-existent user anti-enumeration", func(t *testing.T) {
		user, err := svc.Login(ctx, LoginRequest{Email: "unknown@example.com", Password: "SecretPassword#2026!"})
		if err == nil {
			t.Fatal("expected error for non-existent user, got nil")
		}
		if user != nil {
			t.Fatalf("expected nil user, got %v", user)
		}
		if !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidCredentials {
			t.Fatalf("expected CodeInvalidCredentials, got %v", err)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		user, err := svc.Login(ctx, LoginRequest{Email: "login@example.com", Password: "WrongPassword#2026!"})
		if err == nil {
			t.Fatal("expected error for wrong password, got nil")
		}
		if user != nil {
			t.Fatalf("expected nil user, got %v", user)
		}
		if !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidCredentials {
			t.Fatalf("expected CodeInvalidCredentials, got %v", err)
		}
	})

	t.Run("unverified and wrong password failures are identical", func(t *testing.T) {
		cfgGate := cfg
		cfgGate.Password.DisableEmailVerification = false
		svcGate, err := NewWithStore(cfgGate, store, nil)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}
		const gatedEmail = "oracleprobe@example.com"
		if _, err := svcGate.Signup(ctx, SignupRequest{Email: gatedEmail, Password: "SecretPassword#2026!"}); err != nil {
			t.Fatalf("failed to create test user: %v", err)
		}
		_, correctErr := svcGate.Login(ctx, LoginRequest{Email: gatedEmail, Password: "SecretPassword#2026!"})
		_, wrongErr := svcGate.Login(ctx, LoginRequest{Email: gatedEmail, Password: "WrongPassword#2026!"})
		if correctErr == nil || wrongErr == nil {
			t.Fatalf("expected both logins to fail, got correct=%v wrong=%v", correctErr, wrongErr)
		}
		if !errors.Is(correctErr, autherr.ErrInvalidCredentials) || !errors.Is(wrongErr, autherr.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials for both, got correct=%v wrong=%v", correctErr, wrongErr)
		}
		var correctApp, wrongApp *autherr.Error
		if !errors.As(correctErr, &correctApp) || !errors.As(wrongErr, &wrongApp) || correctApp.Code() != wrongApp.Code() {
			t.Fatalf("expected identical codes, got correct=%v wrong=%v", correctErr, wrongErr)
		}
		if correctErr.Error() != wrongErr.Error() {
			t.Fatalf("expected identical messages, got correct=%q wrong=%q", correctErr.Error(), wrongErr.Error())
		}
	})

	t.Run("shipped default blocks unverified login", func(t *testing.T) {
		cfgDefault := config.DefaultConfig()
		if cfgDefault.Password.DisableEmailVerification {
			t.Fatal("DefaultConfig() does not require email verification")
		}
		cfgDefault.BaseURL = "http://localhost:8080"
		cfgDefault.Argon2 = cfg.Argon2
		svcDefault, err := NewWithStore(cfgDefault, store, nil)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		const email = "defaultgate@example.com"
		if _, err := svcDefault.Signup(ctx, SignupRequest{Email: email, Password: "SecretPassword#2026!"}); err != nil {
			t.Fatalf("failed to create test user: %v", err)
		}

		if _, err := svcDefault.Login(ctx, LoginRequest{Email: email, Password: "SecretPassword#2026!"}); !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("Login() err = %v; want %v", err, autherr.ErrInvalidCredentials)
		}

		created, err := store.Users().GetByEmail(ctx, email)
		if err != nil {
			t.Fatalf("failed to find user: %v", err)
		}
		if err := store.Users().SetEmailVerified(ctx, created.ID, true); err != nil {
			t.Fatalf("failed to update user: %v", err)
		}

		user, err := svcDefault.Login(ctx, LoginRequest{Email: email, Password: "SecretPassword#2026!"})
		if err != nil {
			t.Fatalf("expected successful login after verification, got %v", err)
		}
		if user == nil {
			t.Fatal("expected user after verification, got nil")
		}
	})

	t.Run("unverified email logs in when DisableEmailVerification is true", func(t *testing.T) {
		user, err := svc.Login(ctx, LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
		if err != nil {
			t.Fatalf("unexpected login error: %v", err)
		}
		if user == nil || user.Email != "login@example.com" {
			t.Fatalf("expected user login@example.com, got %v", user)
		}
	})

	t.Run("unverified email blocked when DisableEmailVerification is false", func(t *testing.T) {
		cfgRequired := cfg
		cfgRequired.Password.DisableEmailVerification = false
		svcRequired, err := NewWithStore(cfgRequired, store, nil)
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		user, err := svcRequired.Login(ctx, LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
		if err == nil {
			t.Fatal("expected error for unverified account, got nil")
		}
		if user != nil {
			t.Fatalf("expected nil user, got %v", user)
		}
		if !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidCredentials {
			t.Fatalf("expected CodeInvalidCredentials, got %v", err)
		}

		// Mark verified in DB and retry
		loginUser, err := store.Users().GetByEmail(ctx, "login@example.com")
		if err != nil {
			t.Fatalf("failed to find user: %v", err)
		}
		if err := store.Users().SetEmailVerified(ctx, loginUser.ID, true); err != nil {
			t.Fatalf("failed to update user: %v", err)
		}

		user, err = svcRequired.Login(ctx, LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
		if err != nil {
			t.Fatalf("expected successful login after verification, got %v", err)
		}
		if user == nil {
			t.Fatal("expected user after verification, got nil")
		}
	})
}

func TestService_Logout_Invalidation(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("empty session ID returns nil without error", func(t *testing.T) {
		if err := svc.Logout(ctx, ""); err != nil {
			t.Fatalf("expected nil for empty session ID, got: %v", err)
		}
	})

	t.Run("valid session ID deletes session row from database", func(t *testing.T) {
		rawID := "test-session-secret-token-12345"
		sum := sha256.Sum256([]byte(rawID))
		idHash := hex.EncodeToString(sum[:])

		sess := db.Session{
			ID:                uuid.New(),
			UserID:            uuid.New(),
			IDHash:            idHash,
			SessionType:       db.SessionTypeCookie,
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: time.Now().UTC().Add(time.Hour),
		}
		if err := store.Sessions().Create(ctx, &sess); err != nil {
			t.Fatalf("failed to seed session: %v", err)
		}

		if err := svc.Logout(ctx, rawID); err != nil {
			t.Fatalf("Logout failed: %v", err)
		}

		if _, err := store.Sessions().GetByID(ctx, sess.ID); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected session to be deleted after Logout, got err = %v", err)
		}
	})

	t.Run("internal UUID does not delete session without secret token", func(t *testing.T) {
		rawID := "test-session-secret-token-67890"
		sum := sha256.Sum256([]byte(rawID))
		idHash := hex.EncodeToString(sum[:])

		sess := db.Session{
			ID:                uuid.New(),
			UserID:            uuid.New(),
			IDHash:            idHash,
			SessionType:       db.SessionTypeBearer,
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: time.Now().UTC().Add(time.Hour),
		}
		if err := store.Sessions().Create(ctx, &sess); err != nil {
			t.Fatalf("failed to seed session: %v", err)
		}

		if err := svc.Logout(ctx, sess.ID.String()); err != nil {
			t.Fatalf("Logout failed: %v", err)
		}

		if _, err := store.Sessions().GetByID(ctx, sess.ID); err != nil {
			t.Fatalf("expected session to remain intact when Logout called with internal UUID, got err = %v", err)
		}
	})
}

func TestService_VerifyEmail(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var lastVerifToken string
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, p email.VerificationEmailPayload) {
			lastVerifToken = p.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("invalid token format", func(t *testing.T) {
		_, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: "tooshort"})
		if err == nil {
			t.Fatal("expected error for invalid token, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken, got %v", err)
		}
	})

	t.Run("unknown token", func(t *testing.T) {
		unknownToken, _, _ := crypto.GenerateToken()
		_, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: unknownToken})
		if err == nil {
			t.Fatal("expected error for unknown token, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken, got %v", err)
		}
	})

	t.Run("expired token deletes token and returns CodeTokenExpired", func(t *testing.T) {
		user, err := svc.Signup(ctx, SignupRequest{Email: "expired@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}
		rawToken := lastVerifToken

		rawBytes, _ := hex.DecodeString(rawToken)
		tokenHash := sha256.Sum256(rawBytes)

		// Set expires_at in the past
		past := time.Now().UTC().Add(-1 * time.Hour)
		vtok, err := store.VerificationTokens().GetByTokenHash(ctx, tokenHash[:])
		if err != nil {
			t.Fatalf("failed to get token in db: %v", err)
		}
		_, _ = store.VerificationTokens().Delete(ctx, tokenHash[:])
		vtok.ExpiresAt = past
		if err := store.VerificationTokens().Create(ctx, vtok); err != nil {
			t.Fatalf("failed to expire token in db: %v", err)
		}

		_, err = svc.VerifyEmail(ctx, VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected error for expired token, got nil")
		}
		if !errors.Is(err, autherr.ErrTokenExpired) {
			t.Fatalf("expected ErrTokenExpired sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeTokenExpired {
			t.Fatalf("expected CodeTokenExpired, got %v", err)
		}

		// Verify token was deleted from DB
		if _, err := store.VerificationTokens().GetByTokenHash(ctx, tokenHash[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected expired token to be deleted, err = %v", err)
		}

		// Replay attempt must now return CodeInvalidToken because row was deleted
		_, err = svc.VerifyEmail(ctx, VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected error on replay, got nil")
		}
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken on replay, got %v", err)
		}

		// User remains unverified
		dbUser, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user: %v", err)
		}
		if dbUser.EmailVerified {
			t.Fatal("user should not be marked verified on expired token")
		}
	})

	t.Run("successful verification and single-use enforcement", func(t *testing.T) {
		user, err := svc.Signup(ctx, SignupRequest{Email: "verify@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}
		rawToken := lastVerifToken

		verified, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: rawToken})
		if err != nil {
			t.Fatalf("unexpected verification error: %v", err)
		}
		if verified == nil {
			t.Fatal("expected non-nil user on successful verification")
		}
		if verified.ID != user.ID {
			t.Fatalf("verified user ID = %v, want %v", verified.ID, user.ID)
		}
		if !verified.EmailVerified {
			t.Fatal("expected returned user to be verified, got false")
		}

		// Verify user email_verified flag is true
		dbUser, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user: %v", err)
		}
		if !dbUser.EmailVerified {
			t.Fatal("expected user to be verified, got false")
		}

		// Verify token row was deleted
		rawBytes, _ := hex.DecodeString(rawToken)
		tokenHash := sha256.Sum256(rawBytes)
		if _, err := store.VerificationTokens().GetByTokenHash(ctx, tokenHash[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected token to be deleted after use, err = %v", err)
		}

		// Replay must fail with CodeInvalidToken
		_, err = svc.VerifyEmail(ctx, VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected replay to fail, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken on replay, got %v", err)
		}
	})

	t.Run("verifying email revokes sessions, increments credential version, and purges unverified links", func(t *testing.T) {
		user, err := svc.Signup(ctx, SignupRequest{Email: "revoke-on-verify@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}
		rawToken := lastVerifToken

		sess := db.Session{
			ID:                uuid.New(),
			UserID:            user.ID,
			IDHash:            "session_hash_verify_revocation_test_123456789012345678901234567890",
			SessionType:       db.SessionTypeCookie,
			CredentialVersion: user.CredentialVersion,
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			CreatedAt:         time.Now().UTC(),
		}
		if err := store.Sessions().Create(ctx, &sess); err != nil {
			t.Fatalf("failed to create session: %v", err)
		}

		unverifiedLink := db.OAuthAccount{
			ID:             uuid.New(),
			UserID:         user.ID,
			ProviderID:     "google",
			ProviderUserID: "unv-verify-uid",
			Email:          "revoke-on-verify@example.com",
			Verified:       false,
			CreatedAt:      time.Now().UTC(),
		}
		if err := store.OAuthAccounts().Create(ctx, &unverifiedLink); err != nil {
			t.Fatalf("failed to create unverified oauth account: %v", err)
		}

		verifiedLink := db.OAuthAccount{
			ID:             uuid.New(),
			UserID:         user.ID,
			ProviderID:     "github",
			ProviderUserID: "ver-verify-uid",
			Email:          "revoke-on-verify@example.com",
			Verified:       true,
			CreatedAt:      time.Now().UTC(),
		}
		if err := store.OAuthAccounts().Create(ctx, &verifiedLink); err != nil {
			t.Fatalf("failed to create verified oauth account: %v", err)
		}

		verified, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: rawToken})
		if err != nil {
			t.Fatalf("unexpected verification error: %v", err)
		}
		if verified.CredentialVersion != user.CredentialVersion+1 {
			t.Fatalf("credential version = %d; want %d", verified.CredentialVersion, user.CredentialVersion+1)
		}

		if _, err := store.Sessions().GetByID(ctx, sess.ID); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected session to be deleted on email verification, err = %v", err)
		}

		links, err := store.OAuthAccounts().GetByUserID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to list oauth accounts: %v", err)
		}
		if len(links) != 1 || links[0].ID != verifiedLink.ID {
			t.Fatalf("expected only verified oauth account %v to survive, got %+v", verifiedLink.ID, links)
		}
	})
}

func TestService_PasswordReset(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)
	var lastResetToken string
	_ = lastResetToken

	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, payload email.PasswordResetEmailPayload) {
			lastResetToken = payload.Token
			hookCh <- hookData{recipient: payload.To, token: payload.Token}
		},
	}

	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	user, err := svc.Signup(ctx, SignupRequest{Email: "reset@example.com", Password: "OriginalPassword#2026!"})
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	t.Run("non-existent user reset request returns silent success anti-enumeration", func(t *testing.T) {
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "unknown@example.com"})
		token := ""
		if err != nil {
			t.Fatalf("unexpected error on unknown email reset request: %v", err)
		}
		if token != "" {
			t.Fatalf("expected empty token for unknown email, got %q", token)
		}
	})

	var lastToken string
	t.Run("existing user reset request dispatches hook and saves token", func(t *testing.T) {
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset@example.com"})
		token := lastResetToken
		if err != nil {
			t.Fatalf("unexpected error on reset request: %v", err)
		}
		if len(token) != 64 {
			t.Fatalf("expected 64-char token, got len %d: %q", len(token), token)
		}
		lastToken = token

		select {
		case data := <-hookCh:
			if data.recipient != "reset@example.com" || data.token != token {
				t.Fatalf("hook received wrong args: recipient=%s, token=%s", data.recipient, data.token)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reset email hook")
		}

		// Verify token stored in DB
		rawBytes, _ := hex.DecodeString(token)
		tokenHash := sha256.Sum256(rawBytes)
		dbTok, err := store.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:])
		if err != nil {
			t.Fatalf("failed to query reset token in db: %v", err)
		}
		if dbTok.UserID != user.ID {
			t.Fatalf("reset token UserID = %v, want %v", dbTok.UserID, user.ID)
		}
	})

	t.Run("reset password pre-DB weak password checks", func(t *testing.T) {
		_, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: lastToken, NewPassword: "short"})
		if err == nil {
			t.Fatal("expected error for short password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooShort {
			t.Fatalf("expected CodePasswordTooShort, got %v", err)
		}

		_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: lastToken, NewPassword: "password"})
		if err == nil {
			t.Fatal("expected error for common password, got nil")
		}
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooCommon {
			t.Fatalf("expected CodePasswordTooCommon, got %v", err)
		}
	})

	t.Run("reset password expired token deleted and returns CodeTokenExpired", func(t *testing.T) {
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset@example.com"})
		token := lastResetToken
		if err != nil {
			t.Fatalf("reset request failed: %v", err)
		}
		// drain hookCh
		select {
		case <-hookCh:
		case <-time.After(time.Second):
		}

		rawBytes, _ := hex.DecodeString(token)
		tokenHash := sha256.Sum256(rawBytes)

		past := time.Now().UTC().Add(-1 * time.Hour)
		rtok, err := store.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:])
		if err != nil {
			t.Fatalf("failed to get reset token: %v", err)
		}
		_, _ = store.PasswordResetTokens().Delete(ctx, tokenHash[:])
		rtok.ExpiresAt = past
		if err := store.PasswordResetTokens().Create(ctx, rtok); err != nil {
			t.Fatalf("failed to expire reset token: %v", err)
		}

		_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: token, NewPassword: "BrandNewPassword#2026!"})
		if err == nil {
			t.Fatal("expected error for expired token, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeTokenExpired {
			t.Fatalf("expected CodeTokenExpired, got %v", err)
		}

		// Verify token deleted
		if _, err := store.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected token row to be deleted, err = %v", err)
		}

		// Replay returns CodeInvalidToken
		_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: token, NewPassword: "BrandNewPassword#2026!"})
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken on replay, got %v", err)
		}
	})

	t.Run("successful password reset and ASVS L1 purging of all user tokens", func(t *testing.T) {
		// Generate two valid tokens for the same user
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset@example.com"})
		tok1 := lastResetToken
		if err != nil {
			t.Fatalf("reset request 1 failed: %v", err)
		}
		err = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset@example.com"})
		tok2 := lastResetToken
		if err != nil {
			t.Fatalf("reset request 2 failed: %v", err)
		}

		rawTok1, _ := hex.DecodeString(tok1)
		h1 := sha256.Sum256(rawTok1)
		if _, err := store.PasswordResetTokens().GetByTokenHash(ctx, h1[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected stale tok1 to be invalidated, err = %v", err)
		}
		rawTok2, _ := hex.DecodeString(tok2)
		h2 := sha256.Sum256(rawTok2)
		if _, err := store.PasswordResetTokens().GetByTokenHash(ctx, h2[:]); err != nil {
			t.Fatalf("expected active tok2 to exist, err = %v", err)
		}

		userBefore, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user before reset: %v", err)
		}

		// Verify that stale tok1 was invalidated upon issuing tok2 and cannot be used
		newPassword := "BrandNewPassword#2026!"
		_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: tok1, NewPassword: newPassword})
		if err == nil {
			t.Fatal("expected stale tok1 reset to fail, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for stale reset token, got: %v", err)
		}

		// Reset password using active tok2
		resetUser, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: tok2, NewPassword: newPassword})
		if err != nil {
			t.Fatalf("unexpected reset error with active tok2: %v", err)
		}
		if resetUser == nil {
			t.Fatal("expected non-nil user on successful reset")
		}
		if resetUser.ID != user.ID {
			t.Fatalf("reset user ID = %v, want %v", resetUser.ID, user.ID)
		}
		if resetUser.CredentialVersion != userBefore.CredentialVersion+1 {
			t.Fatalf("expected returned credential version %d, got %d", userBefore.CredentialVersion+1, resetUser.CredentialVersion)
		}

		// Verify login with old password fails
		_, err = svc.Login(ctx, LoginRequest{Email: "reset@example.com", Password: "OriginalPassword#2026!"})
		if err == nil {
			t.Fatal("expected login with old password to fail, got nil")
		}

		// Verify login with new password succeeds
		updatedUser, err := svc.Login(ctx, LoginRequest{Email: "reset@example.com", Password: newPassword})
		if err != nil {
			t.Fatalf("expected login with new password to succeed, got %v", err)
		}
		if updatedUser == nil {
			t.Fatal("expected user to be returned on login with new password")
		}

		// ASVS L1 Check: ALL reset tokens for this user must be purged
		if _, err := store.PasswordResetTokens().GetByTokenHash(ctx, h2[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("expected reset token to be purged after reset, err = %v", err)
		}

		userAfter, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user after reset: %v", err)
		}
		if userAfter.CredentialVersion != userBefore.CredentialVersion+1 {
			t.Fatalf("expected credential version %d after reset bump, got %d", userBefore.CredentialVersion+1, userAfter.CredentialVersion)
		}

		// Both tok1 (consumed) and tok2 (purged) must now fail on replay
		for _, tok := range []string{tok1, tok2} {
			_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: tok, NewPassword: "AnotherNewPassword#2026!"})
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
				t.Fatalf("expected CodeInvalidToken for token %s, got %v", tok, err)
			}
		}
	})

	t.Run("revokes all active user sessions on password reset (ASVS V3.3.1)", func(t *testing.T) {
		err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset@example.com"})
		tok := lastResetToken
		if err != nil {
			t.Fatalf("reset request failed: %v", err)
		}

		sess1 := db.Session{
			ID:                uuid.New(),
			UserID:            user.ID,
			IDHash:            "session_hash_11111111111111111111111111111111111111111111111111111111",
			SessionType:       db.SessionTypeCookie,
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			CreatedAt:         time.Now().UTC(),
		}
		sess2 := db.Session{
			ID:                uuid.New(),
			UserID:            user.ID,
			IDHash:            "session_hash_22222222222222222222222222222222222222222222222222222222",
			SessionType:       db.SessionTypeBearer,
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			CreatedAt:         time.Now().UTC(),
		}
		if err := store.Sessions().Create(ctx, &sess1); err != nil {
			t.Fatalf("failed to seed sess1: %v", err)
		}
		if err := store.Sessions().Create(ctx, &sess2); err != nil {
			t.Fatalf("failed to seed sess2: %v", err)
		}

		sessionsBefore, err := store.Sessions().ListByUserID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to list sessions before reset: %v", err)
		}
		if len(sessionsBefore) < 2 {
			t.Fatalf("expected at least 2 sessions before reset, got %d", len(sessionsBefore))
		}

		userBefore, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user before reset: %v", err)
		}

		_, err = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: tok, NewPassword: "SuperNewPassword#2026!"})
		if err != nil {
			t.Fatalf("reset password failed: %v", err)
		}

		sessionsAfter, err := store.Sessions().ListByUserID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to list sessions after reset: %v", err)
		}
		if len(sessionsAfter) != 0 {
			t.Fatalf("expected 0 sessions after password reset, got %d", len(sessionsAfter))
		}

		userAfter, err := store.Users().GetByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to query user after reset: %v", err)
		}
		if userAfter.CredentialVersion != userBefore.CredentialVersion+1 {
			t.Fatalf("expected credential version %d after reset bump, got %d", userBefore.CredentialVersion+1, userAfter.CredentialVersion)
		}
	})
}

func TestService_RequestPasswordReset_Concurrency(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	user, err := svc.Signup(ctx, SignupRequest{
		Email:    "concurrent_reset@example.com",
		Password: "SecureAlpha#2026!",
	})
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	const concurrentRequests = 10
	var wg sync.WaitGroup
	wg.Add(concurrentRequests)

	errs := make([]error, concurrentRequests)

	for i := 0; i < concurrentRequests; i++ {
		go func(idx int) {
			defer wg.Done()
			errs[idx] = svc.RequestPasswordReset(ctx, PasswordResetRequest{
				Email: "concurrent_reset@example.com",
			})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed with error: %v", i, err)
		}
	}

	var activeCount int
	var activeRaw string
	for _, tok := range tokens {
		rawBytes, _ := hex.DecodeString(tok)
		h := sha256.Sum256(rawBytes)
		if activeTok, err := store.PasswordResetTokens().GetByTokenHash(ctx, h[:]); err == nil && activeTok.UserID == user.ID {
			activeCount++
			activeRaw = tok
		}
	}
	if activeCount != 1 {
		t.Fatalf("expected exactly 1 active reset token, got %d", activeCount)
	}

	newPassword := "BrandNewConcurrentPassword#2026!"
	if _, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{
		Token:       activeRaw,
		NewPassword: newPassword,
	}); err != nil {
		t.Fatalf("failed to reset password with active token: %v", err)
	}

	for _, tok := range tokens {
		if tok == activeRaw {
			continue
		}
		_, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{
			Token:       tok,
			NewPassword: "AnotherPassword#2026!",
		})
		if !errors.Is(err, autherr.ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for invalidated stale token, got: %v", err)
		}
	}
}

func TestResetPassword_CanonicalLockOrderConcurrent(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("unexpected init error: %v", err)
	}

	ctx := context.Background()
	user, err := svc.Signup(ctx, SignupRequest{
		Email:    "lock_order_test@example.com",
		Password: "ValidPassword#123",
	})
	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}

	err = svc.RequestPasswordReset(ctx, PasswordResetRequest{
		Email: user.Email,
	})
	if err != nil {
		t.Fatalf("initial request reset failed: %v", err)
	}

	mu.Lock()
	var initialToken string
	if len(tokens) > 0 {
		initialToken = tokens[0]
	}
	mu.Unlock()
	if initialToken == "" {
		t.Fatal("expected initial reset token to be captured")
	}

	var wg sync.WaitGroup
	const iterations = 5
	wg.Add(2 * iterations)

	for i := 0; i < iterations; i++ {
		go func() {
			defer wg.Done()
			_ = svc.RequestPasswordReset(ctx, PasswordResetRequest{
				Email: user.Email,
			})
		}()
		go func() {
			defer wg.Done()
			_, _ = svc.ResetPassword(ctx, PasswordResetConfirmRequest{
				Token:       initialToken,
				NewPassword: "BrandNewPassword#2026!",
			})
		}()
	}
	wg.Wait()
}

func TestEmailHooks_NilSafe(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	// Initialized with completely nil dispatcher
	svc, err := NewWithStore(cfg, store, nil)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	// Signup without dispatcher should not panic
	user, err := svc.Signup(ctx, SignupRequest{Email: "nohooks@example.com", Password: "SecurePassword#2026!"})
	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}
	if user == nil {
		t.Fatal("expected user on signup")
	}

	// RequestPasswordReset without dispatcher should not panic
	err = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "nohooks@example.com"})
	if err != nil {
		t.Fatalf("request password reset failed: %v", err)
	}
}

func TestService_Signup_OnSignupFiresOnce(t *testing.T) {
	store := setupTestStore(t)
	svc, err := NewWithStore(testConfig(), store, nil)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	var count atomic.Int64
	dispatcher := hooks.NewDispatcher(hooks.Hooks{
		OnSignup: func(_ context.Context, _ hooks.Event) error {
			count.Add(1)
			return nil
		},
	}, hooks.ModeBlocking, 0, slog.Default())
	svc.(*authService).SetHookDispatcher(dispatcher)
	if _, err := svc.Signup(context.Background(), SignupRequest{
		Email: "single-fire@example.com", Password: "SecurePassword#2026!",
	}); err != nil {
		t.Fatalf("signup failed: %v", err)
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("OnSignup fired %d times; want 1", got)
	}
}

func TestService_Logout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	if err := svc.Logout(ctx, "session-12345"); err != nil {
		t.Fatalf("logout returned non-nil err: %v", err)
	}
}

func TestService_Signup_ExistingUnverifiedIsNoOp(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	hookCh := make(chan string, 10)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			hookCh <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()

	const emailAddr = "noop-unverified@example.com"
	originalPass := "OriginalPass#12345"
	user, err := svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: originalPass})
	if err != nil {
		t.Fatalf("initial signup failed: %v", err)
	}
	var originalToken string
	select {
	case originalToken = <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected verification email hook")
	}
	if user == nil || originalToken == "" {
		t.Fatal("expected user and token on initial signup")
	}

	before, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user before: %v", err)
	}
	session := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            "session_hash_noop_1111111111111111111111111111111111111111111111111111",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, &session); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	link := db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         user.ID,
		ProviderID:     "google",
		ProviderUserID: "noop-unverified-uid",
		Email:          emailAddr,
		Verified:       false,
		CreatedAt:      time.Now().UTC(),
	}
	if err := store.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed oauth link: %v", err)
	}
	originalTokenHash, err := crypto.HashToken(originalToken)
	if err != nil {
		t.Fatalf("hash original token: %v", err)
	}

	attemptedPass := "AttemptedPass#67890"
	gotUser, err := svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: attemptedPass})
	if err != nil {
		t.Fatalf("signup against an existing account returned error: %v", err)
	}
	if gotUser != nil {
		t.Fatalf("expected nil user, got user=%v", gotUser)
	}
	select {
	case tok := <-hookCh:
		t.Fatalf("signup re-sent a verification email with token %q", tok)
	default:
	}

	after, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user after: %v", err)
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("signup rewrote the password hash")
	}
	if match, _ := crypto.VerifyPassword(originalPass, after.PasswordHash); !match {
		t.Fatal("original password stopped working")
	}
	if match, _ := crypto.VerifyPassword(attemptedPass, after.PasswordHash); match {
		t.Fatal("attempted password was bound to the account")
	}
	if after.CredentialVersion != before.CredentialVersion {
		t.Fatalf("credential version changed from %d to %d", before.CredentialVersion, after.CredentialVersion)
	}
	if after.EmailVerified {
		t.Fatal("signup marked the address verified")
	}
	if got := store.CountVerificationTokensByUserID(user.ID); got != 1 {
		t.Fatalf("verification token count = %d; want 1", got)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, originalTokenHash[:]); err != nil {
		t.Fatalf("original verification token no longer present: %v", err)
	}
	if got := store.CountUserSessions(user.ID); got != 1 {
		t.Fatalf("session count = %d; want 1", got)
	}
	if got := len(store.ListOAuthAccounts()); got != 1 {
		t.Fatalf("oauth link count = %d; want 1", got)
	}
}

// Preservation guard: the verified path already returned a silent success before
// this contract and must keep returning one without touching the account.
func TestService_Signup_ExistingVerifiedIsNoOp(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	hookCh := make(chan string, 10)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			hookCh <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()

	const emailAddr = "noop-verified@example.com"
	originalPass := "OriginalPass#12345"
	user, err := svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: originalPass})
	if err != nil || user == nil {
		t.Fatalf("initial signup failed: user=%v err=%v", user, err)
	}
	var token string
	select {
	case token = <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("initial verification email not received")
	}
	if _, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: token}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}

	before, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user before: %v", err)
	}
	if !before.EmailVerified {
		t.Fatal("verification did not mark the account")
	}
	session := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            "session_hash_verified_2222222222222222222222222222222222222222222222222",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, &session); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	tokensBefore := store.CountVerificationTokensByUserID(user.ID)

	attemptedPass := "AttemptedPass#67890"
	gotUser, err := svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: attemptedPass})
	if err != nil {
		t.Fatalf("signup against a verified account returned error: %v", err)
	}
	if gotUser != nil {
		t.Fatalf("expected nil user, got user=%v", gotUser)
	}
	select {
	case tok := <-hookCh:
		t.Fatalf("signup re-sent a verification email with token %q", tok)
	default:
	}

	after, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user after: %v", err)
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("signup rewrote the password hash")
	}
	if match, _ := crypto.VerifyPassword(attemptedPass, after.PasswordHash); match {
		t.Fatal("attempted password was bound to the account")
	}
	if after.CredentialVersion != before.CredentialVersion {
		t.Fatalf("credential version changed from %d to %d", before.CredentialVersion, after.CredentialVersion)
	}
	if !after.EmailVerified {
		t.Fatal("signup cleared the verified flag")
	}
	if got := store.CountVerificationTokensByUserID(user.ID); got != tokensBefore {
		t.Fatalf("verification token count changed from %d to %d", tokensBefore, got)
	}
	if got := store.CountUserSessions(user.ID); got != 1 {
		t.Fatalf("session count = %d; want 1", got)
	}
}

func TestService_Signup_StaleUnverifiedSnapshotNeverWrites(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	hookCh := make(chan string, 10)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			hookCh <- payload.Token
		},
	}

	const emailAddr = "stale-snapshot@example.com"
	const originalPass = "OriginalPass#12345"
	const attemptedPass = "AttemptedPass#67890"
	ctx := context.Background()

	seedSvc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	user, err := seedSvc.Signup(ctx, SignupRequest{Email: emailAddr, Password: originalPass})
	if err != nil || user == nil {
		t.Fatalf("initial signup failed: user=%v err=%v", user, err)
	}
	var originalToken string
	select {
	case originalToken = <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("initial verification email not received")
	}

	before, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user before: %v", err)
	}
	session := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            "session_hash_stale_333333333333333333333333333333333333333333333333333",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, &session); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	link := db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         user.ID,
		ProviderID:     "google",
		ProviderUserID: "stale-snapshot-uid",
		Email:          emailAddr,
		Verified:       false,
		CreatedAt:      time.Now().UTC(),
	}
	if err := store.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed oauth link: %v", err)
	}
	originalTokenHash, err := crypto.HashToken(originalToken)
	if err != nil {
		t.Fatalf("hash original token: %v", err)
	}

	stale := newStaleReadStore(store)
	svc, err := NewWithStore(cfg, stale, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	stale.users.arm()

	var (
		signupUser *db.UserView
		signupErr  error
	)
	signupDone := make(chan struct{})
	go func() {
		defer close(signupDone)
		signupUser, signupErr = svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: attemptedPass})
	}()

	select {
	case <-stale.users.captured:
	case <-time.After(2 * time.Second):
		t.Fatal("signup did not read the account snapshot")
	}
	if err := store.Users().SetEmailVerified(ctx, user.ID, true); err != nil {
		t.Fatalf("concurrent verification: %v", err)
	}
	close(stale.users.release)

	select {
	case <-signupDone:
	case <-time.After(3 * time.Second):
		t.Fatal("signup did not finish after the snapshot was released")
	}

	if signupErr != nil {
		t.Fatalf("signup against an existing account returned error: %v", signupErr)
	}
	if signupUser != nil {
		t.Fatalf("expected nil user, got user=%v", signupUser)
	}
	select {
	case tok := <-hookCh:
		t.Fatalf("signup re-sent a verification email with token %q", tok)
	default:
	}

	after, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user after: %v", err)
	}
	if !after.EmailVerified {
		t.Fatal("concurrent verification was undone")
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("signup rewrote the password hash from a stale snapshot")
	}
	if match, _ := crypto.VerifyPassword(originalPass, after.PasswordHash); !match {
		t.Fatal("original password stopped working")
	}
	if match, _ := crypto.VerifyPassword(attemptedPass, after.PasswordHash); match {
		t.Fatal("attempted password was bound to the account")
	}
	if after.CredentialVersion != before.CredentialVersion {
		t.Fatalf("credential version changed from %d to %d", before.CredentialVersion, after.CredentialVersion)
	}
	if got := store.CountVerificationTokensByUserID(user.ID); got != 1 {
		t.Fatalf("verification token count = %d; want 1", got)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, originalTokenHash[:]); err != nil {
		t.Fatalf("original verification token no longer present: %v", err)
	}
	if got := store.CountUserSessions(user.ID); got != 1 {
		t.Fatalf("session count = %d; want 1", got)
	}
	if got := len(store.ListOAuthAccounts()); got != 1 {
		t.Fatalf("oauth link count = %d; want 1", got)
	}
}

func TestService_Signup_ConcurrentStormOnUnverifiedAccount(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	hookCh := make(chan string, 4*16)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			hookCh <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()

	const emailAddr = "storm@example.com"
	const originalPass = "OriginalPass#12345"
	user, err := svc.Signup(ctx, SignupRequest{Email: emailAddr, Password: originalPass})
	if err != nil || user == nil {
		t.Fatalf("initial signup failed: user=%v err=%v", user, err)
	}
	var originalToken string
	select {
	case originalToken = <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("initial verification email not received")
	}
	before, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user before: %v", err)
	}
	originalTokenHash, err := crypto.HashToken(originalToken)
	if err != nil {
		t.Fatalf("hash original token: %v", err)
	}

	const attempts = 8
	var wg sync.WaitGroup
	wg.Add(attempts)
	for i := 0; i < attempts; i++ {
		go func(idx int) {
			defer wg.Done()
			gotUser, err := svc.Signup(ctx, SignupRequest{
				Email:    emailAddr,
				Password: fmt.Sprintf("StormPass#%05d", idx),
			})
			if err != nil {
				t.Errorf("attempt %d returned error: %v", idx, err)
				return
			}
			if gotUser != nil {
				t.Errorf("attempt %d returned user=%v; want a silent no-op", idx, gotUser)
			}
		}(i)
	}
	wg.Wait()

	after, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user after: %v", err)
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("concurrent signups rewrote the password hash")
	}
	if after.CredentialVersion != before.CredentialVersion {
		t.Fatalf("credential version changed from %d to %d", before.CredentialVersion, after.CredentialVersion)
	}
	if after.EmailVerified {
		t.Fatal("concurrent signups marked the address verified")
	}
	if got := store.CountVerificationTokensByUserID(user.ID); got != 1 {
		t.Fatalf("verification token count = %d; want 1", got)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, originalTokenHash[:]); err != nil {
		t.Fatalf("original verification token was rotated away: %v", err)
	}
	select {
	case tok := <-hookCh:
		t.Fatalf("a concurrent signup re-sent a verification email with token %q", tok)
	default:
	}
}

func TestService_Signup_SilentSuccessWhenAddressClaimedElsewhere(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	dispatched := make(chan string, 4)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			dispatched <- payload.To
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	holder := db.User{ID: uuid.New(), Email: "holder@work.example", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, &holder); err != nil {
		t.Fatalf("seed holder: %v", err)
	}
	// The address is reserved by that account's provider link, so no users row
	// carries it: the signup loser has nothing to converge on.
	const addr = "taken@example.com"
	if err := store.ClaimedEmails().Claim(ctx, addr, holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	user, err := svc.Signup(ctx, SignupRequest{Email: "Taken@Example.com", Password: "SignupPass#2026!"})
	if err != nil {
		t.Fatalf("signup = %v; a lost claim must stay silent", err)
	}
	if user != nil {
		t.Fatalf("signup returned user=%v; want the silent-success shape", user)
	}
	if _, gerr := store.Users().GetByEmail(ctx, addr); !errors.Is(gerr, autherr.ErrNotFound) {
		t.Fatalf("account created for a claimed address, err = %v", gerr)
	}
	select {
	case recipient := <-dispatched:
		t.Fatalf("verification email dispatched to %q for a lost claim", recipient)
	case <-time.After(100 * time.Millisecond):
	}
	claim, cerr := store.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != holder.ID {
		t.Fatalf("claim owner = %v; want the seeded holder %v", claim.OwnerUserID, holder.ID)
	}
}

func TestService_VerifyEmail_FailsWhenAddressClaimedByAnotherAccount(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	tokens := make(chan string, 1)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			tokens <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "verify@example.com"
	user, err := svc.Signup(ctx, SignupRequest{Email: addr, Password: "VerifyPass#2026!"})
	if err != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, err)
	}
	var raw string
	select {
	case raw = <-tokens:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the verification email")
	}

	// The claim moves to another account before verification runs.
	rival := db.User{ID: uuid.New(), Email: "rival@work.example", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, &rival); err != nil {
		t.Fatalf("seed rival: %v", err)
	}
	if err := store.ClaimedEmails().Release(ctx, addr, user.ID); err != nil {
		t.Fatalf("release claim: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, addr, rival.ID, false); err != nil {
		t.Fatalf("re-claim: %v", err)
	}

	if _, verr := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: raw}); !errors.Is(verr, autherr.ErrEmailClaimed) {
		t.Fatalf("VerifyEmail = %v; want ErrEmailClaimed", verr)
	}
	reloaded, rerr := store.Users().GetByID(ctx, user.ID)
	if rerr != nil {
		t.Fatalf("reload account: %v", rerr)
	}
	if reloaded.EmailVerified {
		t.Fatal("verification reported a conflict but the account was marked verified")
	}
	claim, cerr := store.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != rival.ID || claim.Verified {
		t.Fatalf("claim = %+v; the conflicting claim must be left untouched", claim)
	}
}

func TestService_VerifyEmail_PromotesClaimToVerified(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	tokens := make(chan string, 1)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			tokens <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "verify-promote@example.com"
	if _, serr := svc.Signup(ctx, SignupRequest{Email: addr, Password: "VerifyPass#2026!"}); serr != nil {
		t.Fatalf("signup: %v", serr)
	}
	var raw string
	select {
	case raw = <-tokens:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the verification email")
	}
	if _, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: raw}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}

	// Mailbox proof must promote the claim: leaving it unverified would let a
	// provider that attests the same address take over the freshly verified
	// account.
	claim, cerr := store.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if !claim.Verified {
		t.Fatal("a verified mailbox left its claim unverified")
	}
}

func TestService_ResetPassword_PromotesClaimToVerified(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "reset-claim@example.com"
	if _, serr := svc.Signup(ctx, SignupRequest{Email: addr, Password: "SignupPass#2026!"}); serr != nil {
		t.Fatalf("signup: %v", serr)
	}
	if claim, gerr := store.ClaimedEmails().Get(ctx, addr); gerr != nil || claim.Verified {
		t.Fatalf("claim before reset = %+v, %v; want an unverified reservation", claim, gerr)
	}

	err = svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: addr})
	raw := tokens[0]
	if err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if _, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"}); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}

	// A consumed reset token proves the mailbox, so the claim must be verified:
	// an unverified claim would leave the account open to a provider takeover.
	claim, err := store.ClaimedEmails().Get(ctx, addr)
	if err != nil {
		t.Fatalf("load claim: %v", err)
	}
	if !claim.Verified {
		t.Fatal("a reset-proved mailbox left its claim unverified")
	}
}

func TestService_ResetPassword_ReleasesClaimOfPurgedLink(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "purge-owner@example.com"
	const legacyAddr = "purge-legacy@example.com"
	user, serr := svc.Signup(ctx, SignupRequest{Email: addr, Password: "SignupPass#2026!"})
	if serr != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, serr)
	}
	// A pre-#92-era row: the account's unverified link carries an address that is
	// not its own, and the account claims that address.
	link := db.OAuthAccount{ID: uuid.New(), UserID: user.ID, ProviderID: "github",
		ProviderUserID: "sub-legacy-purge", Email: legacyAddr}
	if err := store.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed legacy link: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, legacyAddr, user.ID, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	rerr := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: addr})
	raw := tokens[0]
	if rerr != nil {
		t.Fatalf("RequestPasswordReset: %v", rerr)
	}
	if _, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"}); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}

	// The purge removed the untrusted link and released the address it held, so the
	// address is not permanently blocked.
	links, err := store.OAuthAccounts().GetByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("count links: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("unverified links surviving the purge = %d; want 0", len(links))
	}
	if _, gerr := store.ClaimedEmails().Get(ctx, legacyAddr); !errors.Is(gerr, autherr.ErrNotFound) {
		t.Fatalf("claim for the purged link survived, err = %v", gerr)
	}
	rival := db.User{ID: uuid.New(), Email: "purge-rival@work.example", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, &rival); err != nil {
		t.Fatalf("seed rival: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, legacyAddr, rival.ID, false); err != nil {
		t.Fatalf("re-claim after release: %v", err)
	}
}

// TestService_VerifyEmail_UnclaimableStoredAddressIsClientError covers a legacy
// row whose stored address no longer produces a claim key: verification must fail
// with the validation code, not a database 500.
func TestService_VerifyEmail_UnclaimableStoredAddressIsClientError(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	tokens := make(chan string, 1)
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			tokens <- payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "legacy-verify@example.com"
	user, serr := svc.Signup(ctx, SignupRequest{Email: addr, Password: "VerifyPass#2026!"})
	if serr != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, serr)
	}
	var raw string
	select {
	case raw = <-tokens:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the verification email")
	}
	// The row predates the current key rule: its stored address is not an address.
	u, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	u.Email = "not-an-address"
	if err := store.Users().Update(ctx, u); err != nil {
		t.Fatalf("corrupt stored address: %v", err)
	}

	_, verr := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: raw})
	if !errors.Is(verr, autherr.ErrInvalidEmail) {
		t.Fatalf("VerifyEmail = %v; want ErrInvalidEmail", verr)
	}
	var appErr *autherr.Error
	if !errors.As(verr, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
		t.Fatalf("VerifyEmail code = %v; want %v (a 4xx, not a database 500)", verr, autherr.CodeInvalidEmail)
	}
}

// TestService_ResetPassword_UnclaimableStoredAddressIsClientError is the reset
// twin: the claim promotion runs inside the reset transaction, so its validation
// failure must surface as a 4xx rather than being wrapped as a database error.
func TestService_ResetPassword_UnclaimableStoredAddressIsClientError(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "legacy-reset@example.com"
	user, serr := svc.Signup(ctx, SignupRequest{Email: addr, Password: "SignupPass#2026!"})
	if serr != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, serr)
	}
	rerr := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: addr})
	raw := tokens[0]
	if rerr != nil {
		t.Fatalf("RequestPasswordReset: %v", rerr)
	}
	u, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	u.Email = "not-an-address"
	if err := store.Users().Update(ctx, u); err != nil {
		t.Fatalf("corrupt stored address: %v", err)
	}

	_, rerr = svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"})
	if !errors.Is(rerr, autherr.ErrInvalidEmail) {
		t.Fatalf("ResetPassword = %v; want ErrInvalidEmail", rerr)
	}
	var appErr *autherr.Error
	if !errors.As(rerr, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
		t.Fatalf("ResetPassword code = %v; want %v (a 4xx, not a database 500)", rerr, autherr.CodeInvalidEmail)
	}
}

// authOverlongFoldedAddress is 255 bytes raw and 256 after case folding.
func authOverlongFoldedAddress() string {
	const domain = "@example.com"
	return strings.Repeat("a", 255-len(domain)-len("Ⱥ")) + "Ⱥ" + domain
}

// TestService_LegacyFoldedAddressStillAuthenticates pins the scope of the
// folded-length rule: it guards claim creation, never authentication. An account
// stored with an address that no longer fits a new claim key must still log in,
// refresh its session, and request a password reset.
func TestService_LegacyFoldedAddressStillAuthenticates(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	var mu sync.Mutex
	var tokens []string
	dispatcher := &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			mu.Lock()
			tokens = append(tokens, p.Token)
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const password = "LegacyPass#2026!"
	user, serr := svc.Signup(ctx, SignupRequest{Email: "legacy-login@example.com", Password: password})
	if serr != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, serr)
	}
	long := authOverlongFoldedAddress()
	u, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	u.Email = long
	u.EmailVerified = true
	if err := store.Users().Update(ctx, u); err != nil {
		t.Fatalf("store legacy address: %v", err)
	}

	if _, lerr := svc.Login(ctx, LoginRequest{Email: long, Password: password}); lerr != nil {
		t.Fatalf("legacy account cannot log in: %v", lerr)
	}
	if rerr := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: long}); rerr != nil {
		t.Fatalf("legacy account cannot request a password reset: %v", rerr)
	}

	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}
	_, raw, cerr := sessSvc.CreateSession(ctx, user.ID, user.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if cerr != nil {
		t.Fatalf("create session: %v", cerr)
	}
	if _, _, rerr := sessSvc.RotateSession(ctx, raw, "127.0.0.1", "ua"); rerr != nil {
		t.Fatalf("legacy account cannot refresh its session: %v", rerr)
	}
}

// loginBenchSink defeats dead-code elimination in login benchmarks.
var loginBenchSink *db.UserView

// Missing-user login executes a full dummy Argon2id verification; compare
// against BenchmarkLoginExistingUser with benchstat to confirm timing parity.
func BenchmarkLoginMissingUser(b *testing.B) {
	b.ReportAllocs()
	store := setupTestStore(b)
	svc, err := NewWithStore(testConfig(), store, nil)
	if err != nil {
		b.Fatalf("failed to create service: %v", err)
	}
	req := LoginRequest{Email: "ghost@example.com", Password: "SecretPassword#2026!"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u, _ := svc.Login(context.Background(), req)
		loginBenchSink = u
	}
}

func BenchmarkLoginExistingUser(b *testing.B) {
	b.ReportAllocs()
	store := setupTestStore(b)
	svc, err := NewWithStore(testConfig(), store, nil)
	if err != nil {
		b.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()
	if _, err := svc.Signup(ctx, SignupRequest{Email: "bench@example.com", Password: "SecretPassword#2026!"}); err != nil {
		b.Fatalf("failed to create bench user: %v", err)
	}
	req := LoginRequest{Email: "bench@example.com", Password: "SecretPassword#2026!"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u, _ := svc.Login(ctx, req)
		loginBenchSink = u
	}
}

func TestService_DispatchEmails_DetachesCanceledAndNilContext(t *testing.T) {
	store := setupTestStore(t)
	verifErrCh := make(chan error, 2)
	resetErrCh := make(chan error, 2)

	dispatcher := email.NewAsyncDispatcher(email.DispatcherConfig{
		DisableAsyncEmailDispatch: true,
		SendVerificationEmail: func(ctx context.Context, p email.VerificationEmailPayload) error {
			verifErrCh <- ctx.Err()
			return nil
		},
		SendPasswordResetEmail: func(ctx context.Context, p email.PasswordResetEmailPayload) error {
			resetErrCh <- ctx.Err()
			return nil
		},
	}, nil)

	svc, err := NewWithStore(testConfig(), store, dispatcher)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	as := svc.(*authService)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := as.dispatchVerificationEmail(canceledCtx, email.VerificationEmailPayload{To: "v@example.com", Token: "t1"}); err != nil {
		t.Fatalf("detached verification dispatch failed: %v", err)
	}
	if err := as.dispatchVerificationEmail(nil, email.VerificationEmailPayload{To: "v@example.com", Token: "t2"}); err != nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatalf("detached verification dispatch with nil context failed: %v", err)
	}
	if err := as.dispatchPasswordResetEmail(canceledCtx, email.PasswordResetEmailPayload{To: "r@example.com", Token: "t3"}); err != nil {
		t.Fatalf("detached password-reset dispatch failed: %v", err)
	}
	if err := as.dispatchPasswordResetEmail(nil, email.PasswordResetEmailPayload{To: "r@example.com", Token: "t4"}); err != nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatalf("detached password-reset dispatch with nil context failed: %v", err)
	}

	for i := 0; i < 2; i++ {
		select {
		case gotErr := <-verifErrCh:
			if gotErr != nil {
				t.Fatalf("expected detached verification ctx, got Err=%v", gotErr)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for verification email dispatch")
		}
		select {
		case gotErr := <-resetErrCh:
			if gotErr != nil {
				t.Fatalf("expected detached reset ctx, got Err=%v", gotErr)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for password reset email dispatch")
		}
	}
}

func TestService_SecretFreeReturnSurface(t *testing.T) {
	vt := reflect.TypeOf(db.UserView{})
	for i := 0; i < vt.NumField(); i++ {
		name := strings.ToLower(vt.Field(i).Name)
		if strings.Contains(name, "password") || strings.Contains(name, "hash") || strings.Contains(name, "token") {
			t.Fatalf("db.UserView must not expose secret field %q", vt.Field(i).Name)
		}
	}

	store := setupTestStore(t)
	cfg := testConfig()
	var verifToken string
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, payload email.VerificationEmailPayload) {
			verifToken = payload.Token
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	view, err := svc.Signup(ctx, SignupRequest{
		Email:    "secretfree@example.com",
		Password: "SecureAlpha#2026!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}
	if verifToken == "" {
		t.Fatal("expected verification token via dispatcher")
	}

	rawUser, err := store.Users().GetByEmail(ctx, "secretfree@example.com")
	if err != nil {
		t.Fatalf("GetByEmail failed: %v", err)
	}
	formatted := fmt.Sprintf("%+v", view)
	if strings.Contains(formatted, rawUser.PasswordHash) {
		t.Fatal("UserView formatted output contains PasswordHash")
	}
	if strings.Contains(formatted, verifToken) {
		t.Fatal("UserView formatted output contains raw verification token")
	}
}

func TestSignupTimingEqualized(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc, err := NewWithStore(cfg, store, &fakeEmailDispatcher{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()

	startNew := time.Now()
	view, err := svc.Signup(ctx, SignupRequest{
		Email:    "timing-test@example.com",
		Password: "SecureAlpha#2026!",
	})
	newDur := time.Since(startNew)
	if err != nil || view == nil {
		t.Fatalf("new signup failed: view=%v err=%v", view, err)
	}

	startExisting := time.Now()
	view2, err := svc.Signup(ctx, SignupRequest{
		Email:    "timing-test@example.com",
		Password: "SecureAlpha#2026!",
	})
	existingDur := time.Since(startExisting)
	if err != nil || view2 != nil {
		t.Fatalf("existing signup = (%v, %v), want (nil, nil)", view2, err)
	}

	if newDur < timing.Floor || existingDur < timing.Floor {
		t.Fatalf("expected both paths >= %v, got new=%v existing=%v", timing.Floor, newDur, existingDur)
	}
}

func TestSignupWaitRespectsContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	timing.WaitRemaining(ctx, start, 5*time.Second)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("WaitRemaining ignored cancelled context, elapsed=%v", elapsed)
	}
}

func TestService_EmailDispatchFailureStaysSilent(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	dispatcher := &fakeEmailDispatcher{}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("signup hides verification dispatch failure", func(t *testing.T) {
		dispatcher.verificationErr = autherr.New(autherr.CodeEmailDispatchFailed, "queue overflow", nil)
		defer func() { dispatcher.verificationErr = nil }()
		view, err := svc.Signup(ctx, SignupRequest{Email: "dispatch-fail@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup dispatch failure surfaced: %v", err)
		}
		if view == nil {
			t.Fatal("expected generic signup success on dispatch failure, got nil view")
		}
		if _, err := store.Users().GetByEmail(ctx, "dispatch-fail@example.com"); err != nil {
			t.Fatalf("account not created on dispatch failure: %v", err)
		}
		// The already-registered case is also generic success (nil error).
		if _, err := svc.Signup(ctx, SignupRequest{Email: "dispatch-fail@example.com", Password: "SecurePassword#2026!"}); err != nil {
			t.Fatalf("duplicate signup errored: %v", err)
		}
	})

	t.Run("request password reset hides dispatch failure", func(t *testing.T) {
		if _, err := svc.Signup(ctx, SignupRequest{Email: "reset-dispatch@example.com", Password: "SecurePassword#2026!"}); err != nil {
			t.Fatalf("seed signup failed: %v", err)
		}
		dispatcher.passwordResetErr = autherr.New(autherr.CodeEmailDispatchTimeout, "saturated", nil)
		defer func() { dispatcher.passwordResetErr = nil }()
		if err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset-dispatch@example.com"}); err != nil {
			t.Fatalf("reset dispatch failure surfaced: %v", err)
		}
		if err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "reset-unknown@example.com"}); err != nil {
			t.Fatalf("reset for unknown address errored: %v", err)
		}
	})
}

func TestService_ResendVerification(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	mu := sync.Mutex{}
	sent := map[string]string{}
	dispatcher := &fakeEmailDispatcher{
		onVerification: func(_ context.Context, p email.VerificationEmailPayload) {
			mu.Lock()
			sent[p.To] = p.Token
			mu.Unlock()
		},
	}
	svc, err := NewWithStore(cfg, store, dispatcher)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()
	mailFor := func(addr string) (string, bool) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		tok, ok := sent[addr]
		return tok, ok
	}

	const unverifiedAddr = "resend-unverified@example.com"
	if _, err := svc.Signup(ctx, SignupRequest{Email: unverifiedAddr, Password: "SecurePassword#2026!"}); err != nil {
		t.Fatalf("seed signup failed: %v", err)
	}
	originalToken, ok := mailFor(unverifiedAddr)
	if !ok {
		t.Fatal("seed signup dispatched no verification email")
	}
	originalHash, err := crypto.HashToken(originalToken)
	if err != nil {
		t.Fatalf("hash original token: %v", err)
	}
	unverifiedUser, err := store.Users().GetByEmail(ctx, unverifiedAddr)
	if err != nil {
		t.Fatalf("load unverified user: %v", err)
	}

	const verifiedAddr = "resend-verified@example.com"
	if _, err := svc.Signup(ctx, SignupRequest{Email: verifiedAddr, Password: "SecurePassword#2026!"}); err != nil {
		t.Fatalf("seed verified signup failed: %v", err)
	}
	verifiedToken, ok := mailFor(verifiedAddr)
	if !ok {
		t.Fatal("verified seed signup dispatched no verification email")
	}
	if _, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: verifiedToken}); err != nil {
		t.Fatalf("seed verify failed: %v", err)
	}
	verifiedUser, err := store.Users().GetByEmail(ctx, verifiedAddr)
	if err != nil {
		t.Fatalf("load verified user: %v", err)
	}

	t.Run("unverified rotates token and re-sends", func(t *testing.T) {
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: unverifiedAddr}); err != nil {
			t.Fatalf("resend failed: %v", err)
		}
		if got := store.CountVerificationTokensByUserID(unverifiedUser.ID); got != 1 {
			t.Fatalf("token count = %d; want 1", got)
		}
		if _, err := store.VerificationTokens().GetByTokenHash(ctx, originalHash[:]); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("original token still live: %v", err)
		}
		rotated, ok := mailFor(unverifiedAddr)
		if !ok || rotated == originalToken {
			t.Fatal("expected a fresh verification email with a rotated token")
		}
	})

	t.Run("unknown address is silent with zero writes", func(t *testing.T) {
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: "resend-unknown@example.com"}); err != nil {
			t.Fatalf("resend unknown failed: %v", err)
		}
		if _, ok := mailFor("resend-unknown@example.com"); ok {
			t.Fatal("resend dispatched mail for unknown address")
		}
	})

	t.Run("verified address is silent with zero writes", func(t *testing.T) {
		mu.Lock()
		delete(sent, verifiedAddr)
		mu.Unlock()
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: verifiedAddr}); err != nil {
			t.Fatalf("resend verified failed: %v", err)
		}
		if _, ok := mailFor(verifiedAddr); ok {
			t.Fatal("resend dispatched mail for verified address")
		}
		if got := store.CountVerificationTokensByUserID(verifiedUser.ID); got != 0 {
			t.Fatalf("token count = %d; want 0", got)
		}
		user, err := store.Users().GetByEmail(ctx, verifiedAddr)
		if err != nil {
			t.Fatalf("load verified user: %v", err)
		}
		if !user.EmailVerified {
			t.Fatal("resend cleared the verified flag")
		}
	})

	t.Run("dispatch-failed signup recovers via resend", func(t *testing.T) {
		const addr = "resend-after-dispatch-fail@example.com"
		dispatcher.verificationErr = autherr.New(autherr.CodeEmailDispatchFailed, "queue overflow", nil)
		if _, err := svc.Signup(ctx, SignupRequest{Email: addr, Password: "SecurePassword#2026!"}); err != nil {
			t.Fatalf("signup dispatch failure surfaced: %v", err)
		}
		dispatcher.verificationErr = nil
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: addr}); err != nil {
			t.Fatalf("resend after dispatch failure failed: %v", err)
		}
		tok, ok := mailFor(addr)
		if !ok {
			t.Fatal("resend dispatched no verification email")
		}
		user, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: tok})
		if err != nil {
			t.Fatalf("rotated token does not verify: %v", err)
		}
		if !user.EmailVerified {
			t.Fatal("account not verified after consuming rotated token")
		}
	})

	t.Run("dispatch failure is silent success", func(t *testing.T) {
		dispatcher.verificationErr = autherr.New(autherr.CodeEmailDispatchFailed, "queue overflow", nil)
		defer func() { dispatcher.verificationErr = nil }()
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: unverifiedAddr}); err != nil {
			t.Fatalf("resend dispatch failure surfaced: %v", err)
		}
		// Same generic success as the unknown-address case above.
		if err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: "resend-unknown@example.com"}); err != nil {
			t.Fatalf("resend for unknown address errored: %v", err)
		}
	})

	t.Run("invalid email", func(t *testing.T) {
		err := svc.ResendVerification(ctx, ResendVerificationRequest{Email: "not-an-email"})
		if err == nil {
			t.Fatal("expected error for invalid email, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("expected CodeInvalidEmail, got %v", err)
		}
	})
}

func seedMagicToken(t *testing.T, store db.Store, userID uuid.UUID, addr string) []byte {
	t.Helper()
	_, hash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	now := time.Now().UTC()
	if err := store.MagicLinkTokens().Create(context.Background(), &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    userID,
		Email:     addr,
		TokenHash: hash[:],
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed magic token: %v", err)
	}
	return hash[:]
}

func TestService_ResetPasswordSweepsMagicTokens(t *testing.T) {
	t.Parallel()
	store := setupTestStore(t)
	var resetToken string
	svc, err := NewWithStore(testConfig(), store, &fakeEmailDispatcher{
		onPasswordReset: func(_ context.Context, p email.PasswordResetEmailPayload) {
			resetToken = p.Token
		},
	})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()
	user, err := svc.Signup(ctx, SignupRequest{Email: "sweep-reset@example.com", Password: "OriginalPassword#2026!"})
	if err != nil {
		t.Fatalf("Signup: %v", err)
	}
	hash := seedMagicToken(t, store, user.ID, "sweep-reset@example.com")

	if err := svc.RequestPasswordReset(ctx, PasswordResetRequest{Email: "sweep-reset@example.com"}); err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if _, err := svc.ResetPassword(ctx, PasswordResetConfirmRequest{Token: resetToken, NewPassword: "BrandNewPassword#2026!"}); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, hash, time.Now().UTC()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("magic token survived reset: %v", err)
	}
}

func TestService_VerifyEmailSweepsMagicTokens(t *testing.T) {
	t.Parallel()
	store := setupTestStore(t)
	var verifToken string
	svc, err := NewWithStore(testConfig(), store, &fakeEmailDispatcher{
		onVerification: func(_ context.Context, p email.VerificationEmailPayload) {
			verifToken = p.Token
		},
	})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()
	user, err := svc.Signup(ctx, SignupRequest{Email: "sweep-verify@example.com", Password: "OriginalPassword#2026!"})
	if err != nil {
		t.Fatalf("Signup: %v", err)
	}
	hash := seedMagicToken(t, store, user.ID, "sweep-verify@example.com")

	if _, err := svc.VerifyEmail(ctx, VerifyEmailRequest{Token: verifToken}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, hash, time.Now().UTC()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("magic token survived verification: %v", err)
	}
}
