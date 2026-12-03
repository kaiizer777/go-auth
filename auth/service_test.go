package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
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
	cfg.VerificationTokenExpiry = 30 * time.Minute
	cfg.PasswordResetTokenExpiry = 30 * time.Minute
	return cfg
}

func TestNewService(t *testing.T) {
	store := setupTestStore(t)

	t.Run("invalid config", func(t *testing.T) {
		cfg := testConfig()
		cfg.BaseURL = ""
		_, err := NewWithStore(cfg, store, email.Hooks{})
		if err == nil {
			t.Fatal("expected error with missing BaseURL, got nil")
		}
	})

	t.Run("nil store", func(t *testing.T) {
		cfg := testConfig()
		_, err := NewWithStore(cfg, nil, email.Hooks{})
		if err == nil {
			t.Fatal("expected error with nil store, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("expected CodeDatabaseError, got %v", err)
		}
	})

	t.Run("valid initialization", func(t *testing.T) {
		cfg := testConfig()
		svc, err := NewWithStore(cfg, store, email.Hooks{})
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

	hooks := email.Hooks{
		SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("invalid email", func(t *testing.T) {
		_, _, err := svc.Signup(ctx, db.SignupRequest{Email: "invalid-email", Password: "SecureAlpha#2026!"})
		if err == nil {
			t.Fatal("expected error for invalid email, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
			t.Fatalf("expected CodeInvalidEmail, got %v", err)
		}
	})

	t.Run("weak password too short", func(t *testing.T) {
		_, _, err := svc.Signup(ctx, db.SignupRequest{Email: "user@example.com", Password: "short"})
		if err == nil {
			t.Fatal("expected error for short password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooShort {
			t.Fatalf("expected CodePasswordTooShort, got %v", err)
		}
	})

	t.Run("common password blocklist", func(t *testing.T) {
		_, _, err := svc.Signup(ctx, db.SignupRequest{Email: "user@example.com", Password: "password"})
		if err == nil {
			t.Fatal("expected error for common password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooCommon {
			t.Fatalf("expected CodePasswordTooCommon, got %v", err)
		}
	})

	t.Run("successful signup", func(t *testing.T) {
		user, token, err := svc.Signup(ctx, db.SignupRequest{Email: "User@Example.com", Password: "SecureAlpha#2026!"})
		if err != nil {
			t.Fatalf("unexpected error on signup: %v", err)
		}
		if user == nil {
			t.Fatal("expected user to be returned, got nil")
		}
		if len(token) != 64 {
			t.Fatalf("expected 64-char token, got len %d: %q", len(token), token)
		}
		if user.EmailVerified {
			t.Fatal("expected EmailVerified to be false initially")
		}

		select {
		case data := <-hookCh:
			if data.recipient != "User@Example.com" || data.token != token {
				t.Fatalf("hook received wrong args: recipient=%s, token=%s", data.recipient, data.token)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for verification email hook")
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
		user, token, err := svc.Signup(ctx, db.SignupRequest{Email: "user@example.com", Password: "SecureAlpha#2026!"})
		if err != nil {
			t.Fatalf("unexpected error on duplicate signup: %v", err)
		}
		if user != nil || token != "" {
			t.Fatalf("expected nil user and empty token for duplicate email, got user=%v, token=%s", user, token)
		}

		if _, err := store.Users().GetByEmail(ctx, "user@example.com"); err != nil {
			t.Fatalf("expected user row to exist, got %v", err)
		}
	})

	t.Run("duplicate email race condition during insertion returns silent success", func(t *testing.T) {
		raceEmail := "race_user@example.com"
		var wg sync.WaitGroup
		type signupResult struct {
			user  *db.User
			token string
			err   error
		}
		results := make([]signupResult, 2)

		wg.Add(2)
		for i := 0; i < 2; i++ {
			go func(idx int) {
				defer wg.Done()
				u, tok, err := svc.Signup(ctx, db.SignupRequest{
					Email:    raceEmail,
					Password: "SecureAlpha#2026!",
				})
				results[idx] = signupResult{user: u, token: tok, err: err}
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
				if res.token == "" {
					t.Fatalf("expected non-empty token for created user")
				}
			} else if res.token != "" {
				t.Fatalf("expected empty token for silent success duplicate")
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	_, _, err = svc.Signup(ctx, db.SignupRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
	if err != nil {
		t.Fatalf("failed to create test user: %v", err)
	}

	t.Run("non-existent user anti-enumeration", func(t *testing.T) {
		user, err := svc.Login(ctx, db.LoginRequest{Email: "unknown@example.com", Password: "SecretPassword#2026!"})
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
		user, err := svc.Login(ctx, db.LoginRequest{Email: "login@example.com", Password: "WrongPassword#2026!"})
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

	t.Run("successful login with unverified email allowed when requireEmailVerification is false", func(t *testing.T) {
		user, err := svc.Login(ctx, db.LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
		if err != nil {
			t.Fatalf("unexpected login error: %v", err)
		}
		if user == nil || user.Email != "login@example.com" {
			t.Fatalf("expected user login@example.com, got %v", user)
		}
	})

	t.Run("unverified email blocked when requireEmailVerification is true", func(t *testing.T) {
		cfgRequired := cfg
		cfgRequired.RequireEmailVerification = true
		svcRequired, err := NewWithStore(cfgRequired, store, email.Hooks{})
		if err != nil {
			t.Fatalf("failed to create service: %v", err)
		}

		user, err := svcRequired.Login(ctx, db.LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
		if err == nil {
			t.Fatal("expected error for unverified account, got nil")
		}
		if user != nil {
			t.Fatalf("expected nil user, got %v", user)
		}
		if !errors.Is(err, autherr.ErrEmailNotVerified) {
			t.Fatalf("expected ErrEmailNotVerified sentinel, got: %v", err)
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeEmailNotVerified {
			t.Fatalf("expected CodeEmailNotVerified, got %v", err)
		}

		// Mark verified in DB and retry
		loginUser, err := store.Users().GetByEmail(ctx, "login@example.com")
		if err != nil {
			t.Fatalf("failed to find user: %v", err)
		}
		if err := store.Users().SetEmailVerified(ctx, loginUser.ID, true); err != nil {
			t.Fatalf("failed to update user: %v", err)
		}

		user, err = svcRequired.Login(ctx, db.LoginRequest{Email: "login@example.com", Password: "SecretPassword#2026!"})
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	t.Run("invalid token format", func(t *testing.T) {
		_, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: "tooshort"})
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
		_, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: unknownToken})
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
		user, rawToken, err := svc.Signup(ctx, db.SignupRequest{Email: "expired@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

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

		_, err = svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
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
		_, err = svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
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
		user, rawToken, err := svc.Signup(ctx, db.SignupRequest{Email: "verify@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

		verified, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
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
		_, err = svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
		if err == nil {
			t.Fatal("expected replay to fail, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken on replay, got %v", err)
		}
	})

	t.Run("verifying email revokes sessions, increments credential version, and purges unverified links", func(t *testing.T) {
		user, rawToken, err := svc.Signup(ctx, db.SignupRequest{Email: "revoke-on-verify@example.com", Password: "SecurePassword#2026!"})
		if err != nil {
			t.Fatalf("signup failed: %v", err)
		}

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

		verified, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: rawToken})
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

	hooks := email.Hooks{
		SendPasswordResetEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	user, _, err := svc.Signup(ctx, db.SignupRequest{Email: "reset@example.com", Password: "OriginalPassword#2026!"})
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	t.Run("non-existent user reset request returns silent success anti-enumeration", func(t *testing.T) {
		token, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "unknown@example.com"})
		if err != nil {
			t.Fatalf("unexpected error on unknown email reset request: %v", err)
		}
		if token != "" {
			t.Fatalf("expected empty token for unknown email, got %q", token)
		}
	})

	var lastToken string
	t.Run("existing user reset request dispatches hook and saves token", func(t *testing.T) {
		token, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "reset@example.com"})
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
		_, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: lastToken, NewPassword: "short"})
		if err == nil {
			t.Fatal("expected error for short password, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooShort {
			t.Fatalf("expected CodePasswordTooShort, got %v", err)
		}

		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: lastToken, NewPassword: "password"})
		if err == nil {
			t.Fatal("expected error for common password, got nil")
		}
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodePasswordTooCommon {
			t.Fatalf("expected CodePasswordTooCommon, got %v", err)
		}
	})

	t.Run("reset password expired token deleted and returns CodeTokenExpired", func(t *testing.T) {
		token, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "reset@example.com"})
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

		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: token, NewPassword: "BrandNewPassword#2026!"})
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
		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: token, NewPassword: "BrandNewPassword#2026!"})
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
			t.Fatalf("expected CodeInvalidToken on replay, got %v", err)
		}
	})

	t.Run("successful password reset and ASVS L1 purging of all user tokens", func(t *testing.T) {
		// Generate two valid tokens for the same user
		tok1, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "reset@example.com"})
		if err != nil {
			t.Fatalf("reset request 1 failed: %v", err)
		}
		tok2, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "reset@example.com"})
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
		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: tok1, NewPassword: newPassword})
		if err == nil {
			t.Fatal("expected stale tok1 reset to fail, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for stale reset token, got: %v", err)
		}

		// Reset password using active tok2
		resetUser, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: tok2, NewPassword: newPassword})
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
		_, err = svc.Login(ctx, db.LoginRequest{Email: "reset@example.com", Password: "OriginalPassword#2026!"})
		if err == nil {
			t.Fatal("expected login with old password to fail, got nil")
		}

		// Verify login with new password succeeds
		updatedUser, err := svc.Login(ctx, db.LoginRequest{Email: "reset@example.com", Password: newPassword})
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
			_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: tok, NewPassword: "AnotherNewPassword#2026!"})
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidToken {
				t.Fatalf("expected CodeInvalidToken for token %s, got %v", tok, err)
			}
		}
	})

	t.Run("revokes all active user sessions on password reset (ASVS V3.3.1)", func(t *testing.T) {
		tok, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "reset@example.com"})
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

		_, err = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: tok, NewPassword: "SuperNewPassword#2026!"})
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

	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	user, _, err := svc.Signup(ctx, db.SignupRequest{
		Email:    "concurrent_reset@example.com",
		Password: "SecureAlpha#2026!",
	})
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	const concurrentRequests = 10
	var wg sync.WaitGroup
	wg.Add(concurrentRequests)

	tokens := make([]string, concurrentRequests)
	errs := make([]error, concurrentRequests)

	for i := 0; i < concurrentRequests; i++ {
		go func(idx int) {
			defer wg.Done()
			tok, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
				Email: "concurrent_reset@example.com",
			})
			tokens[idx] = tok
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed with error: %v", i, err)
		}
		if len(tokens[i]) != 64 {
			t.Fatalf("goroutine %d returned invalid token len %d: %q", i, len(tokens[i]), tokens[i])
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
	if _, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
		Token:       activeRaw,
		NewPassword: newPassword,
	}); err != nil {
		t.Fatalf("failed to reset password with active token: %v", err)
	}

	for _, tok := range tokens {
		if tok == activeRaw {
			continue
		}
		_, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("unexpected init error: %v", err)
	}

	ctx := context.Background()
	user, _, err := svc.Signup(ctx, db.SignupRequest{
		Email:    "lock_order_test@example.com",
		Password: "ValidPassword#123",
	})
	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}

	initialToken, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
		Email: user.Email,
	})
	if err != nil {
		t.Fatalf("initial request reset failed: %v", err)
	}

	var wg sync.WaitGroup
	const iterations = 5
	wg.Add(2 * iterations)

	for i := 0; i < iterations; i++ {
		go func() {
			defer wg.Done()
			_, _ = svc.RequestPasswordReset(ctx, db.PasswordResetRequest{
				Email: user.Email,
			})
		}()
		go func() {
			defer wg.Done()
			_, _ = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{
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

	// Initialized with completely nil hooks
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	// Signup without hooks should not panic
	user, token, err := svc.Signup(ctx, db.SignupRequest{Email: "nohooks@example.com", Password: "SecurePassword#2026!"})
	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}
	if user == nil || token == "" {
		t.Fatal("expected user and token on signup")
	}

	// RequestPasswordReset without hooks should not panic
	resetToken, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: "nohooks@example.com"})
	if err != nil {
		t.Fatalf("request password reset failed: %v", err)
	}
	if resetToken == "" {
		t.Fatal("expected reset token")
	}
}

func TestService_Logout(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()
	if err := svc.Logout(ctx, "session-12345"); err != nil {
		t.Fatalf("logout returned non-nil err: %v", err)
	}
}

func TestDispatchVerificationEmail_SaturatedSemaphoreRetries(t *testing.T) {
	cfg := testConfig()
	called := make(chan string, 1)
	svc := &authService{
		cfg: cfg,
		hooks: email.Hooks{
			SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
				called <- recipient
				return nil
			},
		},
		emailSem: make(chan struct{}, 1),
	}
	svc.emailSem <- struct{}{}

	svc.dispatchVerificationEmail(context.Background(), "retry@example.com", "tok")

	time.AfterFunc(100*time.Millisecond, func() { <-svc.emailSem })

	select {
	case got := <-called:
		if got != "retry@example.com" {
			t.Fatalf("hook got recipient %q, want retry@example.com", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hook not called after semaphore capacity returned")
	}
}

func TestTryAcquireEmailSlot(t *testing.T) {
	t.Run("nil semaphore returns false", func(t *testing.T) {
		svc := &authService{}
		if svc.tryAcquireEmailSlot("user@example.com") {
			t.Fatal("expected false for nil semaphore, got true")
		}
	})

	t.Run("available slot acquires and returns true", func(t *testing.T) {
		svc := &authService{
			emailSem: make(chan struct{}, 1),
		}
		if !svc.tryAcquireEmailSlot("user@example.com") {
			t.Fatal("expected true when slot is available, got false")
		}
		if len(svc.emailSem) != 1 {
			t.Fatalf("expected 1 item in emailSem, got %d", len(svc.emailSem))
		}
	})

	t.Run("saturated semaphore returns false", func(t *testing.T) {
		svc := &authService{
			emailSem: make(chan struct{}, 1),
		}
		svc.emailSem <- struct{}{}
		if svc.tryAcquireEmailSlot("user@example.com") {
			t.Fatal("expected false when semaphore is saturated, got true")
		}
	})
}

func TestEmailHookTimeout(t *testing.T) {
	t.Run("default timeout when unset or zero", func(t *testing.T) {
		svc := &authService{
			cfg: config.Config{},
		}
		if got := svc.emailHookTimeout(); got != 10*time.Second {
			t.Fatalf("expected 10s default timeout, got %v", got)
		}
	})

	t.Run("default timeout when negative", func(t *testing.T) {
		svc := &authService{
			cfg: config.Config{
				EmailDispatchTimeout: -5 * time.Second,
			},
		}
		if got := svc.emailHookTimeout(); got != 10*time.Second {
			t.Fatalf("expected 10s default timeout for negative value, got %v", got)
		}
	})

	t.Run("custom positive timeout", func(t *testing.T) {
		svc := &authService{
			cfg: config.Config{
				EmailDispatchTimeout: 3 * time.Second,
			},
		}
		if got := svc.emailHookTimeout(); got != 3*time.Second {
			t.Fatalf("expected 3s timeout, got %v", got)
		}
	})
}

func TestDispatchEmailAsync_ExecutionBranches(t *testing.T) {
	t.Run("nil emailSem directly spawns goroutine and executes hook", func(t *testing.T) {
		done := make(chan struct{})
		svc := &authService{
			cfg:      config.Config{EmailDispatchTimeout: time.Second},
			emailSem: nil,
		}
		svc.dispatchEmailAsync(context.Background(), "nilsem@example.com", "tok1", "test", func(ctx context.Context, recipient, token string) error {
			if recipient != "nilsem@example.com" || token != "tok1" {
				t.Errorf("unexpected args: recipient=%s, token=%s", recipient, token)
			}
			close(done)
			return nil
		})

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("hook was not executed when emailSem is nil")
		}
	})

	t.Run("context detachment preserves hook execution with canceled parent ctx", func(t *testing.T) {
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan struct{})
		svc := &authService{
			cfg:      config.Config{EmailDispatchTimeout: time.Second},
			emailSem: make(chan struct{}, 1),
		}

		svc.dispatchEmailAsync(canceledCtx, "detached@example.com", "tok2", "test", func(ctx context.Context, recipient, token string) error {
			if err := ctx.Err(); err != nil {
				t.Errorf("expected detached context without cancel error, got: %v", err)
			}
			close(done)
			return nil
		})

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("hook was not executed")
		}
	})

	t.Run("nil parent context executes cleanly", func(t *testing.T) {
		done := make(chan struct{})
		svc := &authService{
			cfg:      config.Config{EmailDispatchTimeout: time.Second},
			emailSem: make(chan struct{}, 1),
		}

		var nilCtx context.Context
		//nolint:staticcheck // SA1012 intentionally testing nil context fallback
		svc.dispatchEmailAsync(nilCtx, "nilctx@example.com", "tok3", "test", func(ctx context.Context, recipient, token string) error {
			if ctx == nil {
				t.Error("expected non-nil timeout context in hook")
			}
			close(done)
			return nil
		})

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("hook was not executed")
		}
	})

	t.Run("hook error is logged and semaphore is released", func(t *testing.T) {
		done := make(chan struct{})
		sem := make(chan struct{}, 1)
		svc := &authService{
			cfg:      config.Config{EmailDispatchTimeout: time.Second},
			emailSem: sem,
		}

		svc.dispatchEmailAsync(context.Background(), "err@example.com", "tok4", "test", func(ctx context.Context, recipient, token string) error {
			defer close(done)
			return fmt.Errorf("simulated delivery failure")
		})

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("hook was not executed")
		}

		select {
		case sem <- struct{}{}:
			<-sem
		case <-time.After(1 * time.Second):
			t.Fatal("semaphore slot was not released after hook error")
		}
	})

	t.Run("hook panic is recovered and semaphore is released", func(t *testing.T) {
		done := make(chan struct{})
		sem := make(chan struct{}, 1)
		svc := &authService{
			cfg:      config.Config{EmailDispatchTimeout: time.Second},
			emailSem: sem,
		}

		svc.dispatchEmailAsync(context.Background(), "panic@example.com", "tok5", "test", func(ctx context.Context, recipient, token string) error {
			defer close(done)
			panic("simulated fatal hook crash")
		})

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("hook was not executed")
		}

		select {
		case sem <- struct{}{}:
			<-sem
		case <-time.After(1 * time.Second):
			t.Fatal("semaphore slot was not released after hook panic")
		}
	})
}

func TestDispatchEmailAsync_SaturationAndOverflow(t *testing.T) {
	t.Run("pending queue overflow drops request without executing hook", func(t *testing.T) {
		emailSem := make(chan struct{}, 1)
		emailSem <- struct{}{}

		emailPendingSem := make(chan struct{}, 1)
		emailPendingSem <- struct{}{}

		hookCalled := make(chan struct{}, 1)
		svc := &authService{
			cfg:             config.Config{EmailDispatchTimeout: 50 * time.Millisecond},
			emailSem:        emailSem,
			emailPendingSem: emailPendingSem,
		}

		svc.dispatchEmailAsync(context.Background(), "overflow@example.com", "tok", "verification", func(ctx context.Context, recipient, token string) error {
			hookCalled <- struct{}{}
			return nil
		})

		select {
		case <-hookCalled:
			t.Fatal("hook should not have been called on overflow drop")
		case <-time.After(150 * time.Millisecond):
		}

		<-emailSem
		<-emailPendingSem
	})

	t.Run("wait timeout gives up and releases pending slot when emailSem never frees", func(t *testing.T) {
		emailSem := make(chan struct{}, 1)
		emailSem <- struct{}{}

		emailPendingSem := make(chan struct{}, 1)

		hookCalled := make(chan struct{}, 1)
		svc := &authService{
			cfg:             config.Config{EmailDispatchTimeout: 50 * time.Millisecond},
			emailSem:        emailSem,
			emailPendingSem: emailPendingSem,
		}

		svc.dispatchEmailAsync(context.Background(), "timeout@example.com", "tok", "password reset", func(ctx context.Context, recipient, token string) error {
			hookCalled <- struct{}{}
			return nil
		})

		select {
		case <-hookCalled:
			t.Fatal("hook should not have been called after wait timeout")
		case <-time.After(150 * time.Millisecond):
		}

		select {
		case emailPendingSem <- struct{}{}:
			<-emailPendingSem
		case <-time.After(500 * time.Millisecond):
			t.Fatal("emailPendingSem was not released after wait timeout give-up")
		}

		<-emailSem
	})
}

func TestService_Signup_UnverifiedAccountRecovery(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)

	hooks := email.Hooks{
		SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	initialPass := "InitialPass#12345"
	user, origToken, err := svc.Signup(ctx, db.SignupRequest{Email: "recover@example.com", Password: initialPass})
	if err != nil {
		t.Fatalf("initial signup failed: %v", err)
	}
	if user == nil || origToken == "" {
		t.Fatal("expected user and token on initial signup")
	}

	select {
	case <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("initial verification email hook not received")
	}

	dbUserBefore, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to query user before recovery: %v", err)
	}
	oldHash := dbUserBefore.PasswordHash
	beforeVersion := dbUserBefore.CredentialVersion

	seeded := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            "session_hash_recovery_11111111111111111111111111111111111111111111111111",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, &seeded); err != nil {
		t.Fatalf("failed to seed session before recovery: %v", err)
	}

	unverifiedLink := db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         user.ID,
		ProviderID:     "google",
		ProviderUserID: "unv-rec-uid",
		Email:          "recover@example.com",
		Verified:       false,
		CreatedAt:      time.Now().UTC(),
	}
	if err := store.OAuthAccounts().Create(ctx, &unverifiedLink); err != nil {
		t.Fatalf("failed to seed oauth account: %v", err)
	}

	newPass := "RecoveredPass#67890"
	recUser, recToken, err := svc.Signup(ctx, db.SignupRequest{Email: "recover@example.com", Password: newPass})
	if err != nil {
		t.Fatalf("unverified recovery signup failed: %v", err)
	}
	if recUser != nil || recToken != "" {
		t.Fatalf("expected nil user and empty token for unverified recovery anti-enumeration, got user=%v token=%s", recUser, recToken)
	}

	var newHookData hookData
	select {
	case newHookData = <-hookCh:
		if newHookData.recipient != "recover@example.com" {
			t.Fatalf("expected recipient recover@example.com, got %s", newHookData.recipient)
		}
		if newHookData.token == "" || newHookData.token == origToken {
			t.Fatalf("expected new verification token, got %s", newHookData.token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recovery verification email hook not received")
	}

	oldTokenHash, err := crypto.HashToken(origToken)
	if err != nil {
		t.Fatalf("failed to hash origToken: %v", err)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, oldTokenHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected old verification token to be deleted, err = %v", err)
	}

	newTokenHash, err := crypto.HashToken(newHookData.token)
	if err != nil {
		t.Fatalf("failed to hash newHookData.token: %v", err)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, newTokenHash[:]); err != nil {
		t.Fatalf("expected new verification token in DB, err = %v", err)
	}

	dbUserAfter, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to query user after recovery: %v", err)
	}
	if dbUserAfter.PasswordHash == oldHash {
		t.Fatal("expected password hash to be updated in DB after unverified recovery")
	}
	if dbUserAfter.CredentialVersion != beforeVersion+1 {
		t.Fatalf("expected credential version %d after recovery bump, got %d", beforeVersion+1, dbUserAfter.CredentialVersion)
	}

	sessAfter, err := store.Sessions().ListByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}
	if len(sessAfter) != 0 {
		t.Fatalf("expected 0 sessions after unverified recovery, got %d", len(sessAfter))
	}

	linksAfter, err := store.OAuthAccounts().GetByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to list oauth accounts: %v", err)
	}
	if len(linksAfter) != 0 {
		t.Fatalf("expected unverified oauth link to be deleted after recovery signup, count = %d", len(linksAfter))
	}

	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: origToken}); err == nil {
		t.Fatal("expected old token verification to fail, got nil")
	}

	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: newHookData.token}); err != nil {
		t.Fatalf("expected new token verification to succeed, got %v", err)
	}

	loggedIn, err := svc.Login(ctx, db.LoginRequest{Email: "recover@example.com", Password: newPass})
	if err != nil {
		t.Fatalf("expected login with new password to succeed, got %v", err)
	}
	if loggedIn == nil {
		t.Fatal("expected non-nil logged-in user")
	}
}

func TestService_Signup_UnverifiedRecovery_ConcurrentVerificationRace(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)
	hooks := email.Hooks{
		SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	authSvc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	svc := authSvc.(*authService)

	ctx := context.Background()
	origPass := "OriginalPassword#12345"
	user, _, err := svc.Signup(ctx, db.SignupRequest{Email: "race@example.com", Password: origPass})
	if err != nil {
		t.Fatalf("initial signup failed: %v", err)
	}
	if user == nil {
		t.Fatal("expected non-nil user")
	}

	select {
	case <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("initial verification hook not received")
	}

	recoveryLookupDone := make(chan struct{})
	svc.onPreRecoveryLock = func() {
		close(recoveryLookupDone)
	}

	svc.recoveryMu.Lock()

	signupDone := make(chan struct{})
	var signupErr error
	var signupUser *db.User
	var signupToken string

	go func() {
		defer close(signupDone)
		signupUser, signupToken, signupErr = svc.Signup(ctx, db.SignupRequest{
			Email:    "race@example.com",
			Password: "AttemptedNewPassword#67890",
		})
	}()

	select {
	case <-recoveryLookupDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for signup initial unverified lookup")
	}

	if err := store.Users().SetEmailVerified(ctx, user.ID, true); err != nil {
		t.Fatalf("failed to concurrently verify user: %v", err)
	}

	svc.recoveryMu.Unlock()

	select {
	case <-signupDone:
	case <-time.After(3 * time.Second):
		t.Fatal("signup did not complete after releasing recovery lock")
	}

	if signupErr != nil {
		t.Fatalf("expected silent success for duplicate email, got: %v", signupErr)
	}
	if signupUser != nil || signupToken != "" {
		t.Fatalf("expected nil user and empty token, got user=%v, token=%s", signupUser, signupToken)
	}

	select {
	case h := <-hookCh:
		t.Fatalf("unexpected verification email sent to %s during race", h.recipient)
	default:
	}

	dbUser, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to query user: %v", err)
	}
	match, err := crypto.VerifyPassword(origPass, dbUser.PasswordHash)
	if err != nil || !match {
		t.Fatalf("expected original password to remain valid when recovery was bypassed by concurrent verification: match=%v, err=%v", match, err)
	}
	matchNew, _ := crypto.VerifyPassword("AttemptedNewPassword#67890", dbUser.PasswordHash)
	if matchNew {
		t.Fatal("attempted new password should not have been set")
	}
}

func TestService_Signup_UnverifiedRecovery_TransactionFailure(t *testing.T) {
	store, faults := newFaultStore()
	cfg := testConfig()

	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ctx := context.Background()

	user, _, err := svc.Signup(ctx, db.SignupRequest{Email: "txfail@example.com", Password: "OriginalPassword#12345"})
	if err != nil {
		t.Fatalf("initial signup failed: %v", err)
	}
	if user == nil {
		t.Fatal("expected non-nil user")
	}

	faults.failVerifyCreate = true

	_, _, err = svc.Signup(ctx, db.SignupRequest{Email: "txfail@example.com", Password: "NewPassword#67890"})
	if err == nil {
		t.Fatal("expected transaction failure error, got nil")
	}

	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
		t.Fatalf("expected CodeDatabaseError, got: %v", err)
	}
}

func TestService_Signup_UnverifiedRecovery_AttackerCredentialBinding(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)
	hooks := email.Hooks{
		SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	authSvc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	svc := authSvc.(*authService)
	ctx := context.Background()

	targetEmail := "victim@example.com"
	attackerPass := "AttackerPass#12345"
	victimPass := "VictimPass#67890"

	// 1. Attacker registers victim's email with attackerPass.
	attackerUser, attackerToken, err := svc.Signup(ctx, db.SignupRequest{
		Email:    targetEmail,
		Password: attackerPass,
	})
	if err != nil {
		t.Fatalf("attacker signup failed: %v", err)
	}
	if attackerUser == nil || attackerToken == "" {
		t.Fatal("expected user and token on initial attacker signup")
	}

	var attackerHook hookData
	select {
	case attackerHook = <-hookCh:
		if attackerHook.token != attackerToken {
			t.Fatalf("expected token %s, got %s", attackerToken, attackerHook.token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("attacker verification email hook not received")
	}

	// 2. Before verification, victim registers with their own password.
	recUser, recToken, err := svc.Signup(ctx, db.SignupRequest{
		Email:    targetEmail,
		Password: victimPass,
	})
	if err != nil {
		t.Fatalf("victim recovery signup failed: %v", err)
	}
	// Anti-enumeration: returns (nil, "", nil) on unverified recovery.
	if recUser != nil || recToken != "" {
		t.Fatalf("expected nil user and empty token for anti-enumeration, got user=%v token=%s", recUser, recToken)
	}

	var victimHook hookData
	select {
	case victimHook = <-hookCh:
		if victimHook.token == "" || victimHook.token == attackerToken {
			t.Fatalf("expected fresh victim token, got: %s", victimHook.token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("victim recovery verification email hook not received")
	}

	// 3. Attacker token must be purged from database; verifying with it must fail.
	oldTokenHash, err := crypto.HashToken(attackerToken)
	if err != nil {
		t.Fatalf("failed to hash attackerToken: %v", err)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, oldTokenHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected attacker verification token to be deleted, err = %v", err)
	}

	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: attackerToken}); err == nil {
		t.Fatal("expected attacker token verification to fail, got nil")
	}

	// 4. Victim token must verify successfully and mark account verified.
	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: victimHook.token}); err != nil {
		t.Fatalf("expected victim token verification to succeed, got %v", err)
	}

	verifiedUser, err := store.Users().GetByID(ctx, attackerUser.ID)
	if err != nil {
		t.Fatalf("failed to load user from db: %v", err)
	}
	if !verifiedUser.EmailVerified {
		t.Fatal("expected user email_verified to be true")
	}

	// 5. Attacker login with attackerPass MUST fail.
	_, err = svc.Login(ctx, db.LoginRequest{
		Email:    targetEmail,
		Password: attackerPass,
	})
	if err == nil {
		t.Fatal("expected attacker login to fail with invalid credentials, got nil")
	}
	var loginErr *autherr.Error
	if !errors.As(err, &loginErr) || loginErr.Code() != autherr.CodeInvalidCredentials {
		t.Fatalf("expected CodeInvalidCredentials for attacker login, got: %v", err)
	}

	// 6. Victim login with victimPass MUST succeed.
	loggedInUser, err := svc.Login(ctx, db.LoginRequest{
		Email:    targetEmail,
		Password: victimPass,
	})
	if err != nil {
		t.Fatalf("expected victim login to succeed, got: %v", err)
	}
	if loggedInUser == nil || loggedInUser.ID != attackerUser.ID {
		t.Fatalf("expected logged in user ID %s, got %v", attackerUser.ID, loggedInUser)
	}

	// 7. Post-verification: subsequent signups MUST NOT overwrite victim credentials or issue tokens.
	intruderPass := "IntruderPass#99999"
	dupUser, dupToken, err := svc.Signup(ctx, db.SignupRequest{
		Email:    targetEmail,
		Password: intruderPass,
	})
	if err != nil {
		t.Fatalf("expected silent success on duplicate signup, got: %v", err)
	}
	if dupUser != nil || dupToken != "" {
		t.Fatalf("expected nil user and empty token on verified duplicate signup")
	}

	select {
	case h := <-hookCh:
		t.Fatalf("unexpected verification email sent after verified duplicate signup: %v", h)
	default:
	}

	postUser, err := store.Users().GetByID(ctx, attackerUser.ID)
	if err != nil {
		t.Fatalf("failed to query user post-verification: %v", err)
	}
	victimMatch, err := crypto.VerifyPassword(victimPass, postUser.PasswordHash)
	if err != nil || !victimMatch {
		t.Fatalf("expected victim password to remain unchanged post-verification: match=%v err=%v", victimMatch, err)
	}
}

func TestService_Signup_UnverifiedRecovery_AttackerCredentialBinding_ConcurrentRace(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()

	type hookData struct {
		recipient string
		token     string
	}
	hookCh := make(chan hookData, 10)
	hooks := email.Hooks{
		SendVerificationEmail: func(ctx context.Context, recipient, token string) error {
			hookCh <- hookData{recipient: recipient, token: token}
			return nil
		},
	}

	authSvc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	svc := authSvc.(*authService)
	ctx := context.Background()

	targetEmail := "victim_race@example.com"
	attackerPass := "AttackerPass#12345"
	victimPass := "VictimPass#67890"

	user, attackerToken, err := svc.Signup(ctx, db.SignupRequest{
		Email:    targetEmail,
		Password: attackerPass,
	})
	if err != nil {
		t.Fatalf("initial attacker signup failed: %v", err)
	}
	if user == nil || attackerToken == "" {
		t.Fatal("expected attacker user and token")
	}

	select {
	case <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatal("attacker verification email hook not received")
	}

	// Concurrently attempt multiple victim registrations (recovery)
	const concurrentAttempts = 5
	var wg sync.WaitGroup
	wg.Add(concurrentAttempts)

	for i := 0; i < concurrentAttempts; i++ {
		go func(idx int) {
			defer wg.Done()
			_, _, _ = svc.Signup(ctx, db.SignupRequest{
				Email:    targetEmail,
				Password: fmt.Sprintf("%s_%d", victimPass, idx),
			})
		}(i)
	}

	wg.Wait()

	latestUser, err := store.Users().GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to query user: %v", err)
	}

	if latestUser.EmailVerified {
		t.Fatal("user should still be unverified before token verification")
	}

	// Attacker old token must not remain in database
	oldHash, _ := crypto.HashToken(attackerToken)
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, oldHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("attacker old token unexpectedly remained in database: err = %v", err)
	}
	if got := store.CountVerificationTokensByUserID(user.ID); got != 1 {
		t.Fatalf("expected exactly 1 verification token for user, got %d", got)
	}

	// Attacker old token verification must fail
	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: attackerToken}); err == nil {
		t.Fatal("expected attacker token verification to fail, got nil")
	}

	// Attacker login must fail
	_, err = svc.Login(ctx, db.LoginRequest{
		Email:    targetEmail,
		Password: attackerPass,
	})
	if err == nil {
		t.Fatal("expected attacker login to fail")
	}
}

func TestService_Signup_SilentSuccessWhenAddressClaimedElsewhere(t *testing.T) {
	cfg := testConfig()
	store := setupTestStore(t)
	dispatched := make(chan string, 4)
	hooks := email.Hooks{
		SendVerificationEmail: func(_ context.Context, recipient, _ string) error {
			dispatched <- recipient
			return nil
		},
	}
	svc, err := NewWithStore(cfg, store, hooks)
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

	user, token, err := svc.Signup(ctx, db.SignupRequest{Email: "Taken@Example.com", Password: "SignupPass#2026!"})
	if err != nil {
		t.Fatalf("signup = %v; a lost claim must stay silent", err)
	}
	if user != nil || token != "" {
		t.Fatalf("signup returned user=%v token=%q; want the silent-success shape", user, token)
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
	hooks := email.Hooks{
		SendVerificationEmail: func(_ context.Context, _ string, token string) error {
			tokens <- token
			return nil
		},
	}
	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "verify@example.com"
	user, _, err := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "VerifyPass#2026!"})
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

	if _, verr := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: raw}); !errors.Is(verr, autherr.ErrEmailClaimed) {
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
	hooks := email.Hooks{
		SendVerificationEmail: func(_ context.Context, _ string, token string) error {
			tokens <- token
			return nil
		},
	}
	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "verify-promote@example.com"
	if _, _, serr := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "VerifyPass#2026!"}); serr != nil {
		t.Fatalf("signup: %v", serr)
	}
	var raw string
	select {
	case raw = <-tokens:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the verification email")
	}
	if _, err := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: raw}); err != nil {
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "reset-claim@example.com"
	if _, _, serr := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "SignupPass#2026!"}); serr != nil {
		t.Fatalf("signup: %v", serr)
	}
	if claim, gerr := store.ClaimedEmails().Get(ctx, addr); gerr != nil || claim.Verified {
		t.Fatalf("claim before reset = %+v, %v; want an unverified reservation", claim, gerr)
	}

	raw, err := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: addr})
	if err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if _, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"}); err != nil {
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "purge-owner@example.com"
	const legacyAddr = "purge-legacy@example.com"
	user, _, serr := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "SignupPass#2026!"})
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

	raw, rerr := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: addr})
	if rerr != nil {
		t.Fatalf("RequestPasswordReset: %v", rerr)
	}
	if _, err := svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"}); err != nil {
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
	hooks := email.Hooks{
		SendVerificationEmail: func(_ context.Context, _ string, token string) error {
			tokens <- token
			return nil
		},
	}
	svc, err := NewWithStore(cfg, store, hooks)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "legacy-verify@example.com"
	user, _, serr := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "VerifyPass#2026!"})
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

	_, verr := svc.VerifyEmail(ctx, db.VerifyEmailRequest{Token: raw})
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const addr = "legacy-reset@example.com"
	user, _, serr := svc.Signup(ctx, db.SignupRequest{Email: addr, Password: "SignupPass#2026!"})
	if serr != nil || user == nil {
		t.Fatalf("signup = %v, %v", user, serr)
	}
	raw, rerr := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: addr})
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

	_, rerr = svc.ResetPassword(ctx, db.PasswordResetConfirmRequest{Token: raw, NewPassword: "ResetClaim#2026!"})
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
	svc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()

	const password = "LegacyPass#2026!"
	user, _, serr := svc.Signup(ctx, db.SignupRequest{Email: "legacy-login@example.com", Password: password})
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

	if _, lerr := svc.Login(ctx, db.LoginRequest{Email: long, Password: password}); lerr != nil {
		t.Fatalf("legacy account cannot log in: %v", lerr)
	}
	if _, rerr := svc.RequestPasswordReset(ctx, db.PasswordResetRequest{Email: long}); rerr != nil {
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

func TestService_DispatchEmailAsync_SaturationOverflowAndPendingRelease(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	cfg.EmailDispatchTimeout = 200 * time.Millisecond

	authSvc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	svc := authSvc.(*authService)

	// Scale down semaphores for fast, deterministic saturation testing:
	// 2 active slots, 2 pending slots (overflow threshold = 4).
	svc.emailSem = make(chan struct{}, 2)
	svc.emailPendingSem = make(chan struct{}, 2)

	activeBlockCh := make(chan struct{})
	var activeStarted sync.WaitGroup
	activeStarted.Add(2)

	sendActive := func(ctx context.Context, recipient, token string) error {
		activeStarted.Done()
		<-activeBlockCh
		return nil
	}

	// 1. Dispatch 2 requests: saturate active slots.
	ctx := context.Background()
	svc.dispatchEmailAsync(ctx, "active1@example.com", "tok1", "test", sendActive)
	svc.dispatchEmailAsync(ctx, "active2@example.com", "tok2", "test", sendActive)
	activeStarted.Wait()

	if len(svc.emailSem) != 2 {
		t.Fatalf("expected 2 active slots held, got %d", len(svc.emailSem))
	}

	// 2. Dispatch 2 requests: saturate pending waiter slots.
	sendPending := func(ctx context.Context, recipient, token string) error {
		return nil
	}
	svc.dispatchEmailAsync(ctx, "pending1@example.com", "tok3", "test", sendPending)
	svc.dispatchEmailAsync(ctx, "pending2@example.com", "tok4", "test", sendPending)

	// Verify pending slots are acquired
	var pendingHeld bool
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		if len(svc.emailPendingSem) == 2 {
			pendingHeld = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !pendingHeld {
		t.Fatalf("expected 2 pending slots held, got %d", len(svc.emailPendingSem))
	}

	// 3. Dispatch 5th request: exceeds active (2) + pending (2). Must drop immediately without blocking.
	droppedExecuted := false
	sendDropped := func(ctx context.Context, recipient, token string) error {
		droppedExecuted = true
		return nil
	}
	svc.dispatchEmailAsync(ctx, "overflow@example.com", "tok5", "test", sendDropped)

	if droppedExecuted {
		t.Fatal("overflow dispatch should have been dropped immediately, but executed")
	}

	// 4. Release active slots and assert pending tasks acquire slots and complete, freeing both semaphores.
	close(activeBlockCh)

	var semDrained bool
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		if len(svc.emailSem) == 0 && len(svc.emailPendingSem) == 0 {
			semDrained = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !semDrained {
		t.Fatalf("expected semaphores to drain to 0, got emailSem=%d, emailPendingSem=%d",
			len(svc.emailSem), len(svc.emailPendingSem))
	}
}

func TestService_DispatchEmailAsync_PendingTimeoutSlotRelease(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	cfg.EmailDispatchTimeout = 50 * time.Millisecond

	authSvc, err := NewWithStore(cfg, store, email.Hooks{})
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}
	svc := authSvc.(*authService)

	// 1 active slot, 1 pending slot
	svc.emailSem = make(chan struct{}, 1)
	svc.emailPendingSem = make(chan struct{}, 1)

	activeHoldCh := make(chan struct{})
	defer close(activeHoldCh)

	activeStarted := make(chan struct{})
	sendActive := func(ctx context.Context, recipient, token string) error {
		close(activeStarted)
		<-activeHoldCh
		return nil
	}

	ctx := context.Background()
	svc.dispatchEmailAsync(ctx, "active@example.com", "tok1", "test", sendActive)
	<-activeStarted

	// Park 1 waiter in pending slot while active slot is held indefinitely
	svc.dispatchEmailAsync(ctx, "pending@example.com", "tok2", "test", func(ctx context.Context, recipient, token string) error {
		return nil
	})

	// Waiter should timeout and release pending slot
	var pendingReleased bool
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		if len(svc.emailPendingSem) == 0 {
			pendingReleased = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !pendingReleased {
		t.Fatalf("expected pending slot to be released upon timeout, got emailPendingSem=%d", len(svc.emailPendingSem))
	}
}

// loginBenchSink defeats dead-code elimination in login benchmarks.
var loginBenchSink *db.User

// Missing-user login executes a full dummy Argon2id verification; compare
// against BenchmarkLoginExistingUser with benchstat to confirm timing parity.
func BenchmarkLoginMissingUser(b *testing.B) {
	b.ReportAllocs()
	store := setupTestStore(b)
	svc, err := NewWithStore(testConfig(), store, email.Hooks{})
	if err != nil {
		b.Fatalf("failed to create service: %v", err)
	}
	req := db.LoginRequest{Email: "ghost@example.com", Password: "SecretPassword#2026!"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u, _ := svc.Login(context.Background(), req)
		loginBenchSink = u
	}
}

func BenchmarkLoginExistingUser(b *testing.B) {
	b.ReportAllocs()
	store := setupTestStore(b)
	svc, err := NewWithStore(testConfig(), store, email.Hooks{})
	if err != nil {
		b.Fatalf("failed to create service: %v", err)
	}
	ctx := context.Background()
	if _, _, err := svc.Signup(ctx, db.SignupRequest{Email: "bench@example.com", Password: "SecretPassword#2026!"}); err != nil {
		b.Fatalf("failed to create bench user: %v", err)
	}
	req := db.LoginRequest{Email: "bench@example.com", Password: "SecretPassword#2026!"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u, _ := svc.Login(ctx, req)
		loginBenchSink = u
	}
}
