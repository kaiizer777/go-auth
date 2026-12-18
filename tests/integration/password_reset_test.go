//go:build integration

package integration

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

func TestPasswordReset_BYTEAPrimaryKeyAndASVSPurge(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var verifToken string
	_ = verifToken
	var resetTokens []string
	cfg.DisableAsyncEmailDispatch = true
	cfg.EmailHooks.SendVerificationEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		verifToken = token
		mu.Unlock()
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		resetTokens = append(resetTokens, token)
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	ctx := context.Background()

	// 1. Create verified user
	user, err := authInst.AuthService().Signup(ctx, auth.SignupRequest{
		Email:    "reset-test@example.com",
		Password: "InitialPassword123!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}
	mu.Lock()
	verifyToken := verifToken
	mu.Unlock()
	if _, err := authInst.AuthService().VerifyEmail(ctx, auth.VerifyEmailRequest{Token: verifyToken}); err != nil {
		t.Fatalf("VerifyEmail failed: %v", err)
	}

	// 2. Request first reset token
	if err := authInst.AuthService().RequestPasswordReset(ctx, auth.PasswordResetRequest{
		Email: "reset-test@example.com",
	}); err != nil {
		t.Fatalf("RequestPasswordReset 1 failed: %v", err)
	}
	mu.Lock()
	var rawResetToken1 string
	if len(resetTokens) > 0 {
		rawResetToken1 = resetTokens[0]
	}
	mu.Unlock()
	if rawResetToken1 == "" {
		t.Fatal("expected non-empty reset token 1")
	}

	// Request second reset token for same user (sibling token)
	if err := authInst.AuthService().RequestPasswordReset(ctx, auth.PasswordResetRequest{
		Email: "reset-test@example.com",
	}); err != nil {
		t.Fatalf("RequestPasswordReset 2 failed: %v", err)
	}
	mu.Lock()
	var rawResetToken2 string
	if len(resetTokens) > 1 {
		rawResetToken2 = resetTokens[1]
	}
	mu.Unlock()
	if rawResetToken2 == "" {
		t.Fatal("expected non-empty reset token 2")
	}

	// Verify only latest token is active in password_reset_tokens table (stale token invalidated)
	tokenHash1, _ := crypto.HashToken(rawResetToken1)
	tokenHash2, _ := crypto.HashToken(rawResetToken2)

	var count1, count2 int64
	_ = database.Model(&db.PasswordResetToken{}).Where("token_hash = ?", tokenHash1[:]).Count(&count1).Error
	_ = database.Model(&db.PasswordResetToken{}).Where("token_hash = ?", tokenHash2[:]).Count(&count2).Error
	if count1 != 0 {
		t.Fatalf("expected stale token 1 to be deleted from DB, found %d", count1)
	}
	if count2 != 1 {
		t.Fatalf("expected latest token 2 to exist in DB, found %d", count2)
	}

	// 3. Stale token 1 must be rejected
	_, err = authInst.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{
		Token:       rawResetToken1,
		NewPassword: "AttemptWithStaleToken123!",
	})
	if err == nil {
		t.Fatal("expected reset with stale token 1 to fail, got nil")
	}

	// 4. Confirm password reset using active rawResetToken2
	newPassword := "NewVerySecurePass123!"
	_, err = authInst.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{
		Token:       rawResetToken2,
		NewPassword: newPassword,
	})
	if err != nil {
		t.Fatalf("ResetPassword with token 2 failed: %v", err)
	}

	// 5. Invariants check:
	// - ASVS L1 token purge: active reset tokens must be 0
	var remainingCount int64
	if err := database.Model(&db.PasswordResetToken{}).Where("user_id = ?", user.ID).Count(&remainingCount).Error; err != nil {
		t.Fatalf("counting reset tokens after ASVS L1 purge failed: %v", err)
	}
	if remainingCount != 0 {
		t.Fatalf("expected 0 reset tokens after ASVS L1 purge, found %d", remainingCount)
	}

	// - Neither token 1 nor token 2 can be replayed
	_, err = authInst.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{
		Token:       rawResetToken1,
		NewPassword: "AnotherPassword123!",
	})
	if err == nil {
		t.Fatal("expected error on replaying token 1, got nil")
	}

	_, err = authInst.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{
		Token:       rawResetToken2,
		NewPassword: "AnotherPassword123!",
	})
	if err == nil {
		t.Fatal("expected sibling token 2 to be invalidated after reset, got nil")
	}

	// - User can now log in with the new password
	loggedInUser, err := authInst.AuthService().Login(ctx, auth.LoginRequest{
		Email:    "reset-test@example.com",
		Password: newPassword,
	})
	if err != nil {
		t.Fatalf("Login with new password failed: %v", err)
	}
	if loggedInUser.ID != user.ID {
		t.Fatalf("expected logged in user ID %s, got %s", user.ID, loggedInUser.ID)
	}

	// - Login with old password fails
	_, err = authInst.AuthService().Login(ctx, auth.LoginRequest{
		Email:    "reset-test@example.com",
		Password: "InitialPassword123!",
	})
	if err == nil {
		t.Fatal("expected login with old password to fail, got nil error")
	}
	_ = tokenHash1
	_ = tokenHash2
}

func TestPasswordReset_ExpiredTokenPurge(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var verifToken string
	_ = verifToken
	var resetTokens []string
	cfg.DisableAsyncEmailDispatch = true
	cfg.EmailHooks.SendVerificationEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		verifToken = token
		mu.Unlock()
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		resetTokens = append(resetTokens, token)
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	ctx := context.Background()

	_, err = authInst.AuthService().Signup(ctx, auth.SignupRequest{
		Email:    "expired-reset@example.com",
		Password: "InitialPassword123!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	if err := authInst.AuthService().RequestPasswordReset(ctx, auth.PasswordResetRequest{
		Email: "expired-reset@example.com",
	}); err != nil {
		t.Fatalf("RequestPasswordReset failed: %v", err)
	}
	mu.Lock()
	rawToken := resetTokens[len(resetTokens)-1]
	mu.Unlock()

	tokenHash, err := crypto.HashToken(rawToken)
	if err != nil {
		t.Fatalf("HashToken failed: %v", err)
	}

	// Expire token in DB
	err = database.Model(&db.PasswordResetToken{}).
		Where("token_hash = ?", tokenHash[:]).
		Update("expires_at", time.Now().UTC().Add(-1*time.Hour)).Error
	if err != nil {
		t.Fatalf("updating expires_at failed: %v", err)
	}

	// Attempt reset
	_, err = authInst.AuthService().ResetPassword(ctx, auth.PasswordResetConfirmRequest{
		Token:       rawToken,
		NewPassword: "NewValidPassword123!",
	})
	if err == nil {
		t.Fatal("expected error on expired reset token, got nil")
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeTokenExpired {
		t.Fatalf("expected CodeTokenExpired, got: %v", err)
	}

	// Verify token row was purged
	var count int64
	if err := database.Model(&db.PasswordResetToken{}).Where("token_hash = ?", tokenHash[:]).Count(&count).Error; err != nil {
		t.Fatalf("counting expired reset tokens failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected expired reset token to be purged, found %d", count)
	}
}

func TestPasswordReset_ConcurrentResetRace(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var verifToken string
	_ = verifToken
	var resetTokens []string
	cfg.DisableAsyncEmailDispatch = true
	cfg.EmailHooks.SendVerificationEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		verifToken = token
		mu.Unlock()
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(_ context.Context, _, token string) error {
		mu.Lock()
		resetTokens = append(resetTokens, token)
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	ctx := context.Background()

	_, err = authInst.AuthService().Signup(ctx, auth.SignupRequest{
		Email:    "race-reset@example.com",
		Password: "InitialPassword123!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	if err := authInst.AuthService().RequestPasswordReset(ctx, auth.PasswordResetRequest{
		Email: "race-reset@example.com",
	}); err != nil {
		t.Fatalf("RequestPasswordReset failed: %v", err)
	}
	mu.Lock()
	rawToken := resetTokens[len(resetTokens)-1]
	mu.Unlock()

	const concurrency = 8
	var wg sync.WaitGroup
	var successCount atomic.Int32
	var rejectedCount atomic.Int32

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := authInst.AuthService().ResetPassword(context.Background(), auth.PasswordResetConfirmRequest{
				Token:       rawToken,
				NewPassword: "ConcurrentSuccessPassword123!",
			})
			if err == nil {
				successCount.Add(1)
			} else {
				rejectedCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	if successCount.Load() != 1 {
		t.Fatalf("expected exactly 1 reset success under race, got %d", successCount.Load())
	}
	if rejectedCount.Load() != concurrency-1 {
		t.Fatalf("expected %d rejected resets, got %d", concurrency-1, rejectedCount.Load())
	}
}
