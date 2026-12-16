package totp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	ptotp "github.com/pquerna/otp/totp"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/ratelimit"
)

func setupTestStore(t *testing.T) *memstore.Store {
	t.Helper()
	return memstore.New()
}

func mustNewService(t *testing.T, store db.Store, cfg config.TOTPConfig, limiter Limiter, logger *slog.Logger) Service {
	t.Helper()
	svc, err := NewServiceWithStore(store, cfg, fastTestHashParams(), limiter, logger)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}
	return svc
}

func TestNewService_NilDBReturnsError(t *testing.T) {
	t.Parallel()

	cfg := config.TOTPConfig{EncryptionKey: validTestHexKey()}
	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		svc, err := NewServiceWithStore(nil, cfg, fastTestHashParams(), nil, nil)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("err = %v, want CodeDatabaseError", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("typed_nil", func(t *testing.T) {
		t.Parallel()
		var typedNil *memstore.Store
		svc, err := NewServiceWithStore(typedNil, cfg, fastTestHashParams(), nil, nil)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("err = %v, want CodeDatabaseError", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})
}

func TestNewService_Defaults(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	cfg := config.TOTPConfig{
		EncryptionKey: validTestHexKey(),
	}

	svc := mustNewService(t, store, cfg, nil, nil)
	concrete, ok := svc.(*totpService)
	if !ok {
		t.Fatalf("expected *totpService, got %T", svc)
	}

	if concrete.cfg.Issuer != "go-auth" {
		t.Errorf("expected default issuer go-auth, got %s", concrete.cfg.Issuer)
	}
	if concrete.cfg.ChallengeTokenTTL != 10*time.Minute {
		t.Errorf("expected default challenge ttl 10m, got %v", concrete.cfg.ChallengeTokenTTL)
	}
	if concrete.cfg.MaxAttemptsPerWindow != 5 {
		t.Errorf("expected default max attempts 5, got %d", concrete.cfg.MaxAttemptsPerWindow)
	}
	if concrete.logger == nil || concrete.logger != slog.Default() {
		t.Errorf("expected default logger slog.Default()")
	}
}

func createTestUser(t *testing.T, store db.Store, email string, verified bool) db.User {
	t.Helper()
	user := db.User{
		ID:            uuid.New(),
		Email:         email,
		PasswordHash:  "dummy-hash",
		EmailVerified: verified,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("failed to create test user: %v", err)
	}
	return user
}

func TestEnroll_UserNotFound(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	_, err := svc.Enroll(context.Background(), uuid.New())
	if !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestEnroll_EmailNotVerified(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "unverified@example.com", false)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	_, err := svc.Enroll(context.Background(), user.ID)
	if !errors.Is(err, autherr.ErrEmailNotVerified) {
		t.Fatalf("expected ErrEmailNotVerified, got %v", err)
	}
}

func TestEnroll_SuccessAndPendingOverwrite(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "alice@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp1, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if resp1.Secret == "" || resp1.OTPURI == "" || resp1.QRCode == "" {
		t.Fatalf("unexpected empty enrollment response fields: %+v", resp1)
	}

	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false for pending enrollment, got enabled=%v, err=%v", enabled, err)
	}

	// Idempotent re-enrollment clears previous pending
	resp2, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("re-enrollment failed: %v", err)
	}
	if resp2.Secret == "" {
		t.Fatal("expected non-empty secret on re-enrollment")
	}

	sec, err := store.TOTP().GetSecretByUserID(context.Background(), user.ID)
	if err != nil || sec == nil {
		t.Fatalf("expected totp_secret record, got sec=%v, err=%v", sec, err)
	}
}

func TestConfirmEnrollment_Lifecycle(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "bob@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	// Confirm without enrollment -> ErrTOTPNotEnrolled
	_, err := svc.ConfirmEnrollment(context.Background(), user.ID, "123456")
	if !errors.Is(err, autherr.ErrTOTPNotEnrolled) {
		t.Fatalf("expected ErrTOTPNotEnrolled, got %v", err)
	}

	// Enroll
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}

	// Invalid code -> ErrTOTPCodeInvalid
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, "000000")
	if !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
		t.Fatalf("expected ErrTOTPCodeInvalid, got %v", err)
	}

	// Generate valid code
	validCode, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}

	backupCodes, err := svc.ConfirmEnrollment(context.Background(), user.ID, validCode)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}
	if len(backupCodes) != 10 {
		t.Fatalf("expected 10 backup codes, got %d", len(backupCodes))
	}

	// Status must now be true
	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || !enabled {
		t.Fatalf("expected enabled=true, got %v, err=%v", enabled, err)
	}

	// Attempt to re-confirm when already enabled -> ErrTOTPAlreadyEnabled
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, validCode)
	if !errors.Is(err, autherr.ErrTOTPAlreadyEnabled) {
		t.Fatalf("expected ErrTOTPAlreadyEnabled, got %v", err)
	}

	// Attempt to re-enroll when already enabled -> ErrTOTPAlreadyEnabled
	_, err = svc.Enroll(context.Background(), user.ID)
	if !errors.Is(err, autherr.ErrTOTPAlreadyEnabled) {
		t.Fatalf("expected ErrTOTPAlreadyEnabled, got %v", err)
	}
}

func TestChallengeToken_Lifecycle(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "charlie@example.com", true)
	cfg := config.TOTPConfig{
		EncryptionKey:        validTestHexKey(),
		ChallengeTokenTTL:    5 * time.Minute,
		MaxAttemptsPerWindow: 3,
	}
	svc := mustNewService(t, store, cfg, nil, nil)

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}
	if len(rawToken) != 64 {
		t.Fatalf("expected 64 hex char token, got len %d", len(rawToken))
	}

	// Non-destructive validation
	tok, err := svc.ValidateChallengeToken(context.Background(), rawToken)
	if err != nil {
		t.Fatalf("ValidateChallengeToken failed: %v", err)
	}
	if tok.UserID != user.ID {
		t.Fatalf("expected token user %s, got %s", user.ID, tok.UserID)
	}
	if tok.Attempts != 0 {
		t.Fatalf("expected 0 attempts, got %d", tok.Attempts)
	}

	// Record attempt
	attempts, err := svc.RecordTokenAttempt(context.Background(), rawToken)
	if err != nil {
		t.Fatalf("RecordTokenAttempt failed: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("expected attempt 1, got %d", attempts)
	}

	// Validate again: token still present, attempts is 1
	tok2, err := svc.ValidateChallengeToken(context.Background(), rawToken)
	if err != nil || tok2.Attempts != 1 {
		t.Fatalf("expected token attempts=1, got attempts=%d, err=%v", tok2.Attempts, err)
	}

	// Consume token
	consumedUser, err := svc.ConsumeChallengeToken(context.Background(), rawToken)
	if err != nil {
		t.Fatalf("ConsumeChallengeToken failed: %v", err)
	}
	if consumedUser.ID != user.ID {
		t.Fatalf("expected user %s, got %s", user.ID, consumedUser.ID)
	}

	// Subsequent validation must fail because token was hard-deleted
	_, err = svc.ValidateChallengeToken(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
		t.Fatalf("expected ErrTwoFactorTokenInvalid after consume, got %v", err)
	}
}

func TestChallengeToken_Expiry(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "expired@example.com", true)
	cfg := config.TOTPConfig{
		EncryptionKey:        validTestHexKey(),
		ChallengeTokenTTL:    5 * time.Minute,
		MaxAttemptsPerWindow: 3,
	}
	svc := mustNewService(t, store, cfg, nil, nil)

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	// Manually set expiration to past
	sum := sha256.Sum256([]byte(rawToken))
	tok, err := store.TOTP().GetTwoFactorToken(context.Background(), sum[:])
	if err != nil {
		t.Fatalf("failed to get two factor token: %v", err)
	}
	_, _ = store.TOTP().DeleteTwoFactorToken(context.Background(), tok.ID)
	tok.ExpiresAt = time.Now().Add(-1 * time.Minute)
	if err := store.TOTP().CreateTwoFactorToken(context.Background(), tok); err != nil {
		t.Fatalf("failed to re-create expired token: %v", err)
	}

	_, err = svc.ValidateChallengeToken(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorTokenExpired) {
		t.Fatalf("expected ErrTwoFactorTokenExpired, got %v", err)
	}

	// Subsequent check must return ErrTwoFactorTokenInvalid as token was hard-deleted
	_, err = svc.ValidateChallengeToken(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
		t.Fatalf("expected ErrTwoFactorTokenInvalid, got %v", err)
	}
}

func TestChallengeToken_AttemptExhaustion(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "attempts@example.com", true)
	cfg := config.TOTPConfig{
		EncryptionKey:        validTestHexKey(),
		ChallengeTokenTTL:    5 * time.Minute,
		MaxAttemptsPerWindow: 2,
	}
	svc := mustNewService(t, store, cfg, nil, nil)

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	att1, err := svc.RecordTokenAttempt(context.Background(), rawToken)
	if err != nil || att1 != 1 {
		t.Fatalf("expected att=1, got att=%d, err=%v", att1, err)
	}

	att2, err := svc.RecordTokenAttempt(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorMaxAttemptsExceeded) {
		t.Fatalf("expected ErrTwoFactorMaxAttemptsExceeded on reaching max, got %v", err)
	}
	if att2 != 2 {
		t.Fatalf("expected att=2, got %d", att2)
	}

	// Token must have been hard deleted
	_, err = svc.ValidateChallengeToken(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
		t.Fatalf("expected ErrTwoFactorTokenInvalid after exhaustion, got %v", err)
	}
}

func TestVerifyCode_LifecycleAndReplay(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "verify@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	// User not enrolled -> ErrTOTPNotEnrolled
	err := svc.VerifyCode(context.Background(), user.ID, "123456", "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPNotEnrolled) {
		t.Fatalf("expected ErrTOTPNotEnrolled, got %v", err)
	}

	// Enroll & confirm
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Generate a fresh code (or same code if within window)
	// Because confirm recorded 'code' into used_codes, using the exact same code should trigger replay!
	err = svc.VerifyCode(context.Background(), user.ID, code, "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed for confirmed code, got %v", err)
	}

	// Invalid code -> ErrTOTPCodeInvalid
	err = svc.VerifyCode(context.Background(), user.ID, "000000", "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
		t.Fatalf("expected ErrTOTPCodeInvalid, got %v", err)
	}

	// Drift code: generate code for t + 25s (within skew=1 window of 30s)
	driftCode, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(25*time.Second))
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}

	// If driftCode happens to equal initial code (same 30s bucket), add 30s
	if driftCode == code {
		driftCode, err = ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(30*time.Second))
		if err != nil {
			t.Fatalf("GenerateCode failed: %v", err)
		}
	}

	err = svc.VerifyCode(context.Background(), user.ID, driftCode, "127.0.0.1")
	if err != nil {
		t.Fatalf("VerifyCode failed on drift code: %v", err)
	}

	// Replay drift code
	err = svc.VerifyCode(context.Background(), user.ID, driftCode, "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed on replay, got %v", err)
	}
}

func TestVerifyCode_CyclicCodeReuseAfterSlidingTTL(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "cyclic@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	driftCode, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(25*time.Second))
	if err != nil || driftCode == code {
		driftCode, err = ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(30*time.Second))
		if err != nil {
			t.Fatalf("GenerateCode failed: %v", err)
		}
	}

	// Seed an expired used_code record (e.g. from 10 minutes ago) with the same code hash
	oldCodeHash := CodeHash(driftCode, user.ID.String())
	oldRecord := db.TOTPUsedCode{
		ID:       uuid.New(),
		UserID:   user.ID,
		CodeHash: oldCodeHash,
		UsedAt:   time.Now().Add(-10 * time.Minute),
	}
	if err := store.TOTP().RecordUsedCode(context.Background(), &oldRecord); err != nil {
		t.Fatalf("failed to seed expired used_code: %v", err)
	}

	// Verification must succeed and evict the expired record without unique constraint collision
	err = svc.VerifyCode(context.Background(), user.ID, driftCode, "127.0.0.1")
	if err != nil {
		t.Fatalf("VerifyCode failed on cyclic code after sliding TTL: %v", err)
	}

	hasNew, err := store.TOTP().HasUsedCode(context.Background(), user.ID, oldCodeHash, time.Now().Add(-1*time.Minute))
	if err != nil || !hasNew {
		t.Fatalf("expected fresh totp_used_code to replace expired record, hasNew=%v err=%v", hasNew, err)
	}

	// Immediate replay within active window must be rejected
	err = svc.VerifyCode(context.Background(), user.ID, driftCode, "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed on replay, got %v", err)
	}
}

func TestVerifyCode_DualRateLimit(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "ratelimit@example.com", true)
	// Limiter allowing 2 requests
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)

	// IP rate limit trigger: 2 attempts succeed/fail normally, 3rd blocked
	ip := "192.168.1.100"
	_ = svc.VerifyCode(context.Background(), user.ID, "000001", ip)
	_ = svc.VerifyCode(context.Background(), user.ID, "000002", ip)

	err := svc.VerifyCode(context.Background(), user.ID, "000003", ip)
	if !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("expected ErrTOTPRateLimitExceeded on 3rd attempt from same IP, got %v", err)
	}
}

func TestVerifyBackupCode_Lifecycle(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "backup_user@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	// User not enrolled -> ErrTOTPNotEnrolled
	err := svc.VerifyBackupCode(context.Background(), user.ID, "ABCDEF12", "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPNotEnrolled) {
		t.Fatalf("expected ErrTOTPNotEnrolled, got %v", err)
	}

	// Enroll & confirm
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	backupCodes, err := svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil || len(backupCodes) != 10 {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Invalid backup code -> ErrBackupCodeInvalid
	err = svc.VerifyBackupCode(context.Background(), user.ID, "INVALID1", "127.0.0.1")
	if !errors.Is(err, autherr.ErrBackupCodeInvalid) {
		t.Fatalf("expected ErrBackupCodeInvalid, got %v", err)
	}

	// Consume first code -> success
	err = svc.VerifyBackupCode(context.Background(), user.ID, backupCodes[0], "127.0.0.1")
	if err != nil {
		t.Fatalf("VerifyBackupCode failed on code 0: %v", err)
	}

	// Re-verify first code -> ErrBackupCodeInvalid (already consumed!)
	err = svc.VerifyBackupCode(context.Background(), user.ID, backupCodes[0], "127.0.0.1")
	if !errors.Is(err, autherr.ErrBackupCodeInvalid) {
		t.Fatalf("expected ErrBackupCodeInvalid on re-using consumed code, got %v", err)
	}

	// Consume second code with lowercase/trim -> success
	err = svc.VerifyBackupCode(context.Background(), user.ID, " "+strings.ToLower(backupCodes[1])+" ", "127.0.0.1")
	if err != nil {
		t.Fatalf("VerifyBackupCode failed on normalized code 1: %v", err)
	}
}

func TestServiceVerifyBackupCode_CorruptedHash(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "corrupt_backup@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	// Direct insert of secret with corrupted backup codes
	corruptedSecret := db.TOTPSecret{
		UserID:          user.ID,
		EncryptedSecret: []byte("encrypted-secret"),
		Enabled:         true,
		BackupCodes:     []byte(`["$argon2id$v=19$m=65536,t=3,p=4$corrupted$hash"]`),
	}
	if err := store.TOTP().CreateSecret(context.Background(), &corruptedSecret); err != nil {
		t.Fatalf("failed to create secret: %v", err)
	}

	// Verify backup code should return an internal error, NOT ErrBackupCodeInvalid
	err := svc.VerifyBackupCode(context.Background(), user.ID, "ABCD1234", "127.0.0.1")
	if err == nil {
		t.Fatal("expected error for corrupted backup code hash, got nil")
	}
	if errors.Is(err, autherr.ErrBackupCodeInvalid) {
		t.Fatalf("corrupted hash error was masked as ErrBackupCodeInvalid: %v", err)
	}
}

func TestDisableTOTP_WithPassword(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	plainPassword := "SecretPass#1234"
	hash, err := crypto.HashPassword(plainPassword, crypto.DefaultHashParams())
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	user := db.User{
		ID:            uuid.New(),
		Email:         "disable_pw@example.com",
		PasswordHash:  hash,
		EmailVerified: true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	// Disable when not enrolled -> ErrTOTPNotEnrolled
	err = svc.DisableTOTP(context.Background(), user.ID, plainPassword, "")
	if !errors.Is(err, autherr.ErrTOTPNotEnrolled) {
		t.Fatalf("expected ErrTOTPNotEnrolled, got %v", err)
	}

	// Enroll & confirm
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Also create a challenge token to verify cascade deletion
	rawTok, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	// Disable with wrong password -> ErrInvalidCredentials
	err = svc.DisableTOTP(context.Background(), user.ID, "WrongPassword#9999", "")
	if !errors.Is(err, autherr.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// Disable with correct password -> success
	err = svc.DisableTOTP(context.Background(), user.ID, plainPassword, "")
	if err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}

	// Status should be false
	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false, got %v, err=%v", enabled, err)
	}

	// Records deleted
	if _, err := store.TOTP().GetSecretByUserID(context.Background(), user.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected totp_secret deleted, got err=%v", err)
	}
	tokSum := sha256.Sum256([]byte(rawTok))
	if _, err := store.TOTP().GetTwoFactorToken(context.Background(), tokSum[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected two_factor_token deleted, got err=%v", err)
	}
}

func TestDisableTOTP_WithCode(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "disable_code@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Generate fresh code for disabling in next time window (+1 step, within skew=1)
	now := time.Now().UTC()
	nextStepTime := time.Unix((now.Unix()/30+1)*30+5, 0).UTC()
	freshCode, err := ptotp.GenerateCode(resp.Secret, nextStepTime)
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}

	// Empty credentials -> ErrInvalidCredentials
	err = svc.DisableTOTP(context.Background(), user.ID, "", "")
	if !errors.Is(err, autherr.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on empty auth, got %v", err)
	}

	// Disable with valid TOTP code -> success
	err = svc.DisableTOTP(context.Background(), user.ID, "", freshCode)
	if err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}

	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false, got %v, err=%v", enabled, err)
	}
}

func TestDisableTOTP_BothCredentialsValid(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	plainPassword := "StrongPassword#2026"
	hash, err := crypto.HashPassword(plainPassword, crypto.DefaultHashParams())
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	user := db.User{
		ID:            uuid.New(),
		Email:         "both_auth@example.com",
		PasswordHash:  hash,
		EmailVerified: true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Disable with both valid password AND valid fresh code
	now := time.Now().UTC()
	nextStepTime := time.Unix((now.Unix()/30+1)*30+5, 0).UTC()
	freshCode, err := ptotp.GenerateCode(resp.Secret, nextStepTime)
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}

	err = svc.DisableTOTP(context.Background(), user.ID, plainPassword, freshCode)
	if err != nil {
		t.Fatalf("DisableTOTP failed with both valid credentials: %v", err)
	}

	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false, got %v, err=%v", enabled, err)
	}
}

func TestDisableTOTP_PreservesPasswordWhitespace(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	plainPassword := "  PasswordWithSpaces#2026!  "
	hash, err := crypto.HashPassword(plainPassword, crypto.DefaultHashParams())
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	user := db.User{
		ID:            uuid.New(),
		Email:         "whitespace_pass@example.com",
		PasswordHash:  hash,
		EmailVerified: true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Disable with exact password containing leading and trailing spaces
	err = svc.DisableTOTP(context.Background(), user.ID, plainPassword, "")
	if err != nil {
		t.Fatalf("DisableTOTP failed with whitespace password: %v", err)
	}

	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false, got %v, err=%v", enabled, err)
	}
}

func TestVerifyBackupCode_DualRateLimit(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "backup_rl@example.com", true)
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)

	ip := "10.0.0.1"
	_ = svc.VerifyBackupCode(context.Background(), user.ID, "INVALID1", ip)
	_ = svc.VerifyBackupCode(context.Background(), user.ID, "INVALID2", ip)

	err := svc.VerifyBackupCode(context.Background(), user.ID, "INVALID3", ip)
	if !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("expected ErrTOTPRateLimitExceeded, got %v", err)
	}
}

func TestNewService_InvalidCryptoConfig(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	tests := []struct {
		name    string
		cfg     config.TOTPConfig
		wantErr error
	}{
		{
			name:    "invalid encryption key",
			cfg:     config.TOTPConfig{EncryptionKey: "bad-key"},
			wantErr: autherr.ErrTOTPEncryptionKeyInvalid,
		},
		{
			name:    "empty key and keyring",
			cfg:     config.TOTPConfig{},
			wantErr: autherr.ErrTOTPEncryptionKeyInvalid,
		},
		{
			name:    "invalid keyring",
			cfg:     config.TOTPConfig{Keyring: "k1:not-base64"},
			wantErr: autherr.ErrTOTPKeyringInvalid,
		},
		{
			name:    "reserved legacy kid with encryption key",
			cfg:     config.TOTPConfig{EncryptionKey: validTestHexKey(), Keyring: "legacy:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
			wantErr: autherr.ErrTOTPKeyringInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc, err := NewServiceWithStore(store, tt.cfg, fastTestHashParams(), nil, nil)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
				t.Fatalf("err = %v, want CodeInvalidConfig", err)
			}
			if svc != nil {
				t.Fatalf("expected nil service, got %v", svc)
			}
		})
	}
}

func TestCanonicalServiceLifecycle_WithIPRateLimiting(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	plainPassword := "SecretPass#4321"
	hash, _ := crypto.HashPassword(plainPassword, crypto.DefaultHashParams())
	user := db.User{
		ID:            uuid.New(),
		Email:         "canonical_test@example.com",
		PasswordHash:  hash,
		EmailVerified: true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	limiter := ratelimit.NewLimiter(time.Minute, 2)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)

	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false, got %v, err=%v", enabled, err)
	}

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}

	code, _ := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if _, err := svc.ConfirmEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// VerifyCode enforces IP-tier rate limiting and resets both IP and user buckets on success.
	clientIP := "203.0.113.10"
	if err := svc.VerifyCode(context.Background(), user.ID, "000001", clientIP); !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
		t.Fatalf("expected ErrTOTPCodeInvalid on attempt 1, got %v", err)
	}
	driftCode, _ := ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(30*time.Second))
	if driftCode == code {
		driftCode, _ = ptotp.GenerateCode(resp.Secret, time.Now().UTC().Add(-30*time.Second))
	}
	if err := svc.VerifyCode(context.Background(), user.ID, driftCode, clientIP); err != nil {
		t.Fatalf("VerifyCode with clientIP failed: %v", err)
	}
	// After reset, two failed attempts from the same IP should be allowed before the 3rd is rate-limited.
	_ = svc.VerifyCode(context.Background(), uuid.New(), "000001", clientIP)
	_ = svc.VerifyCode(context.Background(), uuid.New(), "000002", clientIP)
	if err := svc.VerifyCode(context.Background(), uuid.New(), "000003", clientIP); !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("expected ErrTOTPRateLimitExceeded on 3rd attempt after reset, got %v", err)
	}

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}
	tok, err := svc.ValidateChallengeToken(context.Background(), rawToken)
	if err != nil || tok.UserID != user.ID {
		t.Fatalf("ValidateChallengeToken failed: tok=%+v, err=%v", tok, err)
	}

	consumedUser, err := svc.ConsumeChallengeToken(context.Background(), rawToken)
	if err != nil || consumedUser.ID != user.ID {
		t.Fatalf("ConsumeChallengeToken failed: user=%+v, err=%v", consumedUser, err)
	}

	if err := svc.DisableTOTP(context.Background(), user.ID, plainPassword, ""); err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}
}

func TestService_NilUUIDRejectedWithoutRateLimitBucket(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	limiter := ratelimit.NewLimiter(time.Minute, 1)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)
	ctx := context.Background()

	if _, err := svc.Enroll(ctx, uuid.Nil); !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("Enroll(Nil) = %v, want ErrUserNotFound", err)
	}
	if _, err := svc.CreateChallengeToken(ctx, uuid.Nil); !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("CreateChallengeToken(Nil) = %v, want ErrUserNotFound", err)
	}
	if err := svc.DisableTOTP(ctx, uuid.Nil, "pw", ""); !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("DisableTOTP(Nil) = %v, want ErrUserNotFound", err)
	}
	if enabled, err := svc.Status(ctx, uuid.Nil); enabled || !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("Status(Nil) = (%v, %v), want (false, ErrUserNotFound)", enabled, err)
	}

	// Repeated uuid.Nil calls must not share or exhaust a rate-limit bucket.
	for i := 0; i < 3; i++ {
		if _, err := svc.ConfirmEnrollment(ctx, uuid.Nil, "123456"); !errors.Is(err, autherr.ErrUserNotFound) {
			t.Fatalf("ConfirmEnrollment(Nil) iter %d = %v, want ErrUserNotFound", i, err)
		}
		if err := svc.VerifyCode(ctx, uuid.Nil, "123456", ""); !errors.Is(err, autherr.ErrUserNotFound) {
			t.Fatalf("VerifyCode(Nil) iter %d = %v, want ErrUserNotFound", i, err)
		}
		if err := svc.VerifyBackupCode(ctx, uuid.Nil, "ABCDEFGH", ""); !errors.Is(err, autherr.ErrUserNotFound) {
			t.Fatalf("VerifyBackupCode(Nil) iter %d = %v, want ErrUserNotFound", i, err)
		}
	}
}

func TestVerifyBackupCode_ConcurrentRedemption(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "backup_concurrency@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, ratelimit.NewLimiter(time.Minute, 100), nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	backupCodes, err := svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil || len(backupCodes) != 10 {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	targetCode := backupCodes[0]
	const concurrency = 10
	var (
		wg           sync.WaitGroup
		successCount atomic.Int32
		failCount    atomic.Int32
	)

	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			err := svc.VerifyBackupCode(context.Background(), user.ID, targetCode, "127.0.0.1")
			if err == nil {
				successCount.Add(1)
			} else if errors.Is(err, autherr.ErrBackupCodeInvalid) {
				failCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 {
		t.Fatalf("expected exactly 1 successful redemption, got %d", successCount.Load())
	}
	if failCount.Load() != concurrency-1 {
		t.Fatalf("expected %d failed redemptions, got %d", concurrency-1, failCount.Load())
	}

	// Subsequent redemption must fail
	err = svc.VerifyBackupCode(context.Background(), user.ID, targetCode, "127.0.0.1")
	if !errors.Is(err, autherr.ErrBackupCodeInvalid) {
		t.Fatalf("expected ErrBackupCodeInvalid after consumption, got %v", err)
	}
}

func TestRecordTokenAttempt_ConcurrentRace(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "token_race@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{
		EncryptionKey:        validTestHexKey(),
		ChallengeTokenTTL:    5 * time.Minute,
		MaxAttemptsPerWindow: 5,
	}, nil, nil)

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	const concurrency = 20
	var (
		wg             sync.WaitGroup
		exhaustedCount atomic.Int32
		incrementCount atomic.Int32
		invalidCount   atomic.Int32
	)

	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			_, err := svc.RecordTokenAttempt(context.Background(), rawToken)
			if err == nil {
				incrementCount.Add(1)
			} else if errors.Is(err, autherr.ErrTwoFactorMaxAttemptsExceeded) {
				exhaustedCount.Add(1)
			} else if errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
				invalidCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if exhaustedCount.Load() == 0 && invalidCount.Load() == 0 {
		t.Fatalf("expected at least one exhaustion or invalid error, got none")
	}

	// Token must be hard deleted
	_, err = svc.ValidateChallengeToken(context.Background(), rawToken)
	if !errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
		t.Fatalf("expected ErrTwoFactorTokenInvalid after exhaustion, got %v", err)
	}
}

func TestConsumeChallengeToken_DoubleSpend(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "consume_race@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	const concurrency = 5
	var (
		wg           sync.WaitGroup
		successCount atomic.Int32
		failCount    atomic.Int32
	)

	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			u, err := svc.ConsumeChallengeToken(context.Background(), rawToken)
			if err == nil && u != nil && u.ID == user.ID {
				successCount.Add(1)
			} else if errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
				failCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 {
		t.Fatalf("expected exactly 1 consume success, got %d", successCount.Load())
	}
	if failCount.Load() != concurrency-1 {
		t.Fatalf("expected %d failures, got %d", concurrency-1, failCount.Load())
	}
}

func TestDisableTOTP_CodeReplay(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "disable_replay@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, _ := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Code was already used to confirm enrollment -> replaying it in DisableTOTP should fail with ErrTOTPCodeReplayed
	err = svc.DisableTOTP(context.Background(), user.ID, "", code)
	if !errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed when reusing confirm code in DisableTOTP, got %v", err)
	}

	// Generate a new code for the next time window (+1 step, within skew=1)
	now := time.Now().UTC()
	nextStepTime := time.Unix((now.Unix()/30+1)*30+5, 0).UTC()
	newCode, _ := ptotp.GenerateCode(resp.Secret, nextStepTime)

	// Disable with valid fresh code
	err = svc.DisableTOTP(context.Background(), user.ID, "", newCode)
	if err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}

	// Code used to disable TOTP must be recorded in db.TOTPUsedCode to eliminate replay window
	newCodeHash := CodeHash(newCode, user.ID.String())
	used, err := store.TOTP().HasUsedCode(context.Background(), user.ID, newCodeHash, time.Now().Add(-1*time.Minute))
	if err != nil || !used {
		t.Fatalf("expected used code to be recorded in db.TOTPUsedCode, used=%v, err=%v", used, err)
	}
}

func TestConfirmEnrollment_RateLimiting(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "ratelimit_confirm@example.com", true)
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)

	_, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}

	// Attempt 1 with invalid code
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, "111111")
	if !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
		t.Fatalf("expected ErrTOTPCodeInvalid on attempt 1, got %v", err)
	}

	// Attempt 2 with invalid code
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, "222222")
	if !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
		t.Fatalf("expected ErrTOTPCodeInvalid on attempt 2, got %v", err)
	}

	// Attempt 3: Rate limit exceeded
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, "333333")
	if !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("expected ErrTOTPRateLimitExceeded on attempt 3, got %v", err)
	}
}

type mockTotpStoreWrapper struct {
	inner             db.TOTPStore
	recordUsedCodeErr error
}

var _ db.TOTPStore = (*mockTotpStoreWrapper)(nil)

func (m *mockTotpStoreWrapper) CreateSecret(ctx context.Context, secret *db.TOTPSecret) error {
	return m.inner.CreateSecret(ctx, secret)
}

func (m *mockTotpStoreWrapper) GetSecretByUserID(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	return m.inner.GetSecretByUserID(ctx, userID)
}

func (m *mockTotpStoreWrapper) GetSecretByUserIDExclusive(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	return m.inner.GetSecretByUserIDExclusive(ctx, userID)
}

func (m *mockTotpStoreWrapper) EnableSecret(ctx context.Context, secretID uuid.UUID, backupCodesJSON []byte) error {
	return m.inner.EnableSecret(ctx, secretID, backupCodesJSON)
}

func (m *mockTotpStoreWrapper) DeleteSecret(ctx context.Context, userID uuid.UUID) error {
	return m.inner.DeleteSecret(ctx, userID)
}

func (m *mockTotpStoreWrapper) DeleteUnconfirmedSecret(ctx context.Context, userID uuid.UUID) error {
	return m.inner.DeleteUnconfirmedSecret(ctx, userID)
}

func (m *mockTotpStoreWrapper) IsTOTPEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	return m.inner.IsTOTPEnabled(ctx, userID)
}

func (m *mockTotpStoreWrapper) UpdateBackupCodesCAS(ctx context.Context, userID uuid.UUID, expectedCodes, newCodes []string) (bool, error) {
	return m.inner.UpdateBackupCodesCAS(ctx, userID, expectedCodes, newCodes)
}

func (m *mockTotpStoreWrapper) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	return m.inner.ListSecretsForRewrap(ctx, afterID, limit)
}

func (m *mockTotpStoreWrapper) UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error) {
	return m.inner.UpdateSecretForRewrap(ctx, id, expectedCiphertext, newCiphertext, newKid)
}

func (m *mockTotpStoreWrapper) HasUsedCode(ctx context.Context, userID uuid.UUID, codeHash []byte, since time.Time) (bool, error) {
	return m.inner.HasUsedCode(ctx, userID, codeHash, since)
}

func (m *mockTotpStoreWrapper) RecordUsedCode(ctx context.Context, usedCode *db.TOTPUsedCode) error {
	if m.recordUsedCodeErr != nil {
		return m.recordUsedCodeErr
	}
	return m.inner.RecordUsedCode(ctx, usedCode)
}

func (m *mockTotpStoreWrapper) PruneUsedCodes(ctx context.Context, userID uuid.UUID, before time.Time) error {
	return m.inner.PruneUsedCodes(ctx, userID, before)
}

func (m *mockTotpStoreWrapper) CreateTwoFactorToken(ctx context.Context, token *db.TwoFactorToken) error {
	return m.inner.CreateTwoFactorToken(ctx, token)
}

func (m *mockTotpStoreWrapper) GetTwoFactorToken(ctx context.Context, tokenHash []byte) (*db.TwoFactorToken, error) {
	return m.inner.GetTwoFactorToken(ctx, tokenHash)
}

func (m *mockTotpStoreWrapper) IncrementTwoFactorAttempts(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (int, error) {
	return m.inner.IncrementTwoFactorAttempts(ctx, tokenHash, maxAttempts, now)
}

func (m *mockTotpStoreWrapper) ConsumeTwoFactorToken(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (bool, error) {
	return m.inner.ConsumeTwoFactorToken(ctx, tokenHash, maxAttempts, now)
}

func (m *mockTotpStoreWrapper) DeleteTwoFactorToken(ctx context.Context, id uuid.UUID) (int64, error) {
	return m.inner.DeleteTwoFactorToken(ctx, id)
}

func (m *mockTotpStoreWrapper) DeleteTwoFactorTokensByUserID(ctx context.Context, userID uuid.UUID) error {
	return m.inner.DeleteTwoFactorTokensByUserID(ctx, userID)
}

func (m *mockTotpStoreWrapper) DeleteExpiredTwoFactorTokens(ctx context.Context, now time.Time) (int64, error) {
	return m.inner.DeleteExpiredTwoFactorTokens(ctx, now)
}

type mockStoreWrapper struct {
	inner       db.Store
	totpWrapper *mockTotpStoreWrapper
}

var _ db.Store = (*mockStoreWrapper)(nil)

func (m *mockStoreWrapper) Users() db.UserStore { return m.inner.Users() }

func (m *mockStoreWrapper) Sessions() db.SessionStore { return m.inner.Sessions() }

func (m *mockStoreWrapper) VerificationTokens() db.VerificationTokenStore {
	return m.inner.VerificationTokens()
}

func (m *mockStoreWrapper) PasswordResetTokens() db.PasswordResetTokenStore {
	return m.inner.PasswordResetTokens()
}

func (m *mockStoreWrapper) OAuthAccounts() db.OAuthAccountStore { return m.inner.OAuthAccounts() }

func (m *mockStoreWrapper) TOTP() db.TOTPStore {
	return m.totpWrapper
}

func (m *mockStoreWrapper) ClaimedEmails() db.ClaimedEmailStore     { return m.inner.ClaimedEmails() }
func (m *mockStoreWrapper) AuditLogs() db.AuditLogStore             { return m.inner.AuditLogs() }
func (m *mockStoreWrapper) WebAuthn() db.WebAuthnStore              { return m.inner.WebAuthn() }
func (m *mockStoreWrapper) MagicLinkTokens() db.MagicLinkTokenStore { return m.inner.MagicLinkTokens() }

func (m *mockStoreWrapper) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return fn(m)
}

func (m *mockStoreWrapper) Ping(ctx context.Context) error { return m.inner.Ping(ctx) }

func (m *mockStoreWrapper) Close() error { return m.inner.Close() }

func TestVerifyCode_StorageErrorNotMaskedAsReplay(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "storage_err_verify@example.com", true)
	totpMock := &mockTotpStoreWrapper{inner: store.TOTP()}
	wrappedStore := &mockStoreWrapper{inner: store, totpWrapper: totpMock}
	svc := mustNewService(t, wrappedStore, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}

	// Next code window
	nextCode, err := ptotp.GenerateCode(resp.Secret, time.Now().Add(30*time.Second).UTC())
	if err != nil {
		t.Fatalf("GenerateCode for next window failed: %v", err)
	}

	// 1. Simulate non-duplicate storage error (e.g. context deadline exceeded)
	transientErr := errors.New("transient network failure connecting to db")
	totpMock.recordUsedCodeErr = transientErr

	err = svc.VerifyCode(context.Background(), user.ID, nextCode, "127.0.0.1")
	if errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("critical error: non-duplicate storage error was masked as ErrTOTPCodeReplayed")
	}
	if !errors.Is(err, transientErr) {
		t.Fatalf("expected transientErr, got %v", err)
	}

	// 2. Clear mock error -> now verify succeeds
	totpMock.recordUsedCodeErr = nil
	err = svc.VerifyCode(context.Background(), user.ID, nextCode, "127.0.0.1")
	if err != nil {
		t.Fatalf("VerifyCode failed after clearing mock storage error: %v", err)
	}

	// 3. Immediate replay must correctly yield ErrTOTPCodeReplayed
	err = svc.VerifyCode(context.Background(), user.ID, nextCode, "127.0.0.1")
	if !errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed on replay, got %v", err)
	}
}

func TestConfirmEnrollment_StorageErrorNotMaskedAsReplay(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "storage_err_confirm@example.com", true)
	totpMock := &mockTotpStoreWrapper{inner: store.TOTP()}
	wrappedStore := &mockStoreWrapper{inner: store, totpWrapper: totpMock}
	svc := mustNewService(t, wrappedStore, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}

	transientErr := errors.New("database context deadline exceeded")
	totpMock.recordUsedCodeErr = transientErr

	_, err = svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if errors.Is(err, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("critical error: non-duplicate storage error was masked as ErrTOTPCodeReplayed")
	}
	if !errors.Is(err, transientErr) {
		t.Fatalf("expected transientErr, got %v", err)
	}
}

func TestConsumeChallengeToken_ExhaustedAndExpired(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "consume_exhausted@example.com", true)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey(), MaxAttemptsPerWindow: 3}, nil, nil)

	// Test 1: Exhausted token cannot be consumed
	rawToken, err := svc.CreateChallengeToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("CreateChallengeToken failed: %v", err)
	}

	for i := 0; i < 3; i++ {
		_, _ = svc.RecordTokenAttempt(context.Background(), rawToken)
	}

	consumedUser, err := svc.ConsumeChallengeToken(context.Background(), rawToken)
	if consumedUser != nil || err == nil {
		t.Fatalf("expected error consuming exhausted token, got user=%v, err=nil", consumedUser)
	}

	// Test 2: Expired token cannot be consumed
	tokenHash := sha256.Sum256([]byte("expired_token_literal"))
	expiredTok := &db.TwoFactorToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: tokenHash[:],
		ExpiresAt: time.Now().UTC().Add(-5 * time.Minute),
		Attempts:  0,
	}
	if err := store.TOTP().CreateTwoFactorToken(context.Background(), expiredTok); err != nil {
		t.Fatalf("CreateTwoFactorToken failed: %v", err)
	}

	consumedUser, err = svc.ConsumeChallengeToken(context.Background(), "expired_token_literal")
	if consumedUser != nil || !errors.Is(err, autherr.ErrTwoFactorTokenExpired) {
		t.Fatalf("expected ErrTwoFactorTokenExpired, got user=%v, err=%v", consumedUser, err)
	}
}

// TestVerifyCode_LegacySecretRowRejected proves a row written by the AES-only
// implementation never verifies a live code.
func TestVerifyCode_LegacySecretRowRejected(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)
	user := createTestUser(t, store, "legacy-enabled@example.com", true)

	record := db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          user.ID,
		EncryptedSecret: readLegacyFixture(t, "legacy_secret.hex"),
		BackupCodes:     []byte("[]"),
		Enabled:         true,
	}
	if err := svc.(*totpService).store.TOTP().CreateSecret(context.Background(), &record); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	code, err := ptotp.GenerateCode(legacyFixtureSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	if err := svc.VerifyCode(context.Background(), user.ID, code, ""); err == nil {
		t.Fatal("VerifyCode on a non-envelope row succeeded")
	}
}

// TestConfirmEnrollment_LegacyPendingRowRejected proves the pending-enrolment
// read path never opens a pre-envelope blob.
func TestConfirmEnrollment_LegacyPendingRowRejected(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)
	user := createTestUser(t, store, "legacy-pending@example.com", true)

	record := db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          user.ID,
		EncryptedSecret: readLegacyFixture(t, "legacy_secret_brace.hex"),
		BackupCodes:     []byte("[]"),
		Enabled:         false,
	}
	if err := svc.(*totpService).store.TOTP().CreateSecret(context.Background(), &record); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	code, err := ptotp.GenerateCode(legacyFixtureSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	backupCodes, err := svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err == nil {
		t.Fatalf("ConfirmEnrollment on a non-envelope row succeeded with %d backup codes", len(backupCodes))
	}
}

// TestEnroll_WritesOwnerBoundEnvelope proves new enrolments never write the
// legacy layout and bind the row to its owner.
func TestEnroll_WritesOwnerBoundEnvelope(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil, nil)
	user := createTestUser(t, store, "envelope-write@example.com", true)
	other := createTestUser(t, store, "envelope-other@example.com", true)

	if _, err := svc.Enroll(context.Background(), user.ID); err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	record, err := svc.(*totpService).store.TOTP().GetSecretByUserID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load pending row: %v", err)
	}

	var envelope map[string]any
	if err := json.Unmarshal(record.EncryptedSecret, &envelope); err != nil {
		t.Fatalf("new enrolment is not an envelope: %v", err)
	}
	if envelope["kid"] != legacyKeyID {
		t.Errorf("enrolment kid = %v, want %q", envelope["kid"], legacyKeyID)
	}

	// The ciphertext opens for its owner only.
	crypt, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	if _, err := crypt.Decrypt(other.ID, record.EncryptedSecret); err == nil {
		t.Fatal("enrolment row opened for another user; AAD binding is missing")
	}
}

func TestNewServiceWithStore_TypedNilLimiter(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	var typedNilLimiter *ratelimit.Limiter
	svc, err := NewServiceWithStore(store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, fastTestHashParams(), typedNilLimiter, nil)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}

	user := createTestUser(t, store, "typed-nil-limiter@example.com", true)
	enrollResp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	code, err := ptotp.GenerateCode(enrollResp.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.ConfirmEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("ConfirmEnrollment with typed-nil limiter: %v", err)
	}

	code2, err := ptotp.GenerateCode(enrollResp.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatalf("GenerateCode 2: %v", err)
	}
	if err := svc.VerifyCode(context.Background(), user.ID, code2, "127.0.0.1"); err != nil {
		t.Fatalf("VerifyCode with typed-nil limiter: %v", err)
	}
}

func TestNewServiceWithStore_NilLimiterDefaultsToConfiguredLimit(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "nil-limiter-default@example.com", true)
	cfg := config.TOTPConfig{
		EncryptionKey:        validTestHexKey(),
		MaxAttemptsPerWindow: 2,
		AttemptWindow:        time.Minute,
	}
	svc := mustNewService(t, store, cfg, nil, nil)
	if concrete := svc.(*totpService); concrete.limiter == nil {
		t.Fatal("nil limiter stored; want secure default limiter")
	}

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.ConfirmEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("ConfirmEnrollment: %v", err)
	}

	for i := 0; i < 2; i++ {
		if err := svc.VerifyCode(context.Background(), user.ID, "invalid", ""); !errors.Is(err, autherr.ErrTOTPCodeInvalid) {
			t.Fatalf("attempt %d: err = %v, want ErrTOTPCodeInvalid", i+1, err)
		}
	}
	if err := svc.VerifyCode(context.Background(), user.ID, "invalid", ""); !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("attempt 3: err = %v, want ErrTOTPRateLimitExceeded", err)
	}
}

func TestNewServiceWithStore_InvalidBackupHashParams(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	svc, err := NewServiceWithStore(
		store,
		config.TOTPConfig{EncryptionKey: validTestHexKey()},
		crypto.HashParams{},
		nil,
		nil,
	)
	if svc != nil {
		t.Fatalf("expected nil service, got %v", svc)
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
		t.Fatalf("err = %v, want CodeInvalidConfig", err)
	}
	if !errors.Is(err, crypto.ErrInvalidHashParams) {
		t.Fatalf("err = %v, want wrapping ErrInvalidHashParams", err)
	}
}

func TestService_BackupCodeHashingUsesProvidedHashParams(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	user := createTestUser(t, store, "backup-params@example.com", true)
	params := crypto.HashParams{
		Memory:      32768,
		Time:        2,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
	svc, err := NewServiceWithStore(
		store,
		config.TOTPConfig{EncryptionKey: validTestHexKey()},
		params,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}

	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	backupCodes, err := svc.ConfirmEnrollment(context.Background(), user.ID, code)
	if err != nil {
		t.Fatalf("ConfirmEnrollment: %v", err)
	}

	record, err := store.TOTP().GetSecretByUserID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("GetSecretByUserID: %v", err)
	}
	var hashes []string
	if err := json.Unmarshal(record.BackupCodes, &hashes); err != nil {
		t.Fatalf("unmarshal backup codes: %v", err)
	}
	if len(hashes) != BackupCodeCount {
		t.Fatalf("got %d backup code hashes, want %d", len(hashes), BackupCodeCount)
	}
	wantParams := fmt.Sprintf("m=%d,t=%d,p=%d", params.Memory, params.Time, params.Parallelism)
	for _, hash := range hashes {
		parts := strings.Split(hash, "$")
		if len(parts) != 6 || parts[3] != wantParams {
			t.Fatalf("backup code hash params = %q, want %q", parts[3:min(len(parts), 4)], wantParams)
		}
	}
	if err := svc.VerifyBackupCode(context.Background(), user.ID, backupCodes[0], ""); err != nil {
		t.Fatalf("VerifyBackupCode: %v", err)
	}
}

func TestDisableTOTP_RateLimitExceeded(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	plainPassword := "SecretPass#5678"
	hash, err := crypto.HashPassword(plainPassword, crypto.DefaultHashParams())
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := db.User{
		ID:            uuid.New(),
		Email:         "disable_ratelimit@example.com",
		PasswordHash:  hash,
		EmailVerified: true,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := store.Users().Create(context.Background(), &user); err != nil {
		t.Fatalf("Create user: %v", err)
	}

	limiter := ratelimit.NewLimiter(time.Minute, 2)
	svc := mustNewService(t, store, config.TOTPConfig{EncryptionKey: validTestHexKey()}, limiter, nil)
	resp, err := svc.Enroll(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	code, err := ptotp.GenerateCode(resp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.ConfirmEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("ConfirmEnrollment: %v", err)
	}

	for i := 0; i < 2; i++ {
		if err := svc.DisableTOTP(context.Background(), user.ID, "WrongPassword#9999", ""); !errors.Is(err, autherr.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	// Correct password must not be reached once the limiter is exceeded.
	if err := svc.DisableTOTP(context.Background(), user.ID, plainPassword, ""); !errors.Is(err, autherr.ErrTOTPRateLimitExceeded) {
		t.Fatalf("attempt 3: err = %v, want ErrTOTPRateLimitExceeded", err)
	}
	concrete := svc.(*totpService)
	if d := concrete.RetryAfter(user.ID); d <= 0 || d > time.Minute {
		t.Fatalf("RetryAfter(exhausted user) = %v, want 0 < d <= 1m", d)
	}
	if d := concrete.RetryAfter(uuid.New()); d != 0 {
		t.Fatalf("RetryAfter(fresh user) = %v, want 0", d)
	}
	if d := concrete.RetryAfter(uuid.Nil); d != 0 {
		t.Fatalf("RetryAfter(nil user) = %v, want 0", d)
	}
	if _, err := store.TOTP().GetSecretByUserID(context.Background(), user.ID); err != nil {
		t.Fatalf("secret deleted despite rate limit: %v", err)
	}
	enabled, err := svc.Status(context.Background(), user.ID)
	if err != nil || !enabled {
		t.Fatalf("expected enabled=true, got enabled=%v err=%v", enabled, err)
	}
}
