package totp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/dberror"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
)

// EnrollmentResponse contains the provisioning details returned when a user initiates TOTP enrollment.
type EnrollmentResponse struct {
	Secret      string   `json:"secret"`
	OTPURI      string   `json:"otp_uri"`
	QRCode      string   `json:"qr_code"`
	BackupCodes []string `json:"backup_codes,omitempty"`
}

// Limiter represents the rate limiter contract consumed by Service.
// *ratelimit.Limiter implements this interface.
type Limiter interface {
	// Allow reports whether a request for key is within the rate limit.
	Allow(key string) bool
	// Reset clears the rate-limit state for key.
	Reset(key string)
}

// Service defines the core business logic operations for TOTP two-factor authentication.
type Service interface {
	// Enroll generates a pending TOTP secret, otpauth URI, and QR code for userID.
	Enroll(ctx context.Context, userID uuid.UUID) (*EnrollmentResponse, error)
	// ConfirmEnrollment verifies the setup code, enables TOTP, and returns plaintext backup codes.
	ConfirmEnrollment(ctx context.Context, userID uuid.UUID, code string) ([]string, error)
	// CreateChallengeToken issues a short-lived two-factor challenge token for userID.
	CreateChallengeToken(ctx context.Context, userID uuid.UUID) (string, error)
	// ValidateChallengeToken checks a raw challenge token without consuming it.
	ValidateChallengeToken(ctx context.Context, rawToken string) (*db.TwoFactorToken, error)
	// RecordTokenAttempt increments the failed attempt counter for a challenge token.
	RecordTokenAttempt(ctx context.Context, rawToken string) (int, error)
	// VerifyCode validates a 6-digit TOTP code for userID with replay and rate-limit enforcement.
	VerifyCode(ctx context.Context, userID uuid.UUID, code, clientIP string) error
	// VerifyBackupCode validates and consumes a single-use backup code for userID.
	VerifyBackupCode(ctx context.Context, userID uuid.UUID, backupCode, clientIP string) error
	// ConsumeChallengeToken validates and atomically consumes a challenge token, returning the user.
	ConsumeChallengeToken(ctx context.Context, rawToken string) (*db.UserView, error)
	// DisableTOTP verifies either the user's password or TOTP code before removing TOTP enrollment.
	DisableTOTP(ctx context.Context, userID uuid.UUID, password, code string) error
	// Status reports whether TOTP is enabled for userID.
	Status(ctx context.Context, userID uuid.UUID) (bool, error)
	// RetryAfter returns the duration until userID may retry after a
	// rate-limit rejection, or 0 when the limiter cannot report one.
	RetryAfter(userID uuid.UUID) time.Duration
}

type totpService struct {
	store          db.TwoFactorStore
	cfg            config.TOTPConfig
	crypto         *Crypto
	backupHasher   backupCodeHasher
	limiter        Limiter
	logger         *slog.Logger
	hookDispatcher *hooks.Dispatcher
}

// SetHookDispatcher configures the lifecycle hook dispatcher for this service.
func (s *totpService) SetHookDispatcher(d *hooks.Dispatcher) {
	s.hookDispatcher = d
}

// NewServiceWithStore constructs a Service instance backed by db.TwoFactorStore.
// hashParams sets the Argon2id parameters for backup-code hashing and
// verification; invalid parameters return CodeInvalidConfig.
func NewServiceWithStore(
	store db.TwoFactorStore,
	cfg config.TOTPConfig,
	hashParams crypto.HashParams,
	limiter Limiter,
	logger *slog.Logger,
) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
	}
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "go-auth"
	}
	if cfg.ChallengeTokenTTL <= 0 {
		cfg.ChallengeTokenTTL = 10 * time.Minute
	}
	if cfg.MaxAttemptsPerWindow <= 0 {
		cfg.MaxAttemptsPerWindow = 5
	}
	if cfg.AttemptWindow <= 0 {
		cfg.AttemptWindow = 5 * time.Minute
	}
	if nilcheck.IsNil(limiter) {
		limiter = ratelimit.NewLimiter(cfg.AttemptWindow, cfg.MaxAttemptsPerWindow)
	}

	crypt, err := NewCrypto(cfg)
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInvalidConfig, "invalid totp crypto configuration")
	}

	hasher, err := newBackupCodeHasher(hashParams)
	if err != nil {
		return nil, autherr.WrapOverride(err, autherr.CodeInvalidConfig, "invalid backup code hash configuration")
	}

	return &totpService{
		store:        store,
		cfg:          cfg,
		crypto:       crypt,
		backupHasher: hasher,
		limiter:      limiter,
		logger:       logger,
	}, nil
}

// Enroll initiates TOTP setup for a user.
func (s *totpService) Enroll(ctx context.Context, userID uuid.UUID) (*EnrollmentResponse, error) {
	if userID == uuid.Nil {
		return nil, autherr.ErrUserNotFound
	}

	user, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrUserNotFound
		}
		return nil, err
	}

	if !user.EmailVerified {
		return nil, autherr.ErrEmailNotVerified
	}

	existing, err := s.store.TOTP().GetSecretByUserID(ctx, userID)
	if err == nil {
		if existing.Enabled {
			return nil, autherr.ErrTOTPAlreadyEnabled
		}
		// Clear pending unconfirmed secret to allow idempotency/retry
		if err := s.store.TOTP().DeleteUnconfirmedSecret(ctx, userID); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, autherr.ErrNotFound) {
		return nil, err
	}

	key, err := GenerateKey(s.cfg.Issuer, user.Email)
	if err != nil {
		return nil, err
	}

	encSecret, err := s.crypto.Encrypt(userID, []byte(key.Secret()))
	if err != nil {
		return nil, err
	}

	qrCode, err := GenerateQRCodeDataURI(key, 200, 200)
	if err != nil {
		return nil, err
	}

	secretRecord := db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          userID,
		EncryptedSecret: encSecret,
		BackupCodes:     []byte("[]"),
		Enabled:         false,
	}
	if err := s.store.TOTP().CreateSecret(ctx, &secretRecord); err != nil {
		return nil, err
	}

	return &EnrollmentResponse{
		Secret: key.Secret(),
		OTPURI: key.URL(),
		QRCode: qrCode,
	}, nil
}

// ConfirmEnrollment verifies the initial code, enables TOTP, and returns 10 backup codes.
func (s *totpService) ConfirmEnrollment(ctx context.Context, userID uuid.UUID, code string) ([]string, error) {
	if userID != uuid.Nil && s.limiter != nil {
		if !s.limiter.Allow(ratelimit.TOTPUserKey(userID.String())) {
			return nil, autherr.ErrTOTPRateLimitExceeded
		}
	}

	if userID == uuid.Nil {
		return nil, autherr.ErrUserNotFound
	}

	pending, err := s.store.TOTP().GetSecretByUserID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrTOTPNotEnrolled
		}
		return nil, err
	}
	if pending.Enabled {
		return nil, autherr.ErrTOTPAlreadyEnabled
	}

	rawSecretBytes, err := s.crypto.Decrypt(userID, pending.EncryptedSecret)
	if err != nil {
		return nil, err
	}

	trimmedCode := strings.TrimSpace(code)
	valid, err := ValidateCode(trimmedCode, string(rawSecretBytes))
	if err != nil || !valid {
		return nil, autherr.ErrTOTPCodeInvalid
	}

	codeHash := CodeHash(trimmedCode, userID.String())
	cutoff := time.Now().Add(-90 * time.Second)
	used, err := s.store.TOTP().HasUsedCode(ctx, userID, codeHash, cutoff)
	if err != nil {
		return nil, err
	}
	if used {
		return nil, autherr.ErrTOTPCodeReplayed
	}

	backupCodes, err := GenerateBackupCodes()
	if err != nil {
		return nil, err
	}

	hashedCodesJSON, err := s.backupHasher.hashCodes(backupCodes)
	if err != nil {
		return nil, err
	}

	// Prune expired replay records outside the transaction to avoid InnoDB gap-lock deadlocks with RecordUsedCode.
	if err := s.store.TOTP().PruneUsedCodes(ctx, userID, cutoff); err != nil {
		return nil, err
	}

	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		usedRecord := db.TOTPUsedCode{
			ID:       uuid.New(),
			UserID:   userID,
			CodeHash: codeHash,
			UsedAt:   time.Now(),
		}
		if err := txStore.TOTP().RecordUsedCode(ctx, &usedRecord); err != nil {
			if isTOTPReplayError(err) {
				return autherr.ErrTOTPCodeReplayed
			}
			return err
		}

		return txStore.TOTP().EnableSecret(ctx, pending.ID, hashedCodesJSON)
	})
	if err != nil {
		return nil, err
	}

	if s.limiter != nil && userID != uuid.Nil {
		s.limiter.Reset(ratelimit.TOTPUserKey(userID.String()))
	}

	s.logger.InfoContext(ctx, "totp enrollment confirmed", slog.String("event", "totp_confirmed"), slog.String("user_id", userID.String()))

	_ = s.hookDispatcher.OnTOTPEnabled(ctx, hooks.Event{UserID: userID.String()})
	return backupCodes, nil
}

// CreateChallengeToken generates and persists an ephemeral challenge token.
func (s *totpService) CreateChallengeToken(ctx context.Context, userID uuid.UUID) (string, error) {
	if userID == uuid.Nil {
		return "", autherr.ErrUserNotFound
	}

	_, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return "", autherr.ErrUserNotFound
		}
		return "", err
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("totp: failed to generate token entropy: %w", err)
	}
	rawToken := hex.EncodeToString(tokenBytes)

	tokenHash := sha256.Sum256([]byte(rawToken))

	ttl := s.cfg.ChallengeTokenTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	expiresAt := time.Now().Add(ttl)

	tokenRecord := db.TwoFactorToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: tokenHash[:],
		ExpiresAt: expiresAt,
		Attempts:  0,
	}
	if err := s.store.TOTP().CreateTwoFactorToken(ctx, &tokenRecord); err != nil {
		return "", err
	}

	return rawToken, nil
}

// ValidateChallengeToken verifies challenge token validity without destroying it.
func (s *totpService) ValidateChallengeToken(ctx context.Context, rawToken string) (*db.TwoFactorToken, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, autherr.ErrTwoFactorTokenInvalid
	}

	tokenHash := sha256.Sum256([]byte(rawToken))

	token, err := s.store.TOTP().GetTwoFactorToken(ctx, tokenHash[:])
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrTwoFactorTokenInvalid
		}
		return nil, err
	}

	if time.Now().After(token.ExpiresAt) {
		_, _ = s.store.TOTP().DeleteTwoFactorToken(ctx, token.ID)
		return nil, autherr.ErrTwoFactorTokenExpired
	}

	maxAttempts := s.cfg.MaxAttemptsPerWindow
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if token.Attempts >= maxAttempts {
		_, _ = s.store.TOTP().DeleteTwoFactorToken(ctx, token.ID)
		return nil, autherr.ErrTwoFactorMaxAttemptsExceeded
	}

	return token, nil
}

// RecordTokenAttempt atomically increments the attempt counter on a challenge token.
func (s *totpService) RecordTokenAttempt(ctx context.Context, rawToken string) (int, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return 0, autherr.ErrTwoFactorTokenInvalid
	}

	tokenHash := sha256.Sum256([]byte(rawToken))
	maxAttempts := s.cfg.MaxAttemptsPerWindow
	if maxAttempts <= 0 {
		maxAttempts = 5
	}

	return s.store.TOTP().IncrementTwoFactorAttempts(ctx, tokenHash[:], maxAttempts, time.Now().UTC())
}

// VerifyCode verifies a TOTP code against the user's active secret.
func (s *totpService) VerifyCode(ctx context.Context, userID uuid.UUID, code, clientIP string) error {
	if clientIP != "" && s.limiter != nil {
		if !s.limiter.Allow(ratelimit.TOTPIPKey(clientIP)) {
			return autherr.ErrTOTPRateLimitExceeded
		}
	}
	if userID != uuid.Nil && s.limiter != nil {
		if !s.limiter.Allow(ratelimit.TOTPUserKey(userID.String())) {
			return autherr.ErrTOTPRateLimitExceeded
		}
	}

	if userID == uuid.Nil {
		return autherr.ErrUserNotFound
	}

	secretRecord, err := s.store.TOTP().GetSecretByUserID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return autherr.ErrTOTPNotEnrolled
		}
		return err
	}
	if !secretRecord.Enabled {
		return autherr.ErrTOTPNotEnrolled
	}

	trimmedCode := strings.TrimSpace(code)
	codeHash := CodeHash(trimmedCode, userID.String())

	cutoff := time.Now().Add(-90 * time.Second)
	used, err := s.store.TOTP().HasUsedCode(ctx, userID, codeHash, cutoff)
	if err != nil {
		return err
	}
	if used {
		return autherr.ErrTOTPCodeReplayed
	}

	rawSecretBytes, err := s.crypto.Decrypt(userID, secretRecord.EncryptedSecret)
	if err != nil {
		return err
	}

	valid, err := ValidateCode(trimmedCode, string(rawSecretBytes))
	if err != nil || !valid {
		return autherr.ErrTOTPCodeInvalid
	}

	// Prune expired replay records outside the transaction to avoid InnoDB gap-lock deadlocks with RecordUsedCode.
	if err := s.store.TOTP().PruneUsedCodes(ctx, userID, cutoff); err != nil {
		return err
	}

	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		usedRecord := db.TOTPUsedCode{
			ID:       uuid.New(),
			UserID:   userID,
			CodeHash: codeHash,
			UsedAt:   time.Now(),
		}
		if err := txStore.TOTP().RecordUsedCode(ctx, &usedRecord); err != nil {
			if isTOTPReplayError(err) {
				return autherr.ErrTOTPCodeReplayed
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}

	if s.limiter != nil {
		if clientIP != "" {
			s.limiter.Reset(ratelimit.TOTPIPKey(clientIP))
		}
		if userID != uuid.Nil {
			s.limiter.Reset(ratelimit.TOTPUserKey(userID.String()))
		}
	}

	s.logger.InfoContext(ctx, "totp code verified", slog.String("event", "totp_verified"), slog.String("user_id", userID.String()))

	_ = s.hookDispatcher.OnTOTPVerified(ctx, hooks.Event{UserID: userID.String(), IP: clientIP})
	return nil
}

// ConsumeChallengeToken hard-deletes the token and returns the associated user.
func (s *totpService) ConsumeChallengeToken(ctx context.Context, rawToken string) (*db.UserView, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, autherr.ErrTwoFactorTokenInvalid
	}

	tokenHash := sha256.Sum256([]byte(rawToken))

	token, err := s.store.TOTP().GetTwoFactorToken(ctx, tokenHash[:])
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrTwoFactorTokenInvalid
		}
		return nil, err
	}

	maxAttempts := s.cfg.MaxAttemptsPerWindow
	if maxAttempts <= 0 {
		maxAttempts = 5
	}

	now := time.Now().UTC()
	if now.After(token.ExpiresAt) {
		_, _ = s.store.TOTP().DeleteTwoFactorToken(ctx, token.ID)
		return nil, autherr.ErrTwoFactorTokenExpired
	}
	if token.Attempts >= maxAttempts {
		_, _ = s.store.TOTP().DeleteTwoFactorToken(ctx, token.ID)
		return nil, autherr.ErrTwoFactorMaxAttemptsExceeded
	}

	consumed, err := s.store.TOTP().ConsumeTwoFactorToken(ctx, tokenHash[:], maxAttempts, now)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, autherr.ErrTwoFactorTokenInvalid
	}

	user, err := s.store.Users().GetByID(ctx, token.UserID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrUserNotFound
		}
		return nil, err
	}

	return user.View(), nil
}

// VerifyBackupCode validates and consumes a backup code.
func (s *totpService) VerifyBackupCode(ctx context.Context, userID uuid.UUID, backupCode, clientIP string) error {
	if clientIP != "" && s.limiter != nil {
		if !s.limiter.Allow(ratelimit.TOTPIPKey(clientIP)) {
			return autherr.ErrTOTPRateLimitExceeded
		}
	}
	if userID != uuid.Nil && s.limiter != nil {
		if !s.limiter.Allow(ratelimit.TOTPUserKey(userID.String())) {
			return autherr.ErrTOTPRateLimitExceeded
		}
	}

	if userID == uuid.Nil {
		return autherr.ErrUserNotFound
	}

	trimmedCode := strings.TrimSpace(backupCode)
	if trimmedCode == "" {
		return autherr.ErrBackupCodeInvalid
	}

	err := s.store.Transaction(ctx, func(txStore db.Store) error {
		secretRecord, err := txStore.TOTP().GetSecretByUserIDExclusive(ctx, userID)
		if err != nil {
			if errors.Is(err, autherr.ErrNotFound) {
				return autherr.ErrTOTPNotEnrolled
			}
			return err
		}

		var currentCodes []string
		if err := json.Unmarshal(secretRecord.BackupCodes, &currentCodes); err != nil {
			return err
		}

		updatedJSON, matched, err := s.backupHasher.verifyAndConsume(secretRecord.BackupCodes, trimmedCode)
		if err != nil {
			return err
		}
		if !matched {
			return autherr.ErrBackupCodeInvalid
		}

		var updatedCodes []string
		if err := json.Unmarshal(updatedJSON, &updatedCodes); err != nil {
			return err
		}

		ok, err := txStore.TOTP().UpdateBackupCodesCAS(ctx, userID, currentCodes, updatedCodes)
		if err != nil {
			return err
		}
		if !ok {
			return autherr.ErrBackupCodeInvalid
		}

		return nil
	})
	if err != nil {
		return err
	}

	if s.limiter != nil {
		if clientIP != "" {
			s.limiter.Reset(ratelimit.TOTPIPKey(clientIP))
		}
		if userID != uuid.Nil {
			s.limiter.Reset(ratelimit.TOTPUserKey(userID.String()))
		}
	}

	s.logger.InfoContext(ctx, "backup code consumed", slog.String("event", "backup_code_used"), slog.String("user_id", userID.String()))

	_ = s.hookDispatcher.OnTOTPVerified(ctx, hooks.Event{UserID: userID.String(), IP: clientIP})
	return nil
}

// DisableTOTP verifies user credentials and removes 2FA configuration.
func (s *totpService) DisableTOTP(ctx context.Context, userID uuid.UUID, password, code string) error {
	if userID == uuid.Nil {
		return autherr.ErrUserNotFound
	}
	if !s.limiter.Allow(ratelimit.TOTPUserKey(userID.String())) {
		return autherr.ErrTOTPRateLimitExceeded
	}

	user, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return autherr.ErrUserNotFound
		}
		return err
	}

	secretRecord, err := s.store.TOTP().GetSecretByUserID(ctx, userID)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return autherr.ErrTOTPNotEnrolled
		}
		return err
	}
	if !secretRecord.Enabled {
		return autherr.ErrTOTPNotEnrolled
	}

	trimmedCode := strings.TrimSpace(code)
	if password == "" && trimmedCode == "" {
		return autherr.ErrInvalidCredentials
	}

	var authed bool
	if password != "" {
		match, err := crypto.VerifyPassword(password, user.PasswordHash)
		if err == nil && match {
			authed = true
		}
	}

	var codeUsed bool
	var codeHash []byte
	if !authed && trimmedCode != "" {
		rawSecretBytes, err := s.crypto.Decrypt(userID, secretRecord.EncryptedSecret)
		if err == nil {
			valid, err := ValidateCode(trimmedCode, string(rawSecretBytes))
			if err == nil && valid {
				codeHash = CodeHash(trimmedCode, userID.String())
				cutoff := time.Now().Add(-90 * time.Second)
				used, err := s.store.TOTP().HasUsedCode(ctx, userID, codeHash, cutoff)
				if err != nil {
					return err
				}
				if used {
					return autherr.ErrTOTPCodeReplayed
				}
				authed = true
				codeUsed = true
			}
		}
	}

	if !authed {
		return autherr.ErrInvalidCredentials
	}

	cutoff := time.Now().Add(-90 * time.Second)
	// Prune expired replay records outside the transaction to avoid InnoDB gap-lock deadlocks with RecordUsedCode.
	if err := s.store.TOTP().PruneUsedCodes(ctx, userID, cutoff); err != nil {
		return err
	}

	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		if err := txStore.TOTP().DeleteSecret(ctx, userID); err != nil {
			return err
		}
		if codeUsed {
			usedRecord := db.TOTPUsedCode{
				ID:       uuid.New(),
				UserID:   userID,
				CodeHash: codeHash,
				UsedAt:   time.Now(),
			}
			if err := txStore.TOTP().RecordUsedCode(ctx, &usedRecord); err != nil {
				if isTOTPReplayError(err) {
					return autherr.ErrTOTPCodeReplayed
				}
				return err
			}
		}
		return txStore.TOTP().DeleteTwoFactorTokensByUserID(ctx, userID)
	})
	if err != nil {
		return err
	}

	s.limiter.Reset(ratelimit.TOTPUserKey(userID.String()))

	s.logger.InfoContext(ctx, "totp disabled", slog.String("event", "totp_disabled"), slog.String("user_id", userID.String()))

	_ = s.hookDispatcher.OnTOTPDisabled(ctx, hooks.Event{UserID: userID.String()})
	return nil
}

// RetryAfter returns the duration until userID may retry after a
// rate-limit rejection, or 0 when the limiter cannot report one.
func (s *totpService) RetryAfter(userID uuid.UUID) time.Duration {
	if userID == uuid.Nil || nilcheck.IsNil(s.limiter) {
		return 0
	}
	ra, ok := s.limiter.(interface {
		RetryAfter(string) time.Duration
	})
	if !ok {
		return 0
	}
	return ra.RetryAfter(ratelimit.TOTPUserKey(userID.String()))
}

// Status checks whether TOTP is enabled for a user.
func (s *totpService) Status(ctx context.Context, userID uuid.UUID) (bool, error) {
	if userID == uuid.Nil {
		return false, autherr.ErrUserNotFound
	}

	return s.store.TOTP().IsTOTPEnabled(ctx, userID)
}

// isTOTPReplayError reports whether err is a genuine used-code duplicate:
// domain sentinels, a structured SQLSTATE 23505, or anchored driver text.
//
// Bare numeric substrings never classify: a quoted user value such as
// "1062.user@example.com" in an unrelated error must not be masked as a
// replay. String fallback therefore requires an anchored driver code
// ("error 1062", "sqlstate 23505", "e11000") or a duplicate phrase.
func isTOTPReplayError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, autherr.ErrTOTPCodeReplayed) || errors.Is(err, autherr.ErrDuplicateKey) {
		return true
	}
	if dberror.HasSQLState(err, "23505") {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		dberror.HasAnchoredDriverCode(msg, "error 1062") ||
		dberror.HasAnchoredDriverCode(msg, "sqlstate 23505") ||
		dberror.HasAnchoredDriverCode(msg, "e11000")
}
