package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
)

// Service defines session management operations.
type Service interface {
	// CreateSession creates a new session and returns the record and raw session token.
	CreateSession(ctx context.Context, userID uuid.UUID, credentialVersion uint32, sessionType db.SessionType, ip, userAgent string) (*Session, string, error)
	// GetSession validates a raw session token and returns the active session.
	GetSession(ctx context.Context, rawID string) (*Session, error)
	// InvalidateSession revokes the session identified by rawID.
	InvalidateSession(ctx context.Context, rawID string) error
	// InvalidateAllUserSessions revokes all sessions belonging to userID.
	InvalidateAllUserSessions(ctx context.Context, userID uuid.UUID) error
	// RotateSession replaces an active session with a new token and returns the updated record and raw token.
	RotateSession(ctx context.Context, oldRawID string, ip, userAgent string) (*Session, string, error)
	// ListSessions returns all active sessions for userID.
	ListSessions(ctx context.Context, userID uuid.UUID) ([]*Session, error)
	// PurgeExpired deletes expired and idle sessions and returns the removed count.
	PurgeExpired(ctx context.Context) (int64, error)
}

type service struct {
	store          db.CoreStore
	cfg            *config.Config
	hookDispatcher *hooks.Dispatcher
}

// SetHookDispatcher configures the lifecycle hook dispatcher for this service.
func (s *service) SetHookDispatcher(d *hooks.Dispatcher) {
	s.hookDispatcher = d
}

// NewServiceWithStore constructs a session Service backed by a db.CoreStore.
func NewServiceWithStore(store db.CoreStore, cfg *config.Config) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeInvalidConfig, "store is required", nil)
	}
	if cfg == nil {
		defaultCfg := config.DefaultConfig()
		cfg = &defaultCfg
	}
	return &service{store: store, cfg: cfg}, nil
}

// generateRawID creates a cryptographically random 128-bit session ID.
// 16 bytes from crypto/rand -> hex-encoded -> 32-character string.
func generateRawID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: rand.Read: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// validateRawID validates that rawID is exactly a 32-character hexadecimal string.
func validateRawID(rawID string) error {
	if len(rawID) != 32 {
		return autherr.ErrSessionInvalid
	}
	if _, err := hex.DecodeString(rawID); err != nil {
		return autherr.ErrSessionInvalid
	}
	return nil
}

// HashID returns the SHA-256 hex digest of rawID.
// Output is always exactly 64 hex characters.
func HashID(rawID string) string {
	sum := sha256.Sum256([]byte(rawID))
	return hex.EncodeToString(sum[:])
}

func (s *service) CreateSession(
	ctx context.Context,
	userID uuid.UUID,
	credentialVersion uint32,
	sessionType db.SessionType,
	ip, userAgent string,
) (*Session, string, error) {
	if sessionType != db.SessionTypeCookie && sessionType != db.SessionTypeBearer {
		return nil, "", autherr.ErrSessionInvalid
	}

	rawID, err := generateRawID()
	if err != nil {
		return nil, "", autherr.New(autherr.CodeInternalError, "failed to generate session ID", err)
	}

	now := time.Now().UTC()
	record := &db.Session{
		ID:                uuid.New(),
		UserID:            userID,
		IDHash:            HashID(rawID),
		SessionType:       sessionType,
		IPAddress:         ip,
		UserAgent:         userAgent,
		CredentialVersion: credentialVersion,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(s.cfg.Session.AbsoluteMaxAge),
		CreatedAt:         now,
	}

	var sessionErr error
	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		user, uerr := txStore.Users().GetByIDExclusive(ctx, userID)
		if uerr != nil {
			if errors.Is(uerr, autherr.ErrNotFound) || errors.Is(uerr, autherr.ErrUserNotFound) {
				slog.InfoContext(ctx, "session_invalidated",
					"user_id", userID.String(),
					"reason", "missing_user_at_mint",
				)
				sessionErr = autherr.ErrSessionInvalid
				return nil
			}
			return autherr.New(autherr.CodeInternalError, "failed to query user", uerr)
		}
		if user.CredentialVersion != credentialVersion {
			slog.InfoContext(ctx, "session_invalidated",
				"user_id", userID.String(),
				"reason", "stale_credential_version_at_mint",
			)
			sessionErr = autherr.ErrSessionInvalid
			return nil
		}

		if err := txStore.Sessions().Create(ctx, record); err != nil {
			return autherr.New(autherr.CodeInternalError, "failed to create session", err)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if sessionErr != nil {
		return nil, "", sessionErr
	}

	slog.InfoContext(ctx, "session_created",
		"user_id", userID.String(),
		"session_type", string(sessionType),
		"ip", ip,
	)

	_ = s.hookDispatcher.OnSessionCreated(ctx, hooks.Event{
		UserID:    userID.String(),
		SessionID: record.IDHash,
		IP:        ip,
		UserAgent: userAgent,
	})

	return fromDB(record), rawID, nil
}

func (s *service) GetSession(ctx context.Context, rawID string) (*Session, error) {
	if err := validateRawID(rawID); err != nil {
		return nil, err
	}

	idHash := HashID(rawID)

	record, err := s.store.Sessions().GetByIDHash(ctx, idHash)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrSessionInvalid
		}
		return nil, autherr.New(autherr.CodeInternalError, "failed to query session", err)
	}

	user, uerr := s.store.Users().GetByID(ctx, record.UserID)
	if uerr != nil {
		if errors.Is(uerr, autherr.ErrNotFound) {
			_, _ = s.store.Sessions().Delete(ctx, record.ID)
			slog.InfoContext(ctx, "session_invalidated",
				"user_id", record.UserID.String(),
				"reason", "missing_user_at_read",
			)
			return nil, autherr.ErrSessionInvalid
		}
		return nil, autherr.New(autherr.CodeInternalError, "failed to query user", uerr)
	}
	if user.CredentialVersion != record.CredentialVersion {
		_, _ = s.store.Sessions().Delete(ctx, record.ID)
		slog.InfoContext(ctx, "session_invalidated",
			"user_id", record.UserID.String(),
			"reason", "credential_version_mismatch",
		)
		return nil, autherr.ErrSessionInvalid
	}

	now := time.Now().UTC()

	// Check idle timeout: now > LastActiveAt + IdleTimeout
	if now.After(record.LastActiveAt.Add(s.cfg.Session.IdleTimeout)) {
		affected, err := s.store.Sessions().DeleteIfStale(ctx, record.ID, record.LastActiveAt)
		if err != nil {
			return nil, autherr.New(autherr.CodeInternalError, "failed to delete expired session", err)
		}
		if affected == 0 {
			reloaded, err := s.store.Sessions().GetByID(ctx, record.ID)
			if err != nil {
				if errors.Is(err, autherr.ErrNotFound) {
					return nil, autherr.ErrSessionExpired
				}
				return nil, autherr.New(autherr.CodeInternalError, "failed to reload session", err)
			}
			record = reloaded
			if now.After(record.LastActiveAt.Add(s.cfg.Session.IdleTimeout)) {
				_, _ = s.store.Sessions().DeleteIfStale(ctx, record.ID, record.LastActiveAt)
				slog.InfoContext(ctx, "session_expired",
					"user_id", record.UserID.String(),
					"reason", "idle_timeout",
				)
				return nil, autherr.ErrSessionExpired
			}
			if now.After(record.AbsoluteExpiresAt) {
				_, _ = s.store.Sessions().Delete(ctx, record.ID)
				slog.InfoContext(ctx, "session_expired",
					"user_id", record.UserID.String(),
					"reason", "absolute_timeout",
				)
				return nil, autherr.ErrSessionExpired
			}
		} else {
			slog.InfoContext(ctx, "session_expired",
				"user_id", record.UserID.String(),
				"reason", "idle_timeout",
			)
			return nil, autherr.ErrSessionExpired
		}
	}

	// Check absolute timeout: now > AbsoluteExpiresAt
	if now.After(record.AbsoluteExpiresAt) {
		_, _ = s.store.Sessions().Delete(ctx, record.ID)
		slog.InfoContext(ctx, "session_expired",
			"user_id", record.UserID.String(),
			"reason", "absolute_timeout",
		)
		return nil, autherr.ErrSessionExpired
	}

	// Capture record ID and construct domain Session.
	sessionID := record.ID
	domainSession := fromDB(record)

	// Throttle LastActiveAt touch updates to prevent unthrottled writes and goroutine churn.
	touchThreshold := 1 * time.Minute
	if s.cfg != nil && s.cfg.Session.IdleTimeout > 0 {
		if frac := s.cfg.Session.IdleTimeout / 10; frac > 0 && frac < touchThreshold {
			touchThreshold = frac
		}
	}

	if now.Sub(record.LastActiveAt) >= touchThreshold {
		if err := s.store.Sessions().UpdateLastActive(ctx, sessionID, now); err != nil {
			slog.ErrorContext(ctx, "failed to update session last_active_at",
				"session_id", sessionID.String(),
				"error", err,
			)
		} else {
			domainSession.LastActiveAt = now
		}
	}

	return domainSession, nil
}

func (s *service) InvalidateSession(ctx context.Context, rawID string) error {
	if err := validateRawID(rawID); err != nil {
		return err
	}

	idHash := HashID(rawID)
	if _, err := s.store.Sessions().DeleteByIDHash(ctx, idHash); err != nil {
		return autherr.New(autherr.CodeInternalError, "failed to invalidate session", err)
	}
	_ = s.hookDispatcher.OnSessionInvalidated(ctx, hooks.Event{SessionID: idHash})
	return nil
}

func (s *service) InvalidateAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	err := s.store.Transaction(ctx, func(txStore db.Store) error {
		if _, err := txStore.Users().IncrementCredentialVersion(ctx, userID); err != nil {
			return autherr.New(autherr.CodeInternalError, "failed to bump credential version", err)
		}
		if _, err := txStore.Sessions().DeleteByUserID(ctx, userID); err != nil {
			return autherr.New(autherr.CodeInternalError, "failed to invalidate all sessions", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	slog.InfoContext(ctx, "all_sessions_invalidated", "user_id", userID.String())
	_ = s.hookDispatcher.OnSessionInvalidated(ctx, hooks.Event{UserID: userID.String()})
	return nil
}

func (s *service) RotateSession(
	ctx context.Context,
	oldRawID string,
	ip, userAgent string,
) (*Session, string, error) {
	if err := validateRawID(oldRawID); err != nil {
		return nil, "", err
	}

	oldHash := HashID(oldRawID)
	oldRecord, err := s.store.Sessions().GetByIDHash(ctx, oldHash)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, "", autherr.ErrSessionInvalid
		}
		return nil, "", autherr.New(autherr.CodeInternalError, "failed to rotate session", err)
	}

	now := time.Now().UTC()
	if now.After(oldRecord.LastActiveAt.Add(s.cfg.Session.IdleTimeout)) {
		affected, err := s.store.Sessions().DeleteIfStaleByIDHash(ctx, oldHash, oldRecord.LastActiveAt)
		if err != nil {
			return nil, "", autherr.New(autherr.CodeInternalError, "failed to delete expired session", err)
		}
		if affected == 0 {
			reloaded, err := s.store.Sessions().GetByIDHash(ctx, oldHash)
			if err != nil {
				if errors.Is(err, autherr.ErrNotFound) {
					return nil, "", autherr.ErrSessionExpired
				}
				return nil, "", autherr.New(autherr.CodeInternalError, "failed to reload session", err)
			}
			oldRecord = reloaded
			if now.After(oldRecord.LastActiveAt.Add(s.cfg.Session.IdleTimeout)) || now.After(oldRecord.AbsoluteExpiresAt) {
				_, _ = s.store.Sessions().DeleteIfStaleByIDHash(ctx, oldHash, oldRecord.LastActiveAt)
				slog.InfoContext(ctx, "session_expired",
					"user_id", oldRecord.UserID.String(),
					"reason", "rotate_expired",
				)
				return nil, "", autherr.ErrSessionExpired
			}
		} else {
			slog.InfoContext(ctx, "session_expired",
				"user_id", oldRecord.UserID.String(),
				"reason", "rotate_expired",
			)
			return nil, "", autherr.ErrSessionExpired
		}
	}
	if now.After(oldRecord.AbsoluteExpiresAt) {
		_, _ = s.store.Sessions().DeleteByIDHash(ctx, oldHash)
		slog.InfoContext(ctx, "session_expired",
			"user_id", oldRecord.UserID.String(),
			"reason", "rotate_expired",
		)
		return nil, "", autherr.ErrSessionExpired
	}

	rawID, err := generateRawID()
	if err != nil {
		return nil, "", autherr.New(autherr.CodeInternalError, "failed to generate new session ID", err)
	}

	if ip == "" {
		ip = oldRecord.IPAddress
	}
	if userAgent == "" {
		userAgent = oldRecord.UserAgent
	}

	var (
		newRecord *db.Session
		rotateErr error
	)

	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		user, uerr := txStore.Users().GetByIDExclusive(ctx, oldRecord.UserID)
		if uerr != nil {
			if errors.Is(uerr, autherr.ErrNotFound) {
				_, _ = txStore.Sessions().DeleteByIDHash(ctx, oldHash)
				slog.InfoContext(ctx, "session_invalidated",
					"user_id", oldRecord.UserID.String(),
					"reason", "missing_user_at_rotate",
				)
				rotateErr = autherr.ErrSessionInvalid
				return nil
			}
			return autherr.New(autherr.CodeInternalError, "failed to query user", uerr)
		}
		currentVersion := user.CredentialVersion
		if currentVersion != oldRecord.CredentialVersion {
			_, _ = txStore.Sessions().DeleteByIDHash(ctx, oldHash)
			slog.InfoContext(ctx, "session_invalidated",
				"user_id", oldRecord.UserID.String(),
				"reason", "credential_version_mismatch",
			)
			rotateErr = autherr.ErrSessionInvalid
			return nil
		}

		resRows, err := txStore.Sessions().DeleteByIDHash(ctx, oldHash)
		if err != nil {
			return autherr.New(autherr.CodeInternalError, "failed to rotate session", err)
		}
		if resRows == 0 {
			rotateErr = autherr.ErrSessionInvalid
			return nil
		}

		now = time.Now().UTC()
		if !oldRecord.AbsoluteExpiresAt.After(now) || !oldRecord.LastActiveAt.Add(s.cfg.Session.IdleTimeout).After(now) {
			slog.InfoContext(ctx, "session_expired",
				"user_id", oldRecord.UserID.String(),
				"reason", "rotate_expired",
			)
			rotateErr = autherr.ErrSessionExpired
			return nil
		}

		newRecord = &db.Session{
			ID:                uuid.New(),
			UserID:            oldRecord.UserID,
			IDHash:            HashID(rawID),
			SessionType:       oldRecord.SessionType,
			IPAddress:         ip,
			UserAgent:         userAgent,
			CredentialVersion: currentVersion,
			LastActiveAt:      now,
			AbsoluteExpiresAt: oldRecord.AbsoluteExpiresAt,
			CreatedAt:         oldRecord.CreatedAt,
		}

		if err := txStore.Sessions().Create(ctx, newRecord); err != nil {
			return autherr.New(autherr.CodeInternalError, "failed to create rotated session", err)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if rotateErr != nil {
		return nil, "", rotateErr
	}

	return fromDB(newRecord), rawID, nil
}

func (s *service) ListSessions(ctx context.Context, userID uuid.UUID) ([]*Session, error) {
	now := time.Now().UTC()
	idleCutoff := now.Add(-s.cfg.Session.IdleTimeout)

	// 1. Purge expired sessions for this user
	_, _ = s.store.Sessions().DeleteExpiredByUserID(ctx, userID, now, idleCutoff)

	// 2. Fetch active sessions with bounded limit, defensively filtering out expired sessions
	records, err := s.store.Sessions().ListByUserID(ctx, userID)
	if err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "failed to list sessions", err)
	}

	sessions := make([]*Session, 0, len(records))
	for _, rec := range records {
		if rec == nil {
			continue
		}
		if now.After(rec.AbsoluteExpiresAt) {
			continue
		}
		if s.cfg.Session.IdleTimeout > 0 && rec.LastActiveAt.Before(idleCutoff) {
			continue
		}
		sessions = append(sessions, fromDB(rec))
	}
	return sessions, nil
}

// PurgeExpired deletes all sessions past their absolute expiration or idle timeout across all users.
func (s *service) PurgeExpired(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	idleCutoff := now.Add(-s.cfg.Session.IdleTimeout)
	n, err := s.store.Sessions().DeleteExpired(ctx, now, idleCutoff)
	if err != nil {
		return 0, autherr.New(autherr.CodeInternalError, "failed to purge expired sessions", err)
	}
	return n, nil
}
