package gormstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"gorm.io/gorm"
)

type webauthnStore struct{ db *gorm.DB }

var _ db.WebAuthnStore = (*webauthnStore)(nil)

func (w *webauthnStore) CreateCredential(ctx context.Context, cred *db.WebAuthnCredential) error {
	if cred == nil {
		return autherr.New(autherr.CodeValidationError, "webauthn credential is nil", nil)
	}
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	now := time.Now().UTC()
	if cred.CreatedAt.IsZero() {
		cred.CreatedAt = now
	}
	if cred.UpdatedAt.IsZero() {
		cred.UpdatedAt = now
	}
	transportsJSON, err := json.Marshal(cred.Transports)
	if err != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to encode webauthn transports", err)
	}
	rec := &WebAuthnCredential{
		ID:              cred.ID,
		UserID:          cred.UserID,
		CredentialID:    cred.CredentialID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          cred.AAGUID,
		SignCount:       cred.SignCount,
		CloneWarning:    cred.CloneWarning,
		BackupEligible:  cred.BackupEligible,
		BackupState:     cred.BackupState,
		Transports:      string(transportsJSON),
		Name:            cred.Name,
		CreatedAt:       cred.CreatedAt,
		UpdatedAt:       cred.UpdatedAt,
	}
	if err := w.db.WithContext(ctx).Create(rec).Error; err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return autherr.New(autherr.CodeWebAuthnCredentialExists, "webauthn credential already exists", err)
		}
		return autherr.New(autherr.CodeDatabaseError, "failed to create webauthn credential", err)
	}
	return nil
}

func (w *webauthnStore) GetCredentialByID(ctx context.Context, credentialID []byte) (*db.WebAuthnCredential, error) {
	var rec WebAuthnCredential
	err := w.db.WithContext(ctx).Where("credential_id = ?", credentialID).First(&rec).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
		}
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to get webauthn credential", err)
	}
	return rec.toDomain(), nil
}

func (w *webauthnStore) ListCredentialsByUserID(ctx context.Context, userID uuid.UUID) ([]*db.WebAuthnCredential, error) {
	var recs []WebAuthnCredential
	err := w.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("created_at ASC, id ASC").
		Find(&recs).Error
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to list webauthn credentials", err)
	}
	out := make([]*db.WebAuthnCredential, 0, len(recs))
	for i := range recs {
		out = append(out, recs[i].toDomain())
	}
	return out, nil
}

func (w *webauthnStore) UpdateSignCount(ctx context.Context, credentialID []byte, signCount uint32, cloneWarning bool) error {
	res := w.db.WithContext(ctx).
		Model(&WebAuthnCredential{}).
		Where("credential_id = ?", credentialID).
		Updates(map[string]any{
			"sign_count":    signCount,
			"clone_warning": cloneWarning,
			"updated_at":    time.Now().UTC(),
		})
	if res.Error != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to update webauthn sign count", res.Error)
	}
	if res.RowsAffected == 0 {
		return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
	}
	return nil
}

func (w *webauthnStore) DeleteCredential(ctx context.Context, userID uuid.UUID, id uuid.UUID) error {
	res := w.db.WithContext(ctx).
		Where("id = ? AND user_id = ?", id, userID).
		Delete(&WebAuthnCredential{})
	if res.Error != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to delete webauthn credential", res.Error)
	}
	if res.RowsAffected == 0 {
		return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
	}
	return nil
}

func (w *webauthnStore) CreateChallenge(ctx context.Context, challenge *db.WebAuthnChallenge) error {
	if challenge == nil || challenge.Challenge == "" {
		return autherr.New(autherr.CodeValidationError, "webauthn challenge is required", nil)
	}
	if challenge.ID == uuid.Nil {
		challenge.ID = uuid.New()
	}
	now := time.Now().UTC()
	if challenge.CreatedAt.IsZero() {
		challenge.CreatedAt = now
	}
	_ = w.db.WithContext(ctx).Where("expires_at < ?", now).Delete(&WebAuthnChallenge{}).Error

	rec := &WebAuthnChallenge{
		ID:          challenge.ID,
		Challenge:   challenge.Challenge,
		UserID:      challenge.UserID,
		Ceremony:    challenge.Ceremony,
		SessionData: challenge.SessionData,
		ExpiresAt:   challenge.ExpiresAt,
		CreatedAt:   challenge.CreatedAt,
	}
	if err := w.db.WithContext(ctx).Create(rec).Error; err != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to create webauthn challenge", err)
	}
	return nil
}

func (w *webauthnStore) ConsumeChallenge(ctx context.Context, challenge string, ceremony string, now time.Time) (*db.WebAuthnChallenge, error) {
	var rec WebAuthnChallenge
	err := w.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("challenge = ? AND ceremony = ?", challenge, ceremony).First(&rec).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return autherr.New(autherr.CodeWebAuthnChallengeInvalid, "webauthn challenge invalid", autherr.ErrNotFound)
			}
			return autherr.New(autherr.CodeDatabaseError, "failed to load webauthn challenge", err)
		}
		res := tx.Where("id = ?", rec.ID).Delete(&WebAuthnChallenge{})
		if res.Error != nil {
			return autherr.New(autherr.CodeDatabaseError, "failed to consume webauthn challenge", res.Error)
		}
		if res.RowsAffected == 0 {
			return autherr.New(autherr.CodeWebAuthnChallengeInvalid, "webauthn challenge already consumed", autherr.ErrNotFound)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if now.After(rec.ExpiresAt) {
		return nil, autherr.New(autherr.CodeWebAuthnChallengeExpired, "webauthn challenge expired", nil)
	}
	return &db.WebAuthnChallenge{
		ID:          rec.ID,
		Challenge:   rec.Challenge,
		UserID:      rec.UserID,
		Ceremony:    rec.Ceremony,
		SessionData: rec.SessionData,
		ExpiresAt:   rec.ExpiresAt,
		CreatedAt:   rec.CreatedAt,
	}, nil
}

func (c *WebAuthnCredential) toDomain() *db.WebAuthnCredential {
	if c == nil {
		return nil
	}
	var transports []string
	if c.Transports != "" {
		_ = json.Unmarshal([]byte(c.Transports), &transports)
	}
	return &db.WebAuthnCredential{
		ID:              c.ID,
		UserID:          c.UserID,
		CredentialID:    c.CredentialID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		AAGUID:          c.AAGUID,
		SignCount:       c.SignCount,
		CloneWarning:    c.CloneWarning,
		BackupEligible:  c.BackupEligible,
		BackupState:     c.BackupState,
		Transports:      transports,
		Name:            c.Name,
		CreatedAt:       c.CreatedAt,
		UpdatedAt:       c.UpdatedAt,
	}
}
