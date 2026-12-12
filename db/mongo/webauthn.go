package mongostore

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	colWebAuthnCredentials = "webauthn_credentials"
	colWebAuthnChallenges  = "webauthn_challenges"
)

type webauthnStore struct{ store *MongoStore }

var _ db.WebAuthnStore = (*webauthnStore)(nil)

func (w *webauthnStore) CreateCredential(ctx context.Context, cred *db.WebAuthnCredential) error {
	ctx = w.store.resolveCtx(ctx)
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
	doc := webauthnCredentialDoc{
		ID:              cred.ID.String(),
		UserID:          cred.UserID.String(),
		CredentialID:    cred.CredentialID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          cred.AAGUID,
		SignCount:       cred.SignCount,
		CloneWarning:    cred.CloneWarning,
		BackupEligible:  cred.BackupEligible,
		BackupState:     cred.BackupState,
		Transports:      cred.Transports,
		Name:            cred.Name,
		CreatedAt:       cred.CreatedAt,
		UpdatedAt:       cred.UpdatedAt,
	}
	_, err := w.store.database.Collection(colWebAuthnCredentials).InsertOne(ctx, doc)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return autherr.New(autherr.CodeWebAuthnCredentialExists, "webauthn credential already exists", err)
		}
		return autherr.New(autherr.CodeDatabaseError, "failed to create webauthn credential", err)
	}
	return nil
}

func (w *webauthnStore) GetCredentialByID(ctx context.Context, credentialID []byte) (*db.WebAuthnCredential, error) {
	ctx = w.store.resolveCtx(ctx)
	var doc webauthnCredentialDoc
	err := w.store.database.Collection(colWebAuthnCredentials).
		FindOne(ctx, bson.M{"credential_id": credentialID}).
		Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
		}
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to get webauthn credential", err)
	}
	return doc.toDomain()
}

func (w *webauthnStore) ListCredentialsByUserID(ctx context.Context, userID uuid.UUID) ([]*db.WebAuthnCredential, error) {
	ctx = w.store.resolveCtx(ctx)
	opts := options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}})
	cursor, err := w.store.database.Collection(colWebAuthnCredentials).Find(ctx, bson.M{"user_id": userID.String()}, opts)
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to list webauthn credentials", err)
	}
	defer func() { _ = cursor.Close(ctx) }()

	var out []*db.WebAuthnCredential
	for cursor.Next(ctx) {
		var doc webauthnCredentialDoc
		if err := cursor.Decode(&doc); err != nil {
			return nil, autherr.New(autherr.CodeDatabaseError, "failed to decode webauthn credential", err)
		}
		cred, err := doc.toDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, cred)
	}
	if err := cursor.Err(); err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to iterate webauthn credentials", err)
	}
	return out, nil
}

func (w *webauthnStore) UpdateSignCount(ctx context.Context, credentialID []byte, signCount uint32, cloneWarning bool) error {
	ctx = w.store.resolveCtx(ctx)
	res, err := w.store.database.Collection(colWebAuthnCredentials).UpdateOne(
		ctx,
		bson.M{"credential_id": credentialID},
		bson.M{"$set": bson.M{
			"sign_count":    signCount,
			"clone_warning": cloneWarning,
			"updated_at":    time.Now().UTC(),
		}},
	)
	if err != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to update webauthn sign count", err)
	}
	if res.MatchedCount == 0 {
		return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
	}
	return nil
}

func (w *webauthnStore) DeleteCredential(ctx context.Context, userID uuid.UUID, id uuid.UUID) error {
	ctx = w.store.resolveCtx(ctx)
	res, err := w.store.database.Collection(colWebAuthnCredentials).DeleteOne(
		ctx,
		bson.M{"_id": id.String(), "user_id": userID.String()},
	)
	if err != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to delete webauthn credential", err)
	}
	if res.DeletedCount == 0 {
		return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
	}
	return nil
}

func (w *webauthnStore) CreateChallenge(ctx context.Context, challenge *db.WebAuthnChallenge) error {
	ctx = w.store.resolveCtx(ctx)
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
	doc := webauthnChallengeDoc{
		ID:          challenge.ID.String(),
		Challenge:   challenge.Challenge,
		Ceremony:    challenge.Ceremony,
		SessionData: challenge.SessionData,
		ExpiresAt:   challenge.ExpiresAt,
		CreatedAt:   challenge.CreatedAt,
	}
	if challenge.UserID != nil {
		doc.UserID = challenge.UserID.String()
	}
	if _, err := w.store.database.Collection(colWebAuthnChallenges).InsertOne(ctx, doc); err != nil {
		return autherr.New(autherr.CodeDatabaseError, "failed to create webauthn challenge", err)
	}
	return nil
}

func (w *webauthnStore) ConsumeChallenge(ctx context.Context, challenge string, ceremony string, now time.Time) (*db.WebAuthnChallenge, error) {
	ctx = w.store.resolveCtx(ctx)
	var doc webauthnChallengeDoc
	err := w.store.database.Collection(colWebAuthnChallenges).
		FindOneAndDelete(ctx, bson.M{"challenge": challenge, "ceremony": ceremony}).
		Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.New(autherr.CodeWebAuthnChallengeInvalid, "webauthn challenge invalid", autherr.ErrNotFound)
		}
		return nil, autherr.New(autherr.CodeDatabaseError, "failed to consume webauthn challenge", err)
	}
	if now.After(doc.ExpiresAt) {
		return nil, autherr.New(autherr.CodeWebAuthnChallengeExpired, "webauthn challenge expired", nil)
	}
	return doc.toDomain()
}

func (d *webauthnCredentialDoc) toDomain() (*db.WebAuthnCredential, error) {
	id, err := uuid.Parse(d.ID)
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "invalid webauthn credential id", err)
	}
	userID, err := uuid.Parse(d.UserID)
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "invalid webauthn user id", err)
	}
	return &db.WebAuthnCredential{
		ID:              id,
		UserID:          userID,
		CredentialID:    d.CredentialID,
		PublicKey:       d.PublicKey,
		AttestationType: d.AttestationType,
		AAGUID:          d.AAGUID,
		SignCount:       d.SignCount,
		CloneWarning:    d.CloneWarning,
		BackupEligible:  d.BackupEligible,
		BackupState:     d.BackupState,
		Transports:      d.Transports,
		Name:            d.Name,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
	}, nil
}

func (d *webauthnChallengeDoc) toDomain() (*db.WebAuthnChallenge, error) {
	id, err := uuid.Parse(d.ID)
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "invalid webauthn challenge id", err)
	}
	var userID *uuid.UUID
	if d.UserID != "" {
		uid, err := uuid.Parse(d.UserID)
		if err != nil {
			return nil, autherr.New(autherr.CodeDatabaseError, "invalid webauthn challenge user id", err)
		}
		userID = &uid
	}
	return &db.WebAuthnChallenge{
		ID:          id,
		Challenge:   d.Challenge,
		UserID:      userID,
		Ceremony:    d.Ceremony,
		SessionData: d.SessionData,
		ExpiresAt:   d.ExpiresAt,
		CreatedAt:   d.CreatedAt,
	}, nil
}
