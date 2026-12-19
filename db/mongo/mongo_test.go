package mongostore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
)

func TestDocumentSerialization_RoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)

	t.Run("UserDoc", func(t *testing.T) {
		uid := uuid.New()
		user := &db.User{
			ID:                uid,
			Email:             "test@example.com",
			PasswordHash:      "hashed_secret",
			CredentialVersion: 3,
			EmailVerified:     true,
			CreatedAt:         now,
			UpdatedAt:         now,
		}

		doc := userDocFromDomain(user)
		if doc.ID != uid.String() {
			t.Fatalf("expected ID %s, got %s", uid.String(), doc.ID)
		}
		if doc.Email != user.Email || doc.CredentialVersion != 3 || !doc.EmailVerified {
			t.Fatalf("field mismatch in user doc: %+v", doc)
		}

		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled UserDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != user.ID || roundTripped.Email != user.Email ||
			roundTripped.PasswordHash != user.PasswordHash ||
			roundTripped.CredentialVersion != user.CredentialVersion ||
			roundTripped.EmailVerified != user.EmailVerified ||
			!roundTripped.CreatedAt.Equal(user.CreatedAt) ||
			!roundTripped.UpdatedAt.Equal(user.UpdatedAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, user)
		}
	})

	t.Run("SessionDoc", func(t *testing.T) {
		sessID := uuid.New()
		userID := uuid.New()
		sess := &db.Session{
			ID:                sessID,
			UserID:            userID,
			IDHash:            "hash12345",
			SessionType:       db.SessionTypeBearer,
			IPAddress:         "192.168.1.1",
			UserAgent:         "GoAuth-Agent/1.0",
			CredentialVersion: 2,
			LastActiveAt:      now,
			AbsoluteExpiresAt: now.Add(24 * time.Hour),
			CreatedAt:         now,
		}

		doc := sessionDocFromDomain(sess)
		if doc.ID != sessID.String() || doc.UserID != userID.String() {
			t.Fatalf("doc ID mismatch: %+v", doc)
		}

		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled SessionDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != sess.ID || roundTripped.UserID != sess.UserID ||
			roundTripped.IDHash != sess.IDHash ||
			roundTripped.SessionType != sess.SessionType ||
			roundTripped.IPAddress != sess.IPAddress ||
			roundTripped.UserAgent != sess.UserAgent ||
			roundTripped.CredentialVersion != sess.CredentialVersion ||
			!roundTripped.LastActiveAt.Equal(sess.LastActiveAt) ||
			!roundTripped.AbsoluteExpiresAt.Equal(sess.AbsoluteExpiresAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, sess)
		}
	})

	t.Run("VerificationTokenDoc", func(t *testing.T) {
		userID := uuid.New()
		tokenHash := []byte("verification_hash_32bytes_value!")
		tok := &db.VerificationToken{
			TokenHash: tokenHash,
			UserID:    userID,
			ExpiresAt: now.Add(30 * time.Minute),
			CreatedAt: now,
		}

		doc := verificationTokenDocFromDomain(tok)
		if string(doc.TokenHash) != string(tokenHash) || doc.UserID != userID.String() {
			t.Fatalf("doc token mismatch: %+v", doc)
		}

		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled VerificationTokenDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if string(roundTripped.TokenHash) != string(tok.TokenHash) ||
			roundTripped.UserID != tok.UserID ||
			!roundTripped.ExpiresAt.Equal(tok.ExpiresAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, tok)
		}
	})

	t.Run("PasswordResetTokenDoc", func(t *testing.T) {
		userID := uuid.New()
		tokenHash := []byte("reset_token_hash_32bytes_val!!")
		tok := &db.PasswordResetToken{
			TokenHash: tokenHash,
			UserID:    userID,
			ExpiresAt: now.Add(30 * time.Minute),
			CreatedAt: now,
		}

		doc := passwordResetTokenDocFromDomain(tok)
		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled PasswordResetTokenDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if string(roundTripped.TokenHash) != string(tok.TokenHash) ||
			roundTripped.UserID != tok.UserID ||
			!roundTripped.ExpiresAt.Equal(tok.ExpiresAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, tok)
		}
	})

	t.Run("MagicLinkTokenDoc", func(t *testing.T) {
		userID := uuid.New()
		tok := &db.MagicLinkToken{
			ID:        uuid.New(),
			UserID:    userID,
			Email:     "bound@example.com",
			TokenHash: []byte("magic_token_hash_32bytes_value!"),
			ExpiresAt: now.Add(15 * time.Minute),
			CreatedAt: now,
		}

		data, err := bson.Marshal(magicLinkTokenDocFromDomain(tok))
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}
		var unmarshaled MagicLinkTokenDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}
		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != tok.ID || roundTripped.UserID != tok.UserID ||
			roundTripped.Email != tok.Email ||
			string(roundTripped.TokenHash) != string(tok.TokenHash) ||
			!roundTripped.ExpiresAt.Equal(tok.ExpiresAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, tok)
		}
	})

	t.Run("OAuthAccountDoc", func(t *testing.T) {
		id := uuid.New()
		userID := uuid.New()
		tokenExpiresAt := now.Add(time.Hour)
		acc := &db.OAuthAccount{
			ID:                      id,
			UserID:                  userID,
			ProviderID:              "google",
			ProviderTenantID:        "tenant-a",
			ProviderUserID:          "google-uid-123",
			Email:                   "user@example.com",
			Verified:                true,
			AccessTokenCiphertext:   `{"v":1,"alg":"A256GCM","ct":"access"}`,
			RefreshTokenCiphertext:  `{"v":1,"alg":"A256GCM","ct":"refresh"}`,
			RefreshTokenFingerprint: strings.Repeat("a", 64),
			TokenExpiresAt:          &tokenExpiresAt,
			TokenScope:              "users.read offline.access",
			CreatedAt:               now,
			UpdatedAt:               now,
		}

		doc := oauthAccountDocFromDomain(acc)
		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled OAuthAccountDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != acc.ID || roundTripped.UserID != acc.UserID ||
			roundTripped.ProviderID != acc.ProviderID ||
			roundTripped.ProviderTenantID != acc.ProviderTenantID ||
			roundTripped.ProviderUserID != acc.ProviderUserID ||
			roundTripped.Email != acc.Email ||
			!roundTripped.Verified ||
			roundTripped.AccessTokenCiphertext != acc.AccessTokenCiphertext ||
			roundTripped.RefreshTokenCiphertext != acc.RefreshTokenCiphertext ||
			roundTripped.RefreshTokenFingerprint != acc.RefreshTokenFingerprint ||
			roundTripped.TokenScope != acc.TokenScope {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, acc)
		}
		if roundTripped.TokenExpiresAt == nil || !roundTripped.TokenExpiresAt.Equal(tokenExpiresAt) {
			t.Fatalf("token_expires_at roundtrip = %v; want %v", roundTripped.TokenExpiresAt, tokenExpiresAt)
		}
	})

	t.Run("OAuthAccountDoc without tokens keeps nil expiry", func(t *testing.T) {
		acc := &db.OAuthAccount{
			ID:               uuid.New(),
			UserID:           uuid.New(),
			ProviderID:       "google",
			ProviderTenantID: "tenant-a",
			ProviderUserID:   "tokenless-uid",
			Email:            "tokenless@example.com",
			CreatedAt:        now,
			UpdatedAt:        now,
		}

		data, err := bson.Marshal(oauthAccountDocFromDomain(acc))
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}
		var unmarshaled OAuthAccountDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		got := unmarshaled.toDomain()
		if got.TokenExpiresAt != nil {
			t.Fatalf("nil token_expires_at decoded as %v; want nil", got.TokenExpiresAt)
		}
		if got.AccessTokenCiphertext != "" || got.RefreshTokenCiphertext != "" ||
			got.RefreshTokenFingerprint != "" || got.TokenScope != "" {
			t.Fatalf("empty token fields decoded as %+v", got)
		}
	})

	t.Run("OAuthAccountDoc without verified decodes unverified", func(t *testing.T) {
		// Documents written before the flag existed carry no verified field;
		// the missing field must land on the fail-closed zero value.
		legacy := bson.M{
			"_id":              uuid.New().String(),
			"user_id":          uuid.New().String(),
			"provider_id":      "google",
			"provider_user_id": "legacy-uid",
			"email":            "legacy@example.com",
			"created_at":       now,
			"updated_at":       now,
		}
		data, err := bson.Marshal(legacy)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled OAuthAccountDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}
		if unmarshaled.Verified {
			t.Fatal("missing verified field must decode false")
		}
		if unmarshaled.TokenExpiresAt != nil {
			t.Fatalf("missing token_expires_at must decode nil, got %v", unmarshaled.TokenExpiresAt)
		}
		if got := unmarshaled.toDomain(); got.Verified {
			t.Fatalf("legacy document decoded Verified=%v; want false", got.Verified)
		} else if got.TokenExpiresAt != nil || got.TokenScope != "" ||
			got.AccessTokenCiphertext != "" || got.RefreshTokenCiphertext != "" ||
			got.RefreshTokenFingerprint != "" {
			t.Fatalf("legacy document decoded token fields: %+v", got)
		}
	})

	t.Run("TOTPSecretDoc", func(t *testing.T) {
		id := uuid.New()
		userID := uuid.New()
		secret := &db.TOTPSecret{
			ID:              id,
			UserID:          userID,
			EncryptedSecret: []byte("encrypted_secret_data"),
			BackupCodes:     []byte(`["code1","code2"]`),
			Enabled:         true,
			CreatedAt:       now,
			UpdatedAt:       now,
		}

		doc := totpSecretDocFromDomain(secret)
		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled TOTPSecretDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != secret.ID || roundTripped.UserID != secret.UserID ||
			string(roundTripped.EncryptedSecret) != string(secret.EncryptedSecret) ||
			string(roundTripped.BackupCodes) != string(secret.BackupCodes) ||
			roundTripped.Enabled != secret.Enabled {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, secret)
		}
	})

	t.Run("TOTPUsedCodeDoc", func(t *testing.T) {
		id := uuid.New()
		userID := uuid.New()
		used := &db.TOTPUsedCode{
			ID:       id,
			UserID:   userID,
			CodeHash: []byte("used_code_hash_123456"),
			UsedAt:   now,
		}

		doc := totpUsedCodeDocFromDomain(used)
		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled TOTPUsedCodeDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != used.ID || roundTripped.UserID != used.UserID ||
			string(roundTripped.CodeHash) != string(used.CodeHash) ||
			!roundTripped.UsedAt.Equal(used.UsedAt) {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, used)
		}
	})

	t.Run("TwoFactorTokenDoc", func(t *testing.T) {
		id := uuid.New()
		userID := uuid.New()
		tok := &db.TwoFactorToken{
			ID:        id,
			UserID:    userID,
			TokenHash: []byte("2fa_token_hash_val"),
			ExpiresAt: now.Add(5 * time.Minute),
			Attempts:  2,
		}

		doc := twoFactorTokenDocFromDomain(tok)
		data, err := bson.Marshal(doc)
		if err != nil {
			t.Fatalf("bson.Marshal failed: %v", err)
		}

		var unmarshaled TwoFactorTokenDoc
		if err := bson.Unmarshal(data, &unmarshaled); err != nil {
			t.Fatalf("bson.Unmarshal failed: %v", err)
		}

		roundTripped := unmarshaled.toDomain()
		if roundTripped.ID != tok.ID || roundTripped.UserID != tok.UserID ||
			string(roundTripped.TokenHash) != string(tok.TokenHash) ||
			!roundTripped.ExpiresAt.Equal(tok.ExpiresAt) ||
			roundTripped.Attempts != tok.Attempts {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", roundTripped, tok)
		}
	})
}

func TestIndexSpecifications_Completeness(t *testing.T) {
	specs := IndexSpecifications()

	expectedCollections := []string{
		"users",
		"sessions",
		"verification_tokens",
		"password_reset_tokens",
		"oauth_accounts",
		"totp_secrets",
		"totp_used_codes",
		"two_factor_tokens",
		"audit_logs",
	}

	for _, col := range expectedCollections {
		models, ok := specs[col]
		if !ok || len(models) == 0 {
			t.Fatalf("missing index specifications for collection: %s", col)
		}
	}

	// Verify specific index names
	indexNames := make(map[string]map[string]bool)
	var emailCollation *options.Collation
	for col, models := range specs {
		indexNames[col] = make(map[string]bool)
		for _, m := range models {
			if m.Options != nil {
				opts := &options.IndexOptions{}
				for _, fn := range m.Options.List() {
					_ = fn(opts)
				}
				if opts.Name != nil {
					indexNames[col][*opts.Name] = true
					if *opts.Name == "uq_users_email" {
						emailCollation = opts.Collation
					}
				}
			}
		}
	}

	if emailCollation == nil || emailCollation.Locale != "en" || emailCollation.Strength != 2 {
		t.Fatalf("expected uq_users_email to configure case-insensitive collation (Locale: 'en', Strength: 2), got: %+v", emailCollation)
	}

	// Check essential index names
	checks := []struct {
		col  string
		name string
	}{
		{"users", "uq_users_email"},
		{"users", "idx_users_email_verified"},
		{"sessions", "uq_sessions_id_hash"},
		{"sessions", "idx_sessions_user_id"},
		{"sessions", "ttl_sessions_expiry"},
		{"verification_tokens", "idx_verification_tokens_user_id"},
		{"verification_tokens", "ttl_verification_tokens_expiry"},
		{"password_reset_tokens", "idx_password_reset_tokens_user_id"},
		{"password_reset_tokens", "ttl_password_reset_tokens_expiry"},
		{"oauth_accounts", "uq_oauth_accounts_provider_tenant_uid"},
		{"oauth_accounts", "idx_oauth_accounts_user_id"},
		{"totp_secrets", "uq_totp_secrets_user_id"},
		{"totp_used_codes", "uq_totp_used_codes_user_code"},
		{"totp_used_codes", "idx_totp_used_codes_user_used_at"},
		{"totp_used_codes", "ttl_totp_used_codes_expiry"},
		{"two_factor_tokens", "uq_two_factor_tokens_token_hash"},
		{"two_factor_tokens", "idx_two_factor_tokens_user_id"},
		{"two_factor_tokens", "ttl_two_factor_tokens_expiry"},
	}

	for _, c := range checks {
		if !indexNames[c.col][c.name] {
			t.Errorf("expected index %q on collection %q, not found", c.name, c.col)
		}
	}

	// The tenant must be part of the key, not a filter around the old one:
	// otherwise two tenants still cannot hold the same pairwise subject.
	wantKeys := []string{"provider_id", "provider_tenant_id", "provider_user_id"}
	var oauthKeys []string
	var oauthUnique bool
	for _, m := range specs["oauth_accounts"] {
		opts := &options.IndexOptions{}
		for _, fn := range m.Options.List() {
			_ = fn(opts)
		}
		if opts.Name == nil || *opts.Name != "uq_oauth_accounts_provider_tenant_uid" {
			continue
		}
		keys, _ := m.Keys.(bson.D)
		for _, key := range keys {
			oauthKeys = append(oauthKeys, key.Key)
		}
		oauthUnique = opts.Unique != nil && *opts.Unique
	}
	if !slices.Equal(oauthKeys, wantKeys) {
		t.Errorf("uq_oauth_accounts_provider_tenant_uid key = %v; want %v", oauthKeys, wantKeys)
	}
	bsonFields := make(map[string]bool)
	docType := reflect.TypeOf(OAuthAccountDoc{})
	for i := 0; i < docType.NumField(); i++ {
		name, _, _ := strings.Cut(docType.Field(i).Tag.Get("bson"), ",")
		bsonFields[name] = true
	}
	for _, key := range oauthKeys {
		if !bsonFields[key] {
			t.Errorf("oauth_accounts index key %q is not a bson field on OAuthAccountDoc", key)
		}
	}
	if !oauthUnique {
		t.Error("uq_oauth_accounts_provider_tenant_uid must be unique")
	}
	if indexNames["oauth_accounts"][legacyOAuthUniqueIndex] {
		t.Error("the tenant-blind oauth_accounts index must not be provisioned")
	}
}

func TestEnsureIndexes_NilDB(t *testing.T) {
	err := EnsureIndexes(context.Background(), nil)
	if err != nil {
		t.Fatalf("expected nil on nil db, got: %v", err)
	}
}

func TestNormalizeMongoError(t *testing.T) {
	if err := NormalizeMongoError(nil); err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}

	genericErr := fmt.Errorf("connection refused")
	if err := NormalizeMongoError(genericErr); !errors.Is(err, genericErr) {
		t.Fatalf("expected generic error to pass through, got: %v", err)
	}

	// Construct mock mongo.ServerError for code 11000
	makeDupErr := func(msg string) error {
		return mongo.CommandError{
			Code:    11000,
			Message: msg,
		}
	}

	unmappedErr := &mongo.CommandError{
		Code:    11000,
		Message: "E11000 duplicate key error collection: test.misc index: some_other_index dup key: { foo: \"bar\" }",
	}

	unmappedEmailErr := &mongo.CommandError{
		Code:    11000,
		Message: "E11000 duplicate key error collection: test.newsletter index: newsletter_subscribers dup key: { email: \"user@example.com\" }",
	}

	tests := []struct {
		name    string
		err     error
		wantErr error
	}{
		{
			name:    "email duplicate by index name",
			err:     makeDupErr("E11000 duplicate key error collection: test.users index: uq_users_email dup key: { email: \"user@example.com\" }"),
			wantErr: autherr.ErrEmailAlreadyExists,
		},
		{
			name:    "email duplicate by field name",
			err:     makeDupErr("E11000 duplicate key error collection: test.users index: email_1 dup key: { email: \"user@example.com\" }"),
			wantErr: autherr.ErrEmailAlreadyExists,
		},
		{
			name:    "totp used code duplicate",
			err:     makeDupErr("E11000 duplicate key error collection: test.totp_used_codes index: uq_totp_used_codes_user_code dup key: { user_id: \"uid\", code_hash: BinData(0, ...) }"),
			wantErr: autherr.ErrTOTPCodeReplayed,
		},
		{
			name:    "totp secrets duplicate user",
			err:     makeDupErr("E11000 duplicate key error collection: test.totp_secrets index: uq_totp_secrets_user_id dup key: { user_id: \"uid\" }"),
			wantErr: autherr.ErrTOTPAlreadyEnabled,
		},
		{
			name:    "oauth account duplicate provider uid",
			err:     makeDupErr("E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_uid dup key: { provider_id: \"google\", provider_user_id: \"123\" }"),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name:    "oauth account duplicate with email in dup key maps to oauth account error",
			err:     makeDupErr("E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_uid dup key: { provider_id: \"google\", email: \"user@example.com\" }"),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name:    "claim duplicate maps to claim sentinel",
			err:     makeDupErr(`E11000 duplicate key error collection: test.claimed_emails index: _id_ dup key: { _id: "user@example.com" }`),
			wantErr: autherr.ErrEmailClaimed,
		},
		{
			name:    "users duplicate whose value contains the claim collection name stays an email duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.users index: uq_users_email dup key: { email: "claimed_emails@example.com" }`),
			wantErr: autherr.ErrEmailAlreadyExists,
		},
		{
			name:    "oauth duplicate whose value contains totp_secrets stays oauth duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "totp_secrets.user@example.com" }`),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name:    "totp secrets duplicate whose value contains provider_user_id stays totp duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.totp_secrets index: uq_totp_secrets_user_id dup key: { user_id: "provider_user_id-123" }`),
			wantErr: autherr.ErrTOTPAlreadyEnabled,
		},
		{
			name:    "users duplicate whose value contains totp_secrets stays email duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.users index: uq_users_email dup key: { email: "totp_secrets.user@example.com" }`),
			wantErr: autherr.ErrEmailAlreadyExists,
		},
		{
			name:    "users duplicate whose value contains provider_user_id stays email duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.users index: uq_users_email dup key: { email: "provider_user_id.user@example.com" }`),
			wantErr: autherr.ErrEmailAlreadyExists,
		},
		{
			name:    "unmapped duplicate whose value contains totp_secrets maps to ErrDuplicateKey",
			err:     makeDupErr(`E11000 duplicate key error collection: test.newsletter index: newsletter_subscribers dup key: { email: "totp_secrets.user@example.com" }`),
			wantErr: autherr.ErrDuplicateKey,
		},
		{
			name:    "unmapped duplicate whose value contains provider_user_id maps to ErrDuplicateKey",
			err:     makeDupErr(`E11000 duplicate key error collection: test.newsletter index: newsletter_subscribers dup key: { email: "provider_user_id.user@example.com" }`),
			wantErr: autherr.ErrDuplicateKey,
		},
		{
			name:    "claim duplicate whose value contains provider_user_id stays claim duplicate",
			err:     makeDupErr(`E11000 duplicate key error collection: test.claimed_emails index: _id_ dup key: { _id: "provider_user_id.user@example.com" }`),
			wantErr: autherr.ErrEmailClaimed,
		},
		{
			name: "wrapped command error quoting totp_secrets stays oauth duplicate",
			err: fmt.Errorf("insert totp_secrets.user@example.com: %w", mongo.CommandError{
				Code:    11000,
				Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "123" }`,
			}),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "write error totp duplicate whose value contains provider_user_id stays totp duplicate",
			err: mongo.WriteError{
				Code:    11000,
				Message: `E11000 duplicate key error collection: test.totp_secrets index: uq_totp_secrets_user_id dup key: { user_id: "provider_user_id-123" }`,
			},
			wantErr: autherr.ErrTOTPAlreadyEnabled,
		},
		{
			name: "bulk write oauth duplicate whose value contains totp_secrets stays oauth duplicate",
			err: mongo.BulkWriteException{
				WriteErrors: []mongo.BulkWriteError{{
					WriteError: mongo.WriteError{
						Code:    11000,
						Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "totp_secrets.user@example.com" }`,
					},
				}},
			},
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "wrapped pointer command error quoting totp_secrets stays oauth duplicate",
			err: fmt.Errorf("insert totp_secrets.user@example.com: %w", &mongo.CommandError{
				Code:    11000,
				Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "123" }`,
			}),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "wrapped pointer write exception quoting totp_secrets stays oauth duplicate",
			err: fmt.Errorf("insert totp_secrets.user@example.com: %w", &mongo.WriteException{
				WriteErrors: mongo.WriteErrors{{
					Code:    11000,
					Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "123" }`,
				}},
			}),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "wrapped pointer bulk write exception quoting totp_secrets stays oauth duplicate",
			err: fmt.Errorf("insert totp_secrets.user@example.com: %w", &mongo.BulkWriteException{
				WriteErrors: []mongo.BulkWriteError{{
					WriteError: mongo.WriteError{
						Code:    11000,
						Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "123" }`,
					},
				}},
			}),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "wrapped pointer write error quoting totp_secrets stays oauth duplicate",
			err: fmt.Errorf("insert totp_secrets.user@example.com: %w", &mongo.WriteError{
				Code:    11000,
				Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "123" }`,
			}),
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name: "write exception oauth duplicate whose value contains totp_secrets stays oauth duplicate",
			err: mongo.WriteException{
				WriteErrors: mongo.WriteErrors{{
					Code:    11000,
					Message: `E11000 duplicate key error collection: test.oauth_accounts index: uq_oauth_accounts_provider_tenant_uid dup key: { provider_id: "google", provider_tenant_id: "", provider_user_id: "totp_secrets.user@example.com" }`,
				}},
			},
			wantErr: autherr.ErrOAuthAccountAlreadyLinked,
		},
		{
			name:    "unmapped duplicate key error with email substring maps to ErrDuplicateKey",
			err:     unmappedEmailErr,
			wantErr: autherr.ErrDuplicateKey,
		},
		{
			name:    "unmapped duplicate key error maps to ErrDuplicateKey",
			err:     unmappedErr,
			wantErr: autherr.ErrDuplicateKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeMongoError(tt.err)
			if !errors.Is(got, tt.wantErr) {
				t.Fatalf("NormalizeMongoError(%v) = %v, want %v", tt.err, got, tt.wantErr)
			}
		})
	}
}

func TestStandaloneTransactionDetection(t *testing.T) {
	standaloneErrors := []error{
		fmt.Errorf("Command startTransaction failed: Transaction numbers are only allowed on a replica set member or mongos"),
		fmt.Errorf("error code 20: transaction numbers are only allowed on a replica set member"),
		fmt.Errorf("standalone instance does not support transactions"),
		mongo.CommandError{Code: 115, Name: "CommandNotSupportedOnStandalone", Message: "command not supported on standalone"},
		&mongo.CommandError{Code: 115, Name: "CommandNotSupportedOnStandalone"},
		mongo.CommandError{Code: 20, Message: "illegal operation"},
	}

	for _, err := range standaloneErrors {
		if !isStandaloneTransactionError(err) {
			t.Errorf("expected isStandaloneTransactionError(%v) = true, got false", err)
		}
	}

	nonStandaloneErrors := []error{
		fmt.Errorf("context deadline exceeded"),
		fmt.Errorf("connection reset by peer"),
		fmt.Errorf("write error on database standalone_test.users: duplicate key"),
		fmt.Errorf("database name contains standalone but this is a normal query error"),
		nil,
	}

	for _, err := range nonStandaloneErrors {
		if isStandaloneTransactionError(err) {
			t.Errorf("expected isStandaloneTransactionError(%v) = false, got true", err)
		}
	}
}

func TestEnsureIndexes_ModelsAndNilDatabase(t *testing.T) {
	if err := EnsureIndexes(context.Background(), nil); err != nil {
		t.Fatalf("expected nil error on nil database, got: %v", err)
	}

	specs := IndexSpecifications()
	expectedCollections := []string{
		"users",
		"sessions",
		"verification_tokens",
		"password_reset_tokens",
		"oauth_accounts",
		"totp_secrets",
		"totp_used_codes",
		"two_factor_tokens",
		"audit_logs",
	}

	for _, col := range expectedCollections {
		models, ok := specs[col]
		if !ok || len(models) == 0 {
			t.Errorf("expected non-empty index models for collection %s", col)
		}
	}
}

// TestTenantScopeViolationFilter_RejectsArrays pins the array clause: $type:
// "string" matches an array containing a string, so {provider_tenant_id:
// ["tenant-a"]} would otherwise pass a gate that requires a string.
func TestTenantScopeViolationFilter_RejectsArrays(t *testing.T) {
	or, ok := tenantScopeViolationFilter()["$or"].(bson.A)
	if !ok || len(or) != 2 {
		t.Fatalf("tenant scope filter must be a two-clause $or: %#v", tenantScopeViolationFilter())
	}
	nonString, ok := or[0].(bson.M)["provider_tenant_id"].(bson.M)
	if !ok {
		t.Fatalf("unexpected first clause: %#v", or[0])
	}
	if not, ok := nonString["$not"].(bson.M); !ok || not["$type"] != "string" {
		t.Fatalf("first clause must exclude non-strings: %#v", or[0])
	}
	array, ok := or[1].(bson.M)["provider_tenant_id"].(bson.M)
	if !ok || array["$type"] != "array" {
		t.Fatalf("second clause must exclude arrays: %#v", or[1])
	}
}

// TestIsMissingIndex pins the not-found classification that keeps a repeated
// startup from failing on an index the previous run already dropped.
func TestIsMissingIndex(t *testing.T) {
	for _, code := range []int32{26, 27} {
		if !isMissingIndex(mongo.CommandError{Code: code}) {
			t.Errorf("code %d must count as a missing index", code)
		}
	}
	if isMissingIndex(mongo.CommandError{Code: 11000}) {
		t.Error("duplicate key must not count as a missing index")
	}
	if isMissingIndex(fmt.Errorf("connection refused")) {
		t.Error("an unrelated error must not count as a missing index")
	}
}

func TestMongoConnect_InvalidURI(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabaseType = config.DatabaseTypeMongoDB
	cfg.DatabaseURL = "invalid://mongodb:not_a_valid_uri"
	cfg.MongoDB.Database = "testdb"
	cfg.MongoDB.ConnectTimeout = 100 * time.Millisecond

	store, err := Connect(cfg)
	if err == nil {
		_ = store.Close()
		t.Fatal("expected error on invalid mongo uri, got nil")
	}
}

func TestMongoConnect_ZeroConnectTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{name: "zero timeout", timeout: 0},
		{name: "negative timeout", timeout: -5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DatabaseType = config.DatabaseTypeMongoDB
			cfg.DatabaseURL = "mongodb://127.0.0.1:27017"
			cfg.MongoDB.Database = "testdb"
			cfg.MongoDB.ConnectTimeout = tc.timeout
			cfg.MongoDB.ServerSelectionTimeout = 50 * time.Millisecond

			start := time.Now()
			_, err := Connect(cfg)
			elapsed := time.Since(start)

			if err == nil {
				return
			}
			// When ConnectTimeout <= 0, the fallback must ensure pingCtx does not immediately
			// expire with a 0-duration deadline before server selection runs.
			// An immediate 0-duration context failure returns "failed to ping mongodb: context deadline exceeded"
			// without attempting server selection.
			if !strings.Contains(err.Error(), "server selection error") && strings.HasSuffix(err.Error(), "failed to ping mongodb: context deadline exceeded") {
				t.Fatalf("expected ping context not to expire immediately from zero-duration deadline, took %v, err: %v", elapsed, err)
			}
		})
	}
}

func TestMongoStore_NilClientOperations(t *testing.T) {
	opts := options.Client().ApplyURI("mongodb://127.0.0.1:27017")
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()
	dbInst := client.Database("test_db")

	tests := []struct {
		name     string
		client   *mongo.Client
		database *mongo.Database
	}{
		{name: "nil client and database", client: nil, database: nil},
		{name: "nil client", client: nil, database: dbInst},
		{name: "nil database", client: client, database: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, err := New(tc.client, tc.database, false)
			if store != nil {
				t.Fatalf("expected nil store, got %v", store)
			}
			if !errors.Is(err, autherr.ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
				t.Fatalf("expected *autherr.Error with CodeInvalidConfig, got %v", err)
			}
		})
	}
}

func TestMongoStore_ResolveCtx_DynamicBinding(t *testing.T) {
	store := &MongoStore{}
	ctx := context.Background()

	// Base store without session returns caller's context unchanged
	if store.resolveCtx(ctx) != ctx {
		t.Errorf("expected resolveCtx to return caller context when session is nil")
	}

	// Tx store created with nil session returns caller's context unchanged
	txStore := store.withSession(nil)
	if txStore.resolveCtx(ctx) != ctx {
		t.Errorf("expected resolveCtx to return caller context when session is nil")
	}
}

func TestMongoStore_CanceledContext_AllMethods(t *testing.T) {
	opts := options.Client().
		ApplyURI("mongodb://127.0.0.1:27017").
		SetServerSelectionTimeout(1 * time.Millisecond).
		SetConnectTimeout(1 * time.Millisecond).
		SetTimeout(1 * time.Millisecond)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()

	dbInst := client.Database("test_db")
	store, err := New(client, dbInst, false)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if store.Client() != client || store.Database() != dbInst {
		t.Fatal("Client() or Database() mismatch")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assertCanceled := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s expected error on canceled context, got nil", name)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%s expected context.Canceled, got: %v", name, err)
		}
	}

	uid := uuid.New()
	user := &db.User{
		ID:        uid,
		Email:     "test@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	assertCanceled("Users.Create", store.Users().Create(ctx, user))
	_, err = store.Users().GetByID(ctx, uid)
	assertCanceled("Users.GetByID", err)
	_, err = store.Users().GetByIDExclusive(ctx, uid)
	assertCanceled("Users.GetByIDExclusive", err)
	_, err = store.Users().GetByEmail(ctx, "test@example.com")
	assertCanceled("Users.GetByEmail", err)
	assertCanceled("Users.Update", store.Users().Update(ctx, user))
	assertCanceled("Users.UpdatePassword", store.Users().UpdatePassword(ctx, uid, "newpass"))
	_, err = store.Users().IncrementCredentialVersion(ctx, uid)
	assertCanceled("Users.IncrementCredentialVersion", err)
	assertCanceled("Users.SetEmailVerified", store.Users().SetEmailVerified(ctx, uid, true))
	assertCanceled("Users.Delete", store.Users().Delete(ctx, uid))

	sess := &db.Session{
		ID:                uuid.New(),
		UserID:            uid,
		IDHash:            "idhash",
		SessionType:       db.SessionTypeCookie,
		CreatedAt:         time.Now().UTC(),
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().Add(time.Hour),
	}
	assertCanceled("Sessions.Create", store.Sessions().Create(ctx, sess))
	_, err = store.Sessions().GetByID(ctx, sess.ID)
	assertCanceled("Sessions.GetByID", err)
	_, err = store.Sessions().GetByIDHash(ctx, "idhash")
	assertCanceled("Sessions.GetByIDHash", err)
	_, err = store.Sessions().ListByUserID(ctx, uid)
	assertCanceled("Sessions.ListByUserID", err)
	assertCanceled("Sessions.UpdateLastActive", store.Sessions().UpdateLastActive(ctx, sess.ID, time.Now().UTC()))
	n, err := store.Sessions().Delete(ctx, sess.ID)
	if n != 0 {
		t.Fatalf("Sessions.Delete canceled ctx: count=%d", n)
	}
	assertCanceled("Sessions.Delete", err)
	_, err = store.Sessions().DeleteByIDHash(ctx, "idhash")
	assertCanceled("Sessions.DeleteByIDHash", err)
	_, err = store.Sessions().DeleteIfStale(ctx, sess.ID, time.Now().UTC())
	assertCanceled("Sessions.DeleteIfStale", err)
	_, err = store.Sessions().DeleteIfStaleByIDHash(ctx, "idhash", time.Now().UTC())
	assertCanceled("Sessions.DeleteIfStaleByIDHash", err)
	n, err = store.Sessions().DeleteByUserID(ctx, uid)
	if n != 0 {
		t.Fatalf("Sessions.DeleteByUserID canceled ctx: count=%d", n)
	}
	assertCanceled("Sessions.DeleteByUserID", err)
	_, err = store.Sessions().DeleteExpired(ctx, time.Now().UTC(), time.Now().UTC())
	assertCanceled("Sessions.DeleteExpired", err)
	n, err = store.Sessions().DeleteExpiredByUserID(ctx, uid, time.Now().UTC(), time.Now().UTC())
	if n != 0 {
		t.Fatalf("Sessions.DeleteExpiredByUserID canceled ctx: count=%d", n)
	}
	assertCanceled("Sessions.DeleteExpiredByUserID", err)

	vtok := &db.VerificationToken{
		TokenHash: []byte("vtok"),
		UserID:    uid,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	assertCanceled("VerificationTokens.Create", store.VerificationTokens().Create(ctx, vtok))
	_, err = store.VerificationTokens().GetByTokenHash(ctx, []byte("vtok"))
	assertCanceled("VerificationTokens.GetByTokenHash", err)
	_, err = store.VerificationTokens().Delete(ctx, []byte("vtok"))
	assertCanceled("VerificationTokens.Delete", err)
	n, err = store.VerificationTokens().DeleteByUserID(ctx, uid)
	if n != 0 {
		t.Fatalf("VerificationTokens.DeleteByUserID canceled ctx: count=%d", n)
	}
	assertCanceled("VerificationTokens.DeleteByUserID", err)

	rtok := &db.PasswordResetToken{
		TokenHash: []byte("rtok"),
		UserID:    uid,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	assertCanceled("PasswordResetTokens.Create", store.PasswordResetTokens().Create(ctx, rtok))
	_, err = store.PasswordResetTokens().GetByTokenHash(ctx, []byte("rtok"))
	assertCanceled("PasswordResetTokens.GetByTokenHash", err)
	_, err = store.PasswordResetTokens().Delete(ctx, []byte("rtok"))
	assertCanceled("PasswordResetTokens.Delete", err)
	n, err = store.PasswordResetTokens().DeleteByUserID(ctx, uid)
	if n != 0 {
		t.Fatalf("PasswordResetTokens.DeleteByUserID canceled ctx: count=%d", n)
	}
	assertCanceled("PasswordResetTokens.DeleteByUserID", err)
	_, err = store.PasswordResetTokens().ConsumeToken(ctx, []byte("rtok"), time.Now().UTC())
	assertCanceled("PasswordResetTokens.ConsumeToken", err)

	acc := &db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         uid,
		ProviderID:     "github",
		ProviderUserID: "gh_user_42",
	}
	assertCanceled("OAuthAccounts.Create", store.OAuthAccounts().Create(ctx, acc))
	_, err = store.OAuthAccounts().GetByProvider(ctx, "github", "", "gh_user_42")
	assertCanceled("OAuthAccounts.GetByProvider", err)
	_, err = store.OAuthAccounts().GetByUserID(ctx, uid)
	assertCanceled("OAuthAccounts.GetByUserID", err)
	assertCanceled("OAuthAccounts.UpdateProviderUserID", store.OAuthAccounts().UpdateProviderUserID(ctx, acc.ID, "123_upd"))
	assertCanceled("OAuthAccounts.Delete", store.OAuthAccounts().Delete(ctx, acc.ID))
	assertCanceled("OAuthAccounts.DeleteByUserID", store.OAuthAccounts().DeleteByUserID(ctx, uid))

	sec := &db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          uid,
		EncryptedSecret: []byte("sec"),
	}
	assertCanceled("Totp.CreateSecret", store.TOTP().CreateSecret(ctx, sec))
	_, err = store.TOTP().GetSecretByUserID(ctx, uid)
	assertCanceled("Totp.GetSecretByUserID", err)
	_, err = store.TOTP().GetSecretByUserIDExclusive(ctx, uid)
	assertCanceled("Totp.GetSecretByUserIDExclusive", err)
	assertCanceled("Totp.EnableSecret", store.TOTP().EnableSecret(ctx, sec.ID, []byte("[]")))
	_, err = store.TOTP().UpdateBackupCodesCAS(ctx, uid, []string{"1"}, []string{"2"})
	assertCanceled("Totp.UpdateBackupCodesCAS", err)
	assertCanceled("Totp.DeleteSecret", store.TOTP().DeleteSecret(ctx, uid))
	assertCanceled("Totp.DeleteUnconfirmedSecret", store.TOTP().DeleteUnconfirmedSecret(ctx, uid))
	_, err = store.TOTP().IsTOTPEnabled(ctx, uid)
	assertCanceled("Totp.IsTOTPEnabled", err)
	_, err = store.TOTP().HasUsedCode(ctx, uid, []byte("code"), time.Now().UTC())
	assertCanceled("Totp.HasUsedCode", err)

	usedCode := &db.TOTPUsedCode{
		ID:       uuid.New(),
		UserID:   uid,
		CodeHash: []byte("code"),
		UsedAt:   time.Now().UTC(),
	}
	assertCanceled("Totp.RecordUsedCode", store.TOTP().RecordUsedCode(ctx, usedCode))
	assertCanceled("Totp.PruneUsedCodes", store.TOTP().PruneUsedCodes(ctx, uid, time.Now().UTC()))

	tfTok := &db.TwoFactorToken{
		ID:        uuid.New(),
		UserID:    uid,
		TokenHash: []byte("tf"),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	assertCanceled("Totp.CreateTwoFactorToken", store.TOTP().CreateTwoFactorToken(ctx, tfTok))
	_, err = store.TOTP().GetTwoFactorToken(ctx, []byte("tf"))
	assertCanceled("Totp.GetTwoFactorToken", err)
	_, err = store.TOTP().IncrementTwoFactorAttempts(ctx, []byte("tf"), 5, time.Now().UTC())
	assertCanceled("Totp.IncrementTwoFactorAttempts", err)
	_, err = store.TOTP().ConsumeTwoFactorToken(ctx, []byte("tf"), 5, time.Now().UTC())
	assertCanceled("Totp.ConsumeTwoFactorToken", err)
	_, err = store.TOTP().DeleteTwoFactorToken(ctx, tfTok.ID)
	assertCanceled("Totp.DeleteTwoFactorToken", err)
	assertCanceled("Totp.DeleteTwoFactorTokensByUserID", store.TOTP().DeleteTwoFactorTokensByUserID(ctx, uid))

	assertCanceled("Ping", store.Ping(ctx))
	assertCanceled("Transaction", store.Transaction(ctx, func(txStore db.Store) error {
		return nil
	}))
	_ = store.Close()
}

// TestOAuthTokenSetDoc pins the write payload both token paths share: every
// token column is overwritten, and a nil expiry is written as null so it decodes
// back to a nil pointer instead of a year-1 time.
func TestOAuthTokenSetDoc(t *testing.T) {
	expiresAt := time.Now().UTC().Truncate(time.Millisecond)
	doc := oauthTokenSetDoc(db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("a", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	})
	want := []string{
		"access_token_ciphertext", "refresh_token_ciphertext", "refresh_token_fingerprint",
		"token_scope", "token_expires_at", "updated_at",
	}
	if len(doc) != len(want) {
		t.Fatalf("payload has %d keys; want %d: %v", len(doc), len(want), doc)
	}
	for _, key := range want {
		if _, ok := doc[key]; !ok {
			t.Fatalf("payload is missing %q: %v", key, doc)
		}
	}
	if got, ok := doc["token_expires_at"].(time.Time); !ok || !got.Equal(expiresAt) {
		t.Fatalf("token_expires_at = %v; want %v", doc["token_expires_at"], expiresAt)
	}

	// An all-empty record clears the columns and leaves the expiry unset.
	cleared := oauthTokenSetDoc(db.OAuthTokenRecord{})
	for _, key := range want[:4] {
		if cleared[key] != "" {
			t.Fatalf("cleared %q = %v; want empty string", key, cleared[key])
		}
	}
	if cleared["token_expires_at"] != nil {
		t.Fatalf("cleared token_expires_at = %v; want nil", cleared["token_expires_at"])
	}

	// The null must survive a BSON round trip as a nil pointer, not a zero time.
	data, err := bson.Marshal(bson.M{
		"_id": uuid.New().String(), "token_expires_at": cleared["token_expires_at"],
	})
	if err != nil {
		t.Fatalf("bson.Marshal failed: %v", err)
	}
	var roundTripped OAuthAccountDoc
	if err := bson.Unmarshal(data, &roundTripped); err != nil {
		t.Fatalf("bson.Unmarshal failed: %v", err)
	}
	if roundTripped.TokenExpiresAt != nil {
		t.Fatalf("null token_expires_at decoded as %v; want nil", roundTripped.TokenExpiresAt)
	}
}

// TestOAuthPartialTokenWrites pins the payloads of the writes that own a single
// column group: a refresh-only clear cannot blank the access columns, a rotated
// pair leaves them to their own writer, and the absent-value filter also matches
// documents written before the token columns existed.
func TestOAuthPartialTokenWrites(t *testing.T) {
	refreshColumns := []string{"refresh_token_ciphertext", "refresh_token_fingerprint", "updated_at"}

	cleared := oauthRefreshClearSet()
	if len(cleared) != len(refreshColumns) {
		t.Fatalf("clear payload has %d keys; want %d: %v", len(cleared), len(refreshColumns), cleared)
	}
	for _, key := range refreshColumns[:2] {
		if cleared[key] != "" {
			t.Fatalf("cleared %q = %v; want empty", key, cleared[key])
		}
	}
	if _, ok := cleared["updated_at"].(time.Time); !ok {
		t.Fatalf("clear payload updated_at = %T; want time.Time", cleared["updated_at"])
	}
	for _, key := range []string{"access_token_ciphertext", "token_scope", "token_expires_at"} {
		if _, ok := cleared[key]; ok {
			t.Fatalf("refresh clear writes %q: %v", key, cleared)
		}
	}

	rotated := oauthRefreshPairSet(db.OAuthTokenRecord{
		AccessTokenCiphertext:   "rotated-access",
		RefreshTokenCiphertext:  "rotated-refresh",
		RefreshTokenFingerprint: strings.Repeat("a", 64),
		TokenScope:              "offline_access",
	})
	if len(rotated) != len(refreshColumns) {
		t.Fatalf("rotated payload has %d keys; want %d: %v", len(rotated), len(refreshColumns), rotated)
	}
	if rotated["refresh_token_ciphertext"] != "rotated-refresh" ||
		rotated["refresh_token_fingerprint"] != strings.Repeat("a", 64) {
		t.Fatalf("rotated payload = %v; want the refresh pair", rotated)
	}
	for _, key := range []string{"access_token_ciphertext", "token_scope", "token_expires_at"} {
		if _, ok := rotated[key]; ok {
			t.Fatalf("rotated payload writes %q: %v", key, rotated)
		}
	}

	for _, field := range []string{"refresh_token_fingerprint", "access_token_ciphertext"} {
		filter := bson.M{"_id": "id", "$or": oauthAbsentOr(field)}
		or, ok := filter["$or"].([]bson.M)
		if !ok || len(or) != 2 {
			t.Fatalf("%s absent filter = %v; want two alternatives", field, filter["$or"])
		}
		if or[0][field] != "" {
			t.Fatalf("%s absent filter does not match the empty column: %v", field, or[0])
		}
		exists, ok := or[1][field].(bson.M)
		if !ok || exists["$exists"] != false {
			t.Fatalf("%s absent filter does not match a missing column: %v", field, or[1])
		}
	}
}

func TestIncrementCredentialVersionFilter_PreMutationBounds(t *testing.T) {
	uid := uuid.New()
	filter := incrementCredentialVersionFilter(uid)
	if filter["_id"] != uid.String() {
		t.Fatalf("filter _id = %v, want %s", filter["_id"], uid.String())
	}
	if _, hasDirect := filter["credential_version"]; hasDirect {
		t.Fatalf("credential_version must be inside $or, got top-level %v", filter["credential_version"])
	}
	or, ok := filter["$or"].(bson.A)
	if !ok || len(or) != 2 {
		t.Fatalf("$or filter = %#v, want 2-element bson.A", filter["$or"])
	}

	boundsDoc, ok := or[0].(bson.M)
	if !ok {
		t.Fatalf("$or[0] = %T, want bson.M", or[0])
	}
	bounds, ok := boundsDoc["credential_version"].(bson.M)
	if !ok {
		t.Fatalf("$or[0].credential_version = %T, want bson.M", boundsDoc["credential_version"])
	}
	if bounds["$gte"] != 0 || bounds["$lt"] != math.MaxInt32 {
		t.Fatalf("credential_version bounds = %v, want {$gte: 0, $lt: %d}", bounds, math.MaxInt32)
	}

	missingDoc, ok := or[1].(bson.M)
	if !ok {
		t.Fatalf("$or[1] = %T, want bson.M", or[1])
	}
	missing, ok := missingDoc["credential_version"].(bson.M)
	if !ok {
		t.Fatalf("$or[1].credential_version = %T, want bson.M", missingDoc["credential_version"])
	}
	if exists, ok := missing["$exists"].(bool); !ok || exists {
		t.Fatalf("credential_version missing clause = %v, want {$exists: false}", missing)
	}
}

func TestNew_AllowNonTransactionalRejected(t *testing.T) {
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		t.Fatalf("mongo.Connect: %v", err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()

	_, err = New(client, client.Database("testdb"), true)
	if !errors.Is(err, autherr.ErrInvalidConfig) {
		t.Fatalf("New(..., allowNonTransactional=true) = %v, want ErrInvalidConfig", err)
	}
}

func TestMongoStore_LockUserSerialization(t *testing.T) {
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		t.Fatalf("mongo.Connect: %v", err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()

	store, err := New(client, client.Database("testdb"), false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	uid := uuid.New()
	const workers = 16
	counter := 0
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx := store.withSession(nil)
			tx.heldLocks = make(map[uuid.UUID]struct{})
			defer tx.releaseLocks()

			if _, err := tx.lockUser(context.Background(), uid); err != nil {
				t.Errorf("lockUser: %v", err)
				return
			}
			if _, err := tx.lockUser(context.Background(), uid); err != nil { // re-entrant within same tx must not deadlock
				t.Errorf("re-entrant lockUser: %v", err)
				return
			}
			counter++
		}()
	}
	wg.Wait()
	if counter != workers {
		t.Fatalf("counter = %d, want %d", counter, workers)
	}
	if got := len(store.userLocks.locks); got != 0 {
		t.Fatalf("userLocks len = %d, want 0 after release", got)
	}

	// Deterministic mutual-exclusion check without -race: second caller must block until first releases.
	tx1 := store.withSession(nil)
	tx1.heldLocks = make(map[uuid.UUID]struct{})
	if _, err := tx1.lockUser(context.Background(), uid); err != nil {
		t.Fatalf("tx1 lockUser: %v", err)
	}

	acquired := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		tx2 := store.withSession(nil)
		tx2.heldLocks = make(map[uuid.UUID]struct{})
		defer tx2.releaseLocks()
		if _, err := tx2.lockUser(context.Background(), uid); err != nil {
			errCh <- err
			return
		}
		close(acquired)
	}()

	select {
	case <-acquired:
		tx1.releaseLocks()
		t.Fatal("tx2 acquired lock while tx1 still held it")
	case err := <-errCh:
		tx1.releaseLocks()
		t.Fatalf("tx2 lockUser: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	tx1.releaseLocks()

	select {
	case <-acquired:
	case err := <-errCh:
		t.Fatalf("tx2 lockUser: %v", err)
	case <-time.After(time.Second):
		t.Fatal("tx2 did not acquire lock after tx1 released")
	}
}

func TestMongoStore_LockUserContextCancel(t *testing.T) {
	m := newUserLockMap()
	uid := uuid.New()
	if err := m.acquire(context.Background(), uid); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.acquire(ctx, uid); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire on canceled ctx = %v, want context.Canceled", err)
	}

	m.release(uid)
	if got := len(m.locks); got != 0 {
		t.Fatalf("locks len = %d, want 0 after release", got)
	}
}

// TestMongoStore_DeleteCounts_Live pins the (int64, error) delete contract
// against a real MongoDB: an existing row counts 1, a repeat counts 0 with a
// nil error. It is skipped unless TEST_MONGO_URI points at a live server.
func TestMongoStore_DeleteCounts_Live(t *testing.T) {
	uri := os.Getenv("TEST_MONGO_URI")
	if uri == "" {
		t.Skip("TEST_MONGO_URI unset; no live MongoDB fixture")
	}

	cfg := config.DefaultConfig()
	cfg.DatabaseType = config.DatabaseTypeMongoDB
	cfg.DatabaseURL = uri
	cfg.MongoDB.Database = fmt.Sprintf(
		"goauth_test_delete_counts_%s",
		strings.ReplaceAll(uuid.New().String(), "-", ""),
	)
	store, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Database().Drop(context.Background())
		_ = store.Close()
	})

	ctx := context.Background()
	uid := uuid.New()
	assertCount := func(name string, got int64, err error, want int64) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: err = %v", name, err)
		}
		if got != want {
			t.Fatalf("%s: count = %d, want %d", name, got, want)
		}
	}
	newSession := func(idHash string, expiresAt time.Time) *db.Session {
		return &db.Session{
			ID:                uuid.New(),
			UserID:            uid,
			IDHash:            idHash,
			SessionType:       db.SessionTypeCookie,
			CreatedAt:         time.Now().UTC(),
			LastActiveAt:      time.Now().UTC(),
			AbsoluteExpiresAt: expiresAt.UTC(),
		}
	}

	sess := newSession("id_hash_one", time.Now().Add(time.Hour))
	if err := store.Sessions().Create(ctx, sess); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	n, err := store.Sessions().Delete(ctx, sess.ID)
	assertCount("Sessions.Delete existing", n, err, 1)
	n, err = store.Sessions().Delete(ctx, sess.ID)
	assertCount("Sessions.Delete missing", n, err, 0)

	for _, idHash := range []string{"id_hash_two", "id_hash_three"} {
		if err := store.Sessions().Create(ctx, newSession(idHash, time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("seed session %s: %v", idHash, err)
		}
	}
	n, err = store.Sessions().DeleteByUserID(ctx, uid)
	assertCount("Sessions.DeleteByUserID existing", n, err, 2)
	n, err = store.Sessions().DeleteByUserID(ctx, uid)
	assertCount("Sessions.DeleteByUserID missing", n, err, 0)

	expired := newSession("id_hash_expired", time.Now().Add(-time.Hour))
	if err := store.Sessions().Create(ctx, expired); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	now := time.Now().UTC()
	idleCutoff := now.Add(-time.Hour) // only the absolute-expiry branch matches
	n, err = store.Sessions().DeleteExpiredByUserID(ctx, uid, now, idleCutoff)
	assertCount("Sessions.DeleteExpiredByUserID expired", n, err, 1)
	n, err = store.Sessions().DeleteExpiredByUserID(ctx, uid, now, idleCutoff)
	assertCount("Sessions.DeleteExpiredByUserID missing", n, err, 0)

	vtok := &db.VerificationToken{
		TokenHash: []byte("vtok_hash"),
		UserID:    uid,
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
		CreatedAt: time.Now().UTC(),
	}
	if err := store.VerificationTokens().Create(ctx, vtok); err != nil {
		t.Fatalf("seed verification token: %v", err)
	}
	n, err = store.VerificationTokens().DeleteByUserID(ctx, uid)
	assertCount("VerificationTokens.DeleteByUserID existing", n, err, 1)
	n, err = store.VerificationTokens().DeleteByUserID(ctx, uid)
	assertCount("VerificationTokens.DeleteByUserID missing", n, err, 0)

	rtok := &db.PasswordResetToken{
		TokenHash: []byte("rtok_hash"),
		UserID:    uid,
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
		CreatedAt: time.Now().UTC(),
	}
	if err := store.PasswordResetTokens().Create(ctx, rtok); err != nil {
		t.Fatalf("seed password reset token: %v", err)
	}
	n, err = store.PasswordResetTokens().DeleteByUserID(ctx, uid)
	assertCount("PasswordResetTokens.DeleteByUserID existing", n, err, 1)
	n, err = store.PasswordResetTokens().DeleteByUserID(ctx, uid)
	assertCount("PasswordResetTokens.DeleteByUserID missing", n, err, 0)
}
