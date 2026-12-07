package gormstore

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	gormdriver "gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"

	"github.com/kaiizer777/go-auth/db"
)

func TestTotpRewrapSQL_ProjectionAndCAS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, store := setupTestDB(t)

	u := &db.User{Email: "rewrap-sql@example.com", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, u); err != nil {
		t.Fatalf("Users.Create: %v", err)
	}
	v1 := []byte("cipher-v1")
	sec := &db.TOTPSecret{
		UserID:          u.ID,
		EncryptedSecret: v1,
		BackupCodes:     []byte("[]"),
		Enabled:         true,
	}
	if err := store.TOTP().CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}

	rows, err := store.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListSecretsForRewrap: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != sec.ID || rows[0].SecretKid != "" || !bytes.Equal(rows[0].EncryptedSecret, v1) {
		t.Fatalf("unexpected initial rewrap projection: %+v", rows)
	}

	// CAS update succeeds when expectedCiphertext matches.
	v2 := []byte("cipher-v2")
	updated, err := store.TOTP().UpdateSecretForRewrap(ctx, sec.ID, v1, v2, "k2")
	if err != nil {
		t.Fatalf("UpdateSecretForRewrap: %v", err)
	}
	if !updated {
		t.Fatal("expected CAS update to succeed")
	}

	rows, err = store.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListSecretsForRewrap after update: %v", err)
	}
	if len(rows) != 1 || rows[0].SecretKid != "k2" || !bytes.Equal(rows[0].EncryptedSecret, v2) {
		t.Fatalf("unexpected updated rewrap projection: %+v", rows)
	}

	// CAS must reject stale expectedCiphertext.
	updated, err = store.TOTP().UpdateSecretForRewrap(ctx, sec.ID, v1, []byte("stale"), "k3")
	if err != nil {
		t.Fatalf("UpdateSecretForRewrap stale: %v", err)
	}
	if updated {
		t.Fatal("expected CAS to reject stale expectedCiphertext")
	}
}

func TestCreateInBatches_GeneratesMissingUUIDs(t *testing.T) {
	t.Parallel()
	database, _ := setupTestDB(t)

	presetID := uuid.New()
	ptrUsers := []*User{
		{Email: "batch1@example.com", PasswordHash: "h"},
		{ID: presetID, Email: "batch2@example.com", PasswordHash: "h"},
	}
	if err := database.CreateInBatches(ptrUsers, 2).Error; err != nil {
		t.Fatalf("CreateInBatches ptr slice: %v", err)
	}
	if ptrUsers[0].ID == uuid.Nil {
		t.Fatal("expected generated UUID for ptrUsers[0]")
	}
	if ptrUsers[1].ID != presetID {
		t.Fatalf("preset UUID overwritten: got %s, want %s", ptrUsers[1].ID, presetID)
	}

	valUsers := []User{
		{Email: "batch3@example.com", PasswordHash: "h"},
		{Email: "batch4@example.com", PasswordHash: "h"},
	}
	if err := database.CreateInBatches(&valUsers, 2).Error; err != nil {
		t.Fatalf("CreateInBatches value slice: %v", err)
	}
	for i, u := range valUsers {
		if u.ID == uuid.Nil {
			t.Fatalf("expected generated UUID for valUsers[%d]", i)
		}
	}
}

func TestStoreNilModelGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, store := setupTestDB(t)

	checks := []struct {
		name string
		err  error
	}{
		{"Users.Create", store.Users().Create(ctx, nil)},
		{"Users.Update", store.Users().Update(ctx, nil)},
		{"Sessions.Create", store.Sessions().Create(ctx, nil)},
		{"OAuthAccounts.Create", store.OAuthAccounts().Create(ctx, nil)},
		{"Totp.CreateSecret", store.TOTP().CreateSecret(ctx, nil)},
		{"Totp.RecordUsedCode", store.TOTP().RecordUsedCode(ctx, nil)},
		{"Totp.CreateTwoFactorToken", store.TOTP().CreateTwoFactorToken(ctx, nil)},
	}
	for _, tc := range checks {
		if tc.err == nil {
			t.Errorf("%s(nil): expected error, got nil", tc.name)
		} else if !strings.Contains(tc.err.Error(), "nil") {
			t.Errorf("%s(nil): unexpected error %v", tc.name, tc.err)
		}
	}
}

func TestAutoMigrate_DefaultModels(t *testing.T) {
	t.Parallel()
	if err := AutoMigrate(nil); err == nil {
		t.Fatal("expected error for nil database")
	}

	dbName := fmt.Sprintf("file:automigrate_%s?mode=memory&cache=shared", uuid.New().String())
	database, err := gormdriver.Open(sqlite.Open(dbName), &gormdriver.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("get sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if closeErr := sqlDB.Close(); closeErr != nil {
			t.Errorf("close sqlite db: %v", closeErr)
		}
	})

	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate idempotent: %v", err)
	}
	if !database.Migrator().HasTable(&db.ClaimedEmail{}) || !database.Migrator().HasTable(&db.User{}) {
		t.Fatal("expected AutoMigrate to create default tables")
	}
	if !database.Migrator().HasColumn(&db.TOTPSecret{}, "secret_kid") {
		t.Fatal("expected AutoMigrate to add totp_secrets.secret_kid")
	}

	ctx := context.Background()
	store, err := New(database)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u := &db.User{Email: "am@example.com", PasswordHash: "h", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := store.Users().Create(ctx, u); err != nil {
		t.Fatalf("Users.Create after AutoMigrate: %v", err)
	}

	v1 := []byte("cipher-v1")
	sec := &db.TOTPSecret{
		UserID:          u.ID,
		EncryptedSecret: v1,
		BackupCodes:     []byte("[]"),
		Enabled:         true,
	}
	if err := store.TOTP().CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret after AutoMigrate: %v", err)
	}
	rows, err := store.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListSecretsForRewrap after AutoMigrate: %v", err)
	}
	if len(rows) != 1 || rows[0].SecretKid != "" {
		t.Fatalf("unexpected rewrap rows: %+v", rows)
	}
	updated, err := store.TOTP().UpdateSecretForRewrap(ctx, sec.ID, v1, []byte("cipher-v2"), "k2")
	if err != nil || !updated {
		t.Fatalf("UpdateSecretForRewrap after AutoMigrate: updated=%v err=%v", updated, err)
	}
}

func TestIndexedByteColumns_DialectTypes(t *testing.T) {
	t.Parallel()
	models := []struct {
		name          string
		model         any
		fieldName     string
		expectedMySQL string
	}{
		{"VerificationToken.TokenHash", &VerificationToken{}, "TokenHash", "varbinary(32)"},
		{"PasswordResetToken.TokenHash", &PasswordResetToken{}, "TokenHash", "varbinary(32)"},
		{"TOTPUsedCode.CodeHash", &TOTPUsedCode{}, "CodeHash", "varbinary(32)"},
		{"TwoFactorToken.TokenHash", &TwoFactorToken{}, "TokenHash", "varbinary(32)"},
		{"TOTPSecret.EncryptedSecret", &TOTPSecret{}, "EncryptedSecret", "longblob"},
	}

	mysqlDialector := mysql.Dialector{}
	postgresDialector := postgres.Dialector{}
	cache := &sync.Map{}

	for _, tc := range models {
		t.Run(tc.name, func(t *testing.T) {
			s, err := schema.Parse(tc.model, cache, schema.NamingStrategy{})
			if err != nil {
				t.Fatalf("schema.Parse: %v", err)
			}
			field := s.LookUpField(tc.fieldName)
			if field == nil {
				t.Fatalf("field %s not found", tc.fieldName)
			}
			if got := mysqlDialector.DataTypeOf(field); got != tc.expectedMySQL {
				t.Errorf("mysql DataTypeOf(%s) = %q; want %s", tc.name, got, tc.expectedMySQL)
			}
			if got := postgresDialector.DataTypeOf(field); got != "bytea" {
				t.Errorf("postgres DataTypeOf(%s) = %q; want bytea", tc.name, got)
			}
		})
	}
}
