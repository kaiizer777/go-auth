package gormstore

import (
	"testing"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/db"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openSchemaTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return database
}

func TestAutoMigrate_SecretKidOwnedByModel(t *testing.T) {
	database := openSchemaTestDB(t)
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate failed: %v", err)
	}

	if !database.Migrator().HasColumn(&db.TOTPSecret{}, "secret_kid") {
		t.Fatal("expected totp_secrets.secret_kid column after AutoMigrate")
	}

	sec := db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          uuid.New(),
		EncryptedSecret: []byte("enc"),
		BackupCodes:     []byte(`["code1"]`),
		SecretKid:       "k1",
	}
	if err := database.Create(&sec).Error; err != nil {
		t.Fatalf("create TOTPSecret: %v", err)
	}

	var got db.TOTPSecret
	if err := database.Where("id = ?", sec.ID).First(&got).Error; err != nil {
		t.Fatalf("read TOTPSecret: %v", err)
	}
	if got.SecretKid != "k1" {
		t.Fatalf("SecretKid = %q, want %q", got.SecretKid, "k1")
	}
}

func TestAutoMigrate_EmailUniquenessCaseInsensitive(t *testing.T) {
	database := openSchemaTestDB(t)
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate failed: %v", err)
	}

	u1 := db.User{
		ID:           uuid.New(),
		Email:        "Alice@Example.com",
		PasswordHash: "hash1",
	}
	if err := database.Create(&u1).Error; err != nil {
		t.Fatalf("create first user: %v", err)
	}

	u2 := db.User{
		ID:           uuid.New(),
		Email:        "alice@example.com",
		PasswordHash: "hash2",
	}
	if err := database.Create(&u2).Error; err == nil {
		t.Fatal("expected case-insensitive unique index to reject duplicate email")
	}
}

func TestAutoMigrate_IdempotentOnPrebuiltSchema(t *testing.T) {
	database := openSchemaTestDB(t)
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("first AutoMigrate failed: %v", err)
	}
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("second AutoMigrate failed: %v", err)
	}
}
