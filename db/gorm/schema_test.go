package gormstore

import (
	"sync"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/db"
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

	prebuiltDDL := []string{
		`CREATE TABLE users (
			id varchar(36) PRIMARY KEY,
			email varchar(255) NOT NULL,
			password_hash varchar(255) NOT NULL,
			email_verified integer NOT NULL DEFAULT 0,
			role varchar(50) NOT NULL DEFAULT 'user',
			is_active integer NOT NULL DEFAULT 1,
			two_factor_enabled integer NOT NULL DEFAULT 0,
			totp_failed_attempts integer NOT NULL DEFAULT 0,
			totp_locked_until datetime,
			failed_login_attempts integer NOT NULL DEFAULT 0,
			locked_until datetime,
			created_at datetime,
			updated_at datetime
		)`,
		`CREATE UNIQUE INDEX idx_users_email_lower ON users (LOWER(email))`,
		`CREATE TABLE claimed_emails (
			email varchar(255) PRIMARY KEY,
			owner_user_id varchar(36) NOT NULL,
			claimed_at datetime NOT NULL
		)`,
		`CREATE INDEX idx_claimed_emails_owner_user_id ON claimed_emails (owner_user_id)`,
		`CREATE TABLE sessions (
			id varchar(36) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			id_hash varchar(64),
			refresh_token_hash varchar(255) NOT NULL,
			family_id varchar(64) NOT NULL,
			parent_session_id varchar(64),
			is_revoked integer NOT NULL DEFAULT 0,
			expires_at datetime NOT NULL,
			user_agent varchar(512),
			ip_address varchar(45),
			created_at datetime
		)`,
		`CREATE INDEX idx_sessions_user_id ON sessions (user_id)`,
		`CREATE UNIQUE INDEX idx_sessions_refresh_token_hash ON sessions (refresh_token_hash)`,
		`CREATE INDEX idx_sessions_family_id ON sessions (family_id)`,
		`CREATE TABLE verification_tokens (
			token_hash varchar(64) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			purpose varchar(32) NOT NULL DEFAULT 'email_verify',
			expires_at datetime NOT NULL,
			created_at datetime
		)`,
		`CREATE INDEX idx_verification_tokens_user_id ON verification_tokens (user_id)`,
		`CREATE TABLE password_reset_tokens (
			token_hash varchar(64) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			expires_at datetime NOT NULL,
			created_at datetime
		)`,
		`CREATE INDEX idx_password_reset_tokens_user_id ON password_reset_tokens (user_id)`,
		`CREATE TABLE oauth_accounts (
			id varchar(36) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			provider varchar(50) NOT NULL,
			provider_user_id varchar(255) NOT NULL,
			email varchar(255),
			encrypted_access_token blob,
			encrypted_refresh_token blob,
			token_expires_at datetime,
			created_at datetime,
			updated_at datetime
		)`,
		`CREATE INDEX idx_oauth_accounts_user_id ON oauth_accounts (user_id)`,
		`CREATE TABLE totp_secrets (
			id varchar(36) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			encrypted_secret blob NOT NULL,
			backup_codes json NOT NULL,
			secret_kid varchar(32) NOT NULL DEFAULT '',
			verified integer NOT NULL DEFAULT 0,
			created_at datetime,
			updated_at datetime
		)`,
		`CREATE UNIQUE INDEX uq_totp_secrets_user_id ON totp_secrets (user_id)`,
		`CREATE TABLE totp_used_codes (
			id varchar(36) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			code_hash varchar(64) NOT NULL,
			expires_at datetime NOT NULL,
			created_at datetime
		)`,
		`CREATE UNIQUE INDEX uq_totp_used_codes_user_code ON totp_used_codes (user_id, code_hash)`,
		`CREATE TABLE two_factor_tokens (
			id varchar(36) PRIMARY KEY,
			user_id varchar(36) NOT NULL,
			token_hash varchar(64) NOT NULL,
			expires_at datetime NOT NULL,
			used integer NOT NULL DEFAULT 0,
			created_at datetime
		)`,
		`CREATE INDEX idx_two_factor_tokens_user_id ON two_factor_tokens (user_id)`,
		`CREATE UNIQUE INDEX idx_two_factor_tokens_token_hash ON two_factor_tokens (token_hash)`,
	}
	for _, stmt := range prebuiltDDL {
		if err := database.Exec(stmt).Error; err != nil {
			t.Fatalf("exec prebuilt DDL: %v", err)
		}
	}

	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate on prebuilt schema failed: %v", err)
	}
	if err := AutoMigrate(database); err != nil {
		t.Fatalf("second AutoMigrate on prebuilt schema failed: %v", err)
	}

	type pragmaCol struct {
		Name string
		Type string
	}
	var cols []pragmaCol
	if err := database.Raw("PRAGMA table_info(totp_secrets)").Scan(&cols).Error; err != nil {
		t.Fatalf("PRAGMA table_info(totp_secrets): %v", err)
	}
	colTypes := make(map[string]string, len(cols))
	for _, c := range cols {
		colTypes[c.Name] = c.Type
	}
	if colTypes["id"] != "varchar(36)" {
		t.Fatalf("totp_secrets.id type = %q, want %q", colTypes["id"], "varchar(36)")
	}
	if colTypes["backup_codes"] != "json" {
		t.Fatalf("totp_secrets.backup_codes type = %q, want %q", colTypes["backup_codes"], "json")
	}
	if colTypes["secret_kid"] != "varchar(32)" {
		t.Fatalf("totp_secrets.secret_kid type = %q, want %q", colTypes["secret_kid"], "varchar(32)")
	}
}

func TestAutoMigrateConcurrentAndSharedConfig(t *testing.T) {
	sharedCfg := &gorm.Config{}
	db1, err := gorm.Open(sqlite.Open("file:automigrate_race?mode=memory&cache=shared"), sharedCfg)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	if err := AutoMigrate(db1); err != nil {
		t.Fatalf("initial AutoMigrate: %v", err)
	}
	db2 := db1.Session(&gorm.Session{NewDB: true})

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		target := db1
		if i%2 == 1 {
			target = db2
		}
		wg.Add(1)
		go func(d *gorm.DB) {
			defer wg.Done()
			if err := AutoMigrate(d); err != nil {
				errs <- err
			}
		}(target)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AutoMigrate failed: %v", err)
	}
}
