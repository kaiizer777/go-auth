package unit_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
	"github.com/kaiizer777/go-auth/totp"
)

func testRewrapKeyBase64(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestTotpRewrapSecrets_EndToEndGORM(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dbName := fmt.Sprintf("file:rewrap_e2e_%s?mode=memory&cache=shared", uuid.New().String())
	database, err := gorm.Open(sqlite.Open(dbName), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := gormstore.AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	if err := database.Exec("ALTER TABLE totp_secrets ADD COLUMN secret_kid VARCHAR(32) NOT NULL DEFAULT ''").Error; err != nil {
		t.Fatalf("add secret_kid: %v", err)
	}

	store := gormstore.New(database)
	k1 := testRewrapKeyBase64(0x11)
	k2 := testRewrapKeyBase64(0x22)

	oldCrypt, err := totp.NewCrypto(config.TOTPConfig{Keyring: "k1:" + k1})
	if err != nil {
		t.Fatalf("NewCrypto old: %v", err)
	}

	u := &db.User{Email: "rewrap-e2e@example.com", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, u); err != nil {
		t.Fatalf("Users.Create: %v", err)
	}
	blobV1, err := oldCrypt.Encrypt(u.ID, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	sec := &db.TotpSecret{
		UserID:          u.ID,
		EncryptedSecret: blobV1,
		BackupCodes:     []byte("[]"),
		Enabled:         true,
	}
	if err := store.Totp().CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}

	newCfg := config.TOTPConfig{Keyring: "k2:" + k2 + ",k1:" + k1}
	rewritten, err := totp.RewrapSecrets(ctx, store, newCfg, nil)
	if err != nil {
		t.Fatalf("RewrapSecrets: %v", err)
	}
	if rewritten != 1 {
		t.Fatalf("rewritten = %d, want 1", rewritten)
	}

	rows, err := store.Totp().ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListSecretsForRewrap: %v", err)
	}
	if len(rows) != 1 || rows[0].SecretKid != "k2" {
		t.Fatalf("unexpected rewrap projection: %+v", rows)
	}

	newCrypt, err := totp.NewCrypto(newCfg)
	if err != nil {
		t.Fatalf("NewCrypto new: %v", err)
	}
	plain, err := newCrypt.Decrypt(u.ID, rows[0].EncryptedSecret)
	if err != nil || string(plain) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Decrypt after rewrap = (%q, %v)", plain, err)
	}
}
