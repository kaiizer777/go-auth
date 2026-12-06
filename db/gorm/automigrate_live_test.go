package gormstore

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	gormdriver "gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth/db"
)

func TestAutoMigrate_LiveBackends(t *testing.T) {
	strict := os.Getenv("TEST_MATRIX_STRICT") == "1"

	cases := []struct {
		name      string
		envVar    string
		dialector func(dsn string) gormdriver.Dialector
	}{
		{
			name:   "MySQL",
			envVar: "TEST_MYSQL_DSN",
			dialector: func(dsn string) gormdriver.Dialector {
				return mysql.Open(dsn)
			},
		},
		{
			name:   "PostgreSQL",
			envVar: "TEST_POSTGRES_URL",
			dialector: func(dsn string) gormdriver.Dialector {
				return postgres.Open(dsn)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn := os.Getenv(tc.envVar)
			if dsn == "" {
				if strict {
					t.Fatalf("%s is not set while TEST_MATRIX_STRICT=1", tc.envVar)
				}
				t.Skipf("%s not set; skipping live %s AutoMigrate test", tc.envVar, tc.name)
			}

			database, err := gormdriver.Open(tc.dialector(dsn), &gormdriver.Config{
				Logger: logger.Discard,
			})
			if err != nil {
				t.Fatalf("open %s: %v", tc.name, err)
			}
			sqlDB, err := database.DB()
			if err != nil {
				t.Fatalf("get sql.DB for %s: %v", tc.name, err)
			}
			t.Cleanup(func() {
				if closeErr := sqlDB.Close(); closeErr != nil {
					t.Errorf("close %s db: %v", tc.name, closeErr)
				}
			})

			// Isolate to a fresh schema/database so HasTable/HasColumn prove AutoMigrate created them.
			sqlDB.SetMaxOpenConns(1)
			isolatedName := "am_live_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			switch tc.name {
			case "PostgreSQL":
				if err := database.Exec(fmt.Sprintf("CREATE SCHEMA %s", isolatedName)).Error; err != nil {
					t.Fatalf("create schema %s: %v", isolatedName, err)
				}
				t.Cleanup(func() {
					_ = database.Exec(fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", isolatedName)).Error
				})
				if err := database.Exec(fmt.Sprintf("SET search_path TO %s", isolatedName)).Error; err != nil {
					t.Fatalf("set search_path %s: %v", isolatedName, err)
				}
			case "MySQL":
				if err := database.Exec(fmt.Sprintf("CREATE DATABASE %s", isolatedName)).Error; err != nil {
					t.Fatalf("create database %s: %v", isolatedName, err)
				}
				t.Cleanup(func() {
					_ = database.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", isolatedName)).Error
				})
				if err := database.Exec(fmt.Sprintf("USE %s", isolatedName)).Error; err != nil {
					t.Fatalf("use database %s: %v", isolatedName, err)
				}
			}

			if err := AutoMigrate(database); err != nil {
				t.Fatalf("AutoMigrate (%s): %v", tc.name, err)
			}
			if err := AutoMigrate(database); err != nil {
				t.Fatalf("AutoMigrate idempotent (%s): %v", tc.name, err)
			}

			if !database.Migrator().HasTable(&db.ClaimedEmail{}) ||
				!database.Migrator().HasTable(&db.User{}) ||
				!database.Migrator().HasTable(&db.TOTPSecret{}) {
				t.Fatalf("expected AutoMigrate (%s) to create default tables", tc.name)
			}
			if !database.Migrator().HasColumn(&db.TOTPSecret{}, "secret_kid") {
				t.Fatalf("expected AutoMigrate (%s) to add totp_secrets.secret_kid", tc.name)
			}

			ctx := context.Background()
			store, err := New(database)
			if err != nil {
				t.Fatalf("New (%s): %v", tc.name, err)
			}

			now := time.Now().UTC()
			u := &db.User{
				Email:        fmt.Sprintf("am-%s@example.com", uuid.NewString()),
				PasswordHash: "h",
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			if err := store.Users().Create(ctx, u); err != nil {
				t.Fatalf("Users.Create after AutoMigrate (%s): %v", tc.name, err)
			}

			v1 := []byte("cipher-v1")
			sec := &db.TOTPSecret{
				UserID:          u.ID,
				EncryptedSecret: v1,
				BackupCodes:     []byte("[]"),
				Enabled:         true,
			}
			if err := store.TOTP().CreateSecret(ctx, sec); err != nil {
				t.Fatalf("CreateSecret after AutoMigrate (%s): %v", tc.name, err)
			}

			rows, err := store.TOTP().ListSecretsForRewrap(ctx, uuid.Nil, 10)
			if err != nil {
				t.Fatalf("ListSecretsForRewrap after AutoMigrate (%s): %v", tc.name, err)
			}
			found := false
			for _, row := range rows {
				if row.ID == sec.ID {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected rewrap rows to contain newly created secret %s (%s)", sec.ID, tc.name)
			}

			updated, err := store.TOTP().UpdateSecretForRewrap(ctx, sec.ID, v1, []byte("cipher-v2"), "k2")
			if err != nil || !updated {
				t.Fatalf("UpdateSecretForRewrap after AutoMigrate (%s): updated=%v err=%v", tc.name, updated, err)
			}
		})
	}
}
