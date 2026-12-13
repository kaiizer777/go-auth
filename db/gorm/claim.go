package gormstore

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

func dialectorIs(tx *gorm.DB, name string) bool {
	return tx.Dialector != nil && strings.Contains(strings.ToLower(tx.Name()), name)
}

func lockForUpdate(tx *gorm.DB) *gorm.DB {
	if dialectorIs(tx, "sqlite") {
		return tx
	}
	return tx.Clauses(clause.Locking{Strength: "UPDATE"})
}

// claimInsertStatement builds the idempotent claim insert. A duplicate must not
// fail the statement: PostgreSQL aborts the whole transaction on a constraint
// error, so "insert, then inspect the error" cannot work there. MySQL needs its
// own no-op on-duplicate form; GORM's clause translation is not relied on.
func claimInsertStatement(tx *gorm.DB) string {
	const columns = "(email, owner_user_id, verified, created_at, updated_at) VALUES (?, ?, ?, ?, ?)"
	if dialectorIs(tx, "mysql") {
		return "INSERT INTO claimed_emails " + columns + " ON DUPLICATE KEY UPDATE email = email"
	}
	return "INSERT INTO claimed_emails " + columns + " ON CONFLICT (email) DO NOTHING"
}

// ClaimWithin takes the claim for email on behalf of ownerID inside the caller's
// transaction. It is the single arbiter both the store and the explicit import use:
// the insert blocks a competing writer, and the ownership decision is read back
// under a row lock.
func ClaimWithin(ctx context.Context, database *gorm.DB, email string, ownerID uuid.UUID, verified bool) error {
	key, err := db.ClaimKey(email)
	if err != nil {
		return err
	}
	if key == "" {
		return nil
	}
	tx := database.WithContext(ctx)
	now := time.Now().UTC()
	if err := tx.Exec(claimInsertStatement(tx), key, ownerID, verified, now, now).Error; err != nil {
		return NormalizeMySQLError(err)
	}
	// Locking read: under MySQL's default REPEATABLE READ a plain SELECT reuses
	// the snapshot an earlier statement in this transaction took, so it would miss
	// the claim a competing writer committed while this insert was blocked.
	var claim ClaimedEmail
	if err := lockForUpdate(tx).Where("email = ?", key).First(&claim).Error; err != nil {
		return err
	}
	if claim.OwnerUserID != ownerID {
		return autherr.ErrEmailClaimed
	}
	if verified && !claim.Verified {
		return tx.Model(&ClaimedEmail{}).Where("email = ? AND owner_user_id = ?", key, ownerID).Update("verified", true).Error
	}
	return nil
}

// AutoMigrate runs GORM AutoMigrate for models (or all go-auth models when none
// are provided), enforces MySQL utf8mb4_bin collation on claimed_emails.email,
// and ensures the case-insensitive unique index on users.email exists.
func AutoMigrate(database *gorm.DB, models ...any) error {
	if database == nil {
		return errors.New("gormstore: database is nil")
	}
	if len(models) == 0 {
		models = []any{
			&User{},
			&Session{},
			&VerificationToken{},
			&PasswordResetToken{},
			&OAuthAccount{},
			&TOTPSecret{},
			&TOTPUsedCode{},
			&TwoFactorToken{},
			&ClaimedEmail{},
			&AuditLog{},
			&WebAuthnCredential{},
			&WebAuthnChallenge{},
			&MagicLinkToken{},
		}
	}
	migrateDB, err := isolatedMigrateDB(database)
	if err != nil {
		return err
	}
	if err := applyDialectColumnTypes(migrateDB, models); err != nil {
		return err
	}
	if err := migrateDB.AutoMigrate(models...); err != nil {
		return err
	}
	if dialectorIs(database, "mysql") && database.Migrator().HasTable(&ClaimedEmail{}) {
		if err := database.Exec(
			"ALTER TABLE claimed_emails MODIFY COLUMN email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL",
		).Error; err != nil {
			return err
		}
	}
	if database.Migrator().HasTable(&User{}) && !database.Migrator().HasIndex(&User{}, "idx_users_email_lower") {
		stmt := "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email))"
		if dialectorIs(database, "mysql") {
			stmt = "CREATE UNIQUE INDEX idx_users_email_lower ON users ((LOWER(email)))"
		}
		if err := database.Exec(stmt).Error; err != nil {
			return err
		}
	}
	return nil
}

var uuidType = reflect.TypeOf(uuid.UUID{})

func isolatedMigrateDB(database *gorm.DB) (*gorm.DB, error) {
	cfg := &gorm.Config{
		NamingStrategy:                           database.NamingStrategy,
		Logger:                                   database.Logger,
		NowFunc:                                  database.NowFunc,
		DryRun:                                   database.DryRun,
		PrepareStmt:                              false,
		DisableAutomaticPing:                     true,
		DisableForeignKeyConstraintWhenMigrating: database.DisableForeignKeyConstraintWhenMigrating,
		IgnoreRelationshipsWhenMigrating:         database.IgnoreRelationshipsWhenMigrating,
		DisableNestedTransaction:                 database.DisableNestedTransaction,
		AllowGlobalUpdate:                        database.AllowGlobalUpdate,
		QueryFields:                              database.QueryFields,
		CreateBatchSize:                          database.CreateBatchSize,
		TranslateError:                           database.TranslateError,
		ConnPool:                                 database.ConnPool,
	}
	migrateDB, err := gorm.Open(cloneDialectorWithConn(database.Dialector, database.ConnPool), cfg)
	if err != nil {
		return nil, err
	}
	origSQLDB, origErr := database.DB()
	if newSQLDB, newErr := migrateDB.DB(); newErr == nil && newSQLDB != nil && (origErr != nil || newSQLDB != origSQLDB) {
		if closeErr := newSQLDB.Close(); closeErr != nil {
			return nil, closeErr
		}
	}
	migrateDB.ConnPool = database.ConnPool
	migrateDB.Statement.ConnPool = database.ConnPool
	return migrateDB, nil
}

func cloneDialectorWithConn(d gorm.Dialector, conn gorm.ConnPool) gorm.Dialector {
	if d == nil || conn == nil {
		return d
	}
	switch v := d.(type) {
	case mysql.Dialector:
		if v.Config == nil {
			return d
		}
		return mysql.Dialector{Config: cloneMySQLConfig(v.Config, conn)}
	case *mysql.Dialector:
		if v == nil || v.Config == nil {
			return d
		}
		return &mysql.Dialector{Config: cloneMySQLConfig(v.Config, conn)}
	case postgres.Dialector:
		if v.Config == nil {
			return d
		}
		return postgres.Dialector{Config: clonePostgresConfig(v.Config, conn)}
	case *postgres.Dialector:
		if v == nil || v.Config == nil {
			return d
		}
		return &postgres.Dialector{Config: clonePostgresConfig(v.Config, conn)}
	case sqlite.Dialector:
		v.Conn = conn
		return v
	case *sqlite.Dialector:
		if v == nil {
			return d
		}
		copyVal := *v
		copyVal.Conn = conn
		return &copyVal
	default:
		return d
	}
}

func cloneMySQLConfig(c *mysql.Config, conn gorm.ConnPool) *mysql.Config {
	cfgCopy := *c
	cfgCopy.Conn = conn
	if cfgCopy.ServerVersion != "" {
		cfgCopy.SkipInitializeWithVersion = true
	}
	return &cfgCopy
}

func clonePostgresConfig(c *postgres.Config, conn gorm.ConnPool) *postgres.Config {
	cfgCopy := *c
	cfgCopy.Conn = conn
	return &cfgCopy
}

func applyDialectColumnTypes(database *gorm.DB, models []any) error {
	isPostgres := dialectorIs(database, "postgres")
	for _, model := range models {
		stmt := &gorm.Statement{DB: database}
		if err := stmt.Parse(model); err != nil {
			return err
		}
		for _, field := range stmt.Schema.Fields {
			if field.FieldType == uuidType || field.FieldType == reflect.PointerTo(uuidType) {
				if isPostgres {
					field.DataType = schema.DataType("uuid")
				} else {
					field.DataType = schema.DataType("varchar(36)")
				}
			}
			if stmt.Schema.Table == "totp_secrets" && field.DBName == "backup_codes" {
				if isPostgres {
					field.DataType = schema.DataType("jsonb")
				} else {
					field.DataType = schema.DataType("json")
				}
			}
			if stmt.Schema.Table == "totp_secrets" && field.DBName == "encrypted_secret" {
				if isPostgres {
					field.DataType = schema.DataType("bytea")
				} else {
					field.DataType = schema.DataType("longblob")
				}
			}
		}
	}
	return nil
}
