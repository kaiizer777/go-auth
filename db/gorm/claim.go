package gormstore

import (
	"context"
	stderrors "errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/errors"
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
	var claim db.ClaimedEmail
	if err := lockForUpdate(tx).Where("email = ?", key).First(&claim).Error; err != nil {
		return err
	}
	if claim.OwnerUserID != ownerID {
		return errors.ErrEmailClaimed
	}
	if verified && !claim.Verified {
		return tx.Model(&db.ClaimedEmail{}).Where("email = ? AND owner_user_id = ?", key, ownerID).Update("verified", true).Error
	}
	return nil
}

// AutoMigrate runs GORM AutoMigrate for models (or all go-auth models when none
// are provided), enforces MySQL utf8mb4_bin collation on claimed_emails.email,
// and ensures the migration-only totp_secrets.secret_kid column exists.
func AutoMigrate(database *gorm.DB, models ...any) error {
	if database == nil {
		return stderrors.New("gormstore: database is nil")
	}
	if len(models) == 0 {
		models = []any{
			&db.User{},
			&db.Session{},
			&db.VerificationToken{},
			&db.PasswordResetToken{},
			&db.OAuthAccount{},
			&db.TotpSecret{},
			&db.TotpUsedCode{},
			&db.TwoFactorToken{},
			&db.ClaimedEmail{},
		}
	}
	if err := database.AutoMigrate(models...); err != nil {
		return err
	}
	if dialectorIs(database, "mysql") && database.Migrator().HasTable(&db.ClaimedEmail{}) {
		if err := database.Exec(
			"ALTER TABLE claimed_emails MODIFY COLUMN email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL",
		).Error; err != nil {
			return err
		}
	}
	if database.Migrator().HasTable(&db.TotpSecret{}) && !database.Migrator().HasColumn(&db.TotpSecret{}, "secret_kid") {
		if err := database.Exec(
			"ALTER TABLE totp_secrets ADD COLUMN secret_kid VARCHAR(32) NOT NULL DEFAULT ''",
		).Error; err != nil {
			return err
		}
	}
	return nil
}
