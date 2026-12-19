package gormstore

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

const uuidCallbackName = "goauth:generate_uuid"

func assignUUID(v any) {
	switch m := v.(type) {
	case *User:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	case *Session:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	case *OAuthAccount:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	case *TOTPSecret:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	case *TOTPUsedCode:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	case *TwoFactorToken:
		if m != nil && m.ID == uuid.Nil {
			m.ID = uuid.New()
		}
	}
}

func assignUUIDs(dest any) {
	if dest == nil {
		return
	}
	rv := reflect.ValueOf(dest)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return
		}
		elem := rv.Elem()
		if elem.Kind() != reflect.Slice && elem.Kind() != reflect.Array {
			assignUUID(dest)
			return
		}
		rv = elem
	}
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return
	}
	for i := range rv.Len() {
		item := rv.Index(i)
		if item.Kind() == reflect.Pointer {
			if !item.IsNil() {
				assignUUID(item.Interface())
			}
			continue
		}
		if item.CanAddr() {
			assignUUID(item.Addr().Interface())
		}
	}
}

func registerUUIDCallback(database *gorm.DB) {
	if database == nil {
		return
	}
	cb := database.Callback().Create()
	if cb.Get(uuidCallbackName) != nil {
		return
	}
	_ = cb.Before("gorm:create").Register(uuidCallbackName, func(tx *gorm.DB) {
		if tx.Statement == nil || tx.Statement.Dest == nil {
			return
		}
		assignUUIDs(tx.Statement.Dest)
	})
}

func normalizeNotFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return autherr.ErrNotFound
	}
	return err
}

type userStore struct {
	db *gorm.DB
}

func (s *userStore) Create(ctx context.Context, user *db.User) error {
	if user == nil {
		return errors.New("gormstore: user is nil")
	}
	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	model := userFromDomain(user)
	err := s.db.WithContext(ctx).Create(model).Error
	if err != nil {
		return NormalizeMySQLError(err)
	}
	user.CredentialVersion = model.CredentialVersion
	user.CreatedAt = model.CreatedAt
	user.UpdatedAt = model.UpdatedAt
	return nil
}

func (s *userStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	var u User
	if err := s.db.WithContext(ctx).Where("id = ?", id).First(&u).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return u.toDomain(), nil
}

func (s *userStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	var u User
	if err := lockForUpdate(s.db.WithContext(ctx)).Where("id = ?", id).First(&u).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return u.toDomain(), nil
}

func (s *userStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	var u User
	if err := s.db.WithContext(ctx).Where("LOWER(email) = LOWER(?)", email).First(&u).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return u.toDomain(), nil
}

func (s *userStore) Update(ctx context.Context, user *db.User) error {
	if user == nil {
		return errors.New("gormstore: user is nil")
	}
	model := userFromDomain(user)
	res := s.db.WithContext(ctx).Model(&User{}).Where("id = ?", user.ID).Select("*").Omit("id", "created_at").Updates(model)
	if res.Error != nil {
		return NormalizeMySQLError(res.Error)
	}
	if res.RowsAffected == 0 {
		return autherr.New(autherr.CodeUserNotFound, "user not found", autherr.ErrNotFound)
	}
	user.UpdatedAt = model.UpdatedAt
	return nil
}

func (s *userStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	return s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("password_hash", passwordHash).Error
}

func (s *userStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	var newVersion uint32
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row struct {
			CredentialVersion int64
		}
		if err := lockForUpdate(tx).Model(&User{}).Select("credential_version").Where("id = ?", userID).First(&row).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if row.CredentialVersion < 0 || row.CredentialVersion >= math.MaxInt32 {
			return autherr.New(autherr.CodeDatabaseError, "credential version out of range", nil)
		}
		newVersion = uint32(row.CredentialVersion) + 1
		return tx.Model(&User{}).Where("id = ?", userID).Update("credential_version", newVersion).Error
	})
	if err != nil {
		return 0, err
	}
	return newVersion, nil
}

func (s *userStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("email_verified", verified).Error
}

func (s *userStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	limit = db.ClampPaginationLimit(limit)
	if offset < 0 {
		offset = 0
	}
	var rows []User
	if err := s.db.WithContext(ctx).
		Order("created_at DESC, id DESC").
		Limit(limit).
		Offset(offset).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*db.User, len(rows))
	for i := range rows {
		out[i] = rows[i].toDomain()
	}
	return out, nil
}

func (s *userStore) Delete(ctx context.Context, id uuid.UUID) error {
	// One transaction so a failure cannot release the account's addresses while
	// the account survives. The schema FK already cascades; the explicit sweep
	// keeps the invariant true for a store whose schema was built by
	// AutoMigrate, which creates no foreign keys. audit_logs is retained on
	// every adapter, so it is deliberately not swept.
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		children := []any{
			&Session{},
			&VerificationToken{},
			&PasswordResetToken{},
			&OAuthAccount{},
			&TOTPSecret{},
			&TOTPUsedCode{},
			&TwoFactorToken{},
			&MagicLinkToken{},
			&WebAuthnCredential{},
			&WebAuthnChallenge{},
		}
		for _, child := range children {
			err := tx.Where("user_id = ?", id).
				Delete(child).Error
			if err != nil {
				return err
			}
		}
		if err := tx.Where("owner_user_id = ?", id).
			Delete(&ClaimedEmail{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", id).Delete(&User{}).Error
	})
}

type sessionStore struct {
	db *gorm.DB
}

func (s *sessionStore) Create(ctx context.Context, session *db.Session) error {
	if session == nil {
		return errors.New("gormstore: session is nil")
	}
	if session.ID == uuid.Nil {
		session.ID = uuid.New()
	}
	model := sessionFromDomain(session)
	if err := s.db.WithContext(ctx).Create(model).Error; err != nil {
		return err
	}
	session.CreatedAt = model.CreatedAt
	return nil
}

func (s *sessionStore) GetByID(ctx context.Context, id uuid.UUID) (*db.Session, error) {
	var sess Session
	if err := s.db.WithContext(ctx).Where("id = ?", id).First(&sess).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return sess.toDomain(), nil
}

func (s *sessionStore) GetByIDHash(ctx context.Context, idHash string) (*db.Session, error) {
	var sess Session
	if err := s.db.WithContext(ctx).Where("id_hash = ?", idHash).First(&sess).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return sess.toDomain(), nil
}

func (s *sessionStore) ListByUserID(ctx context.Context, userID uuid.UUID) ([]*db.Session, error) {
	var rows []*Session
	if err := s.db.WithContext(ctx).Where("user_id = ?", userID).Order("last_active_at DESC").Limit(50).Find(&rows).Error; err != nil {
		return nil, err
	}
	sessions := make([]*db.Session, 0, len(rows))
	for _, r := range rows {
		sessions = append(sessions, r.toDomain())
	}
	return sessions, nil
}

func (s *sessionStore) UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error {
	return s.db.WithContext(ctx).Model(&Session{}).Where("id = ? AND last_active_at < ?", id, lastActive).Update("last_active_at", lastActive).Error
}

func (s *sessionStore) Delete(ctx context.Context, id uuid.UUID) (int64, error) {
	res := s.db.WithContext(ctx).Where("id = ?", id).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteByIDHash(ctx context.Context, idHash string) (int64, error) {
	res := s.db.WithContext(ctx).Where("id_hash = ?", idHash).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("id = ? AND last_active_at <= ?", id, lastActive).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("id_hash = ? AND last_active_at <= ?", idHash, lastActive).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res := s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("absolute_expires_at <= ? OR last_active_at <= ?", now, idleCutoff).Delete(&Session{})
	return res.RowsAffected, res.Error
}

func (s *sessionStore) DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("user_id = ? AND (absolute_expires_at <= ? OR last_active_at <= ?)", userID, now, idleCutoff).Delete(&Session{})
	return res.RowsAffected, res.Error
}

type verificationTokenStore struct {
	db *gorm.DB
}

func (s *verificationTokenStore) Create(ctx context.Context, token *db.VerificationToken) error {
	model := verificationTokenFromDomain(token)
	if err := s.db.WithContext(ctx).Create(model).Error; err != nil {
		return err
	}
	if token != nil {
		token.CreatedAt = model.CreatedAt
	}
	return nil
}

func (s *verificationTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.VerificationToken, error) {
	var tok VerificationToken
	if err := s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).First(&tok).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return tok.toDomain(), nil
}

func (s *verificationTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	res := s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).Delete(&VerificationToken{})
	return res.RowsAffected, res.Error
}

func (s *verificationTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res := s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&VerificationToken{})
	return res.RowsAffected, res.Error
}

func (s *verificationTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("expires_at <= ?", now.UTC()).Delete(&VerificationToken{})
	return res.RowsAffected, res.Error
}

type passwordResetTokenStore struct {
	db *gorm.DB
}

func (s *passwordResetTokenStore) Create(ctx context.Context, token *db.PasswordResetToken) error {
	model := passwordResetTokenFromDomain(token)
	if err := s.db.WithContext(ctx).Create(model).Error; err != nil {
		return err
	}
	if token != nil {
		token.CreatedAt = model.CreatedAt
	}
	return nil
}

func (s *passwordResetTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.PasswordResetToken, error) {
	var tok PasswordResetToken
	if err := s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).First(&tok).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return tok.toDomain(), nil
}

func (s *passwordResetTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	res := s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).Delete(&PasswordResetToken{})
	return res.RowsAffected, res.Error
}

func (s *passwordResetTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res := s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&PasswordResetToken{})
	return res.RowsAffected, res.Error
}

func (s *passwordResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	res := s.db.WithContext(ctx).Where("token_hash = ? AND expires_at > ?", tokenHash, now).Delete(&PasswordResetToken{})
	return res.RowsAffected > 0, res.Error
}

func (s *passwordResetTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("expires_at <= ?", now.UTC()).Delete(&PasswordResetToken{})
	return res.RowsAffected, res.Error
}

type magicLinkTokenStore struct {
	db *gorm.DB
}

func (s *magicLinkTokenStore) Create(ctx context.Context, token *db.MagicLinkToken) error {
	if token == nil || len(token.TokenHash) == 0 {
		return errors.New("magic link token hash must not be empty")
	}
	model := magicLinkTokenFromDomain(token)
	if err := s.db.WithContext(ctx).Create(model).Error; err != nil {
		return err
	}
	token.CreatedAt = model.CreatedAt
	return nil
}

func (s *magicLinkTokenStore) ConsumeByHash(ctx context.Context, tokenHash []byte, now time.Time) (*db.MagicLinkToken, error) {
	if len(tokenHash) == 0 {
		return nil, autherr.ErrNotFound
	}
	consumedAt := now.UTC()
	var tok MagicLinkToken
	// One transaction so the row lock taken by the claim holds until the read:
	// a concurrent DeleteExpired/DeleteByUserID cannot delete the row between
	// the UPDATE and the SELECT and turn a won claim into ErrNotFound.
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&MagicLinkToken{}).
			Where("token_hash = ? AND consumed_at IS NULL AND expires_at > ?", tokenHash, consumedAt).
			Update("consumed_at", consumedAt)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return autherr.ErrNotFound
		}
		return tx.Where("token_hash = ?", tokenHash).First(&tok).Error
	})
	if err != nil {
		return nil, normalizeNotFound(err)
	}
	return tok.toDomain(), nil
}

func (s *magicLinkTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("expires_at <= ?", now.UTC()).Delete(&MagicLinkToken{})
	return res.RowsAffected, res.Error
}

func (s *magicLinkTokenStore) DeleteByHash(ctx context.Context, tokenHash []byte) error {
	return s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).Delete(&MagicLinkToken{}).Error
}

func (s *magicLinkTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&MagicLinkToken{}).Error
}

type oauthAccountStore struct {
	db *gorm.DB
}

func (s *oauthAccountStore) Create(ctx context.Context, account *db.OAuthAccount) error {
	if account == nil {
		return errors.New("gormstore: oauth account is nil")
	}
	if account.ID == uuid.Nil {
		account.ID = uuid.New()
	}
	model := oauthAccountFromDomain(account)
	err := s.db.WithContext(ctx).Create(model).Error
	if err != nil {
		return NormalizeMySQLError(err)
	}
	account.CreatedAt = model.CreatedAt
	account.UpdatedAt = model.UpdatedAt
	return nil
}

func (s *oauthAccountStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	var acc OAuthAccount
	if err := s.db.WithContext(ctx).Where("provider_id = ? AND provider_tenant_id = ? AND provider_user_id = ?", providerID, providerTenantID, providerUserID).First(&acc).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return acc.toDomain(), nil
}

func (s *oauthAccountStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	var rows []*OAuthAccount
	// Most recently updated first: a user can hold two links for one provider
	// and the newest is the one a single-row lookup must resolve.
	if err := s.db.WithContext(ctx).Where("user_id = ?", userID).Order("updated_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	accounts := make([]*db.OAuthAccount, 0, len(rows))
	for _, r := range rows {
		accounts = append(accounts, r.toDomain())
	}
	return accounts, nil
}

func (s *oauthAccountStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, providerUserID string) error {
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).Where("id = ?", id).Update("provider_user_id", providerUserID)
	if err := res.Error; err != nil {
		return NormalizeMySQLError(err)
	}
	if res.RowsAffected == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

func (s *oauthAccountStore) Delete(ctx context.Context, id uuid.UUID) error {
	return s.db.WithContext(ctx).Where("id = ?", id).Delete(&OAuthAccount{}).Error
}

func (s *oauthAccountStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&OAuthAccount{}).Error
}

// oauthTokenUpdates builds the column payload both write paths share. updated_at
// is always restamped, so the row changes unless a retry lands inside the same
// timestamp precision with an identical record.
func oauthTokenUpdates(rec db.OAuthTokenRecord) map[string]any {
	return map[string]any{
		"access_token_ciphertext":   rec.AccessTokenCiphertext,
		"refresh_token_ciphertext":  rec.RefreshTokenCiphertext,
		"refresh_token_fingerprint": rec.RefreshTokenFingerprint,
		"token_scope":               rec.TokenScope,
		"token_expires_at":          rec.TokenExpiresAt,
		"updated_at":                time.Now().UTC(),
	}
}

func (s *oauthAccountStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).Where("id = ?", id).Updates(oauthTokenUpdates(rec))
	if err := res.Error; err != nil {
		return NormalizeMySQLError(err)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	// MySQL reports 0 affected rows for an UPDATE that changes nothing (identical
	// tokens saved inside the same microsecond), so zero rows alone cannot prove
	// the account is missing. CAS needs no equivalent: there a no-op reports a
	// miss and the caller re-reads the winner's token, which is the same outcome.
	var exists int64
	if err := s.db.WithContext(ctx).Model(&OAuthAccount{}).Where("id = ?", id).Count(&exists).Error; err != nil {
		return NormalizeMySQLError(err)
	}
	if exists == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

func (s *oauthAccountStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, expectedFingerprint string, rec db.OAuthTokenRecord) (bool, error) {
	if expectedFingerprint == "" {
		return false, nil
	}
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND refresh_token_fingerprint = ?", id, expectedFingerprint).
		Updates(oauthTokenUpdates(rec))
	if err := res.Error; err != nil {
		return false, NormalizeMySQLError(err)
	}
	return res.RowsAffected > 0, nil
}

func (s *oauthAccountStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND refresh_token_fingerprint = ?", id, "").
		Updates(oauthTokenUpdates(rec))
	if err := res.Error; err != nil {
		return false, NormalizeMySQLError(err)
	}
	return res.RowsAffected > 0, nil
}

// oauthAccessUpdates is the column payload for an access-only write: the refresh
// columns are deliberately absent so a tokenless grant cannot erase them.
func oauthAccessUpdates(rec db.OAuthTokenRecord) map[string]any {
	return map[string]any{
		"access_token_ciphertext": rec.AccessTokenCiphertext,
		"token_scope":             rec.TokenScope,
		"token_expires_at":        rec.TokenExpiresAt,
		"updated_at":              time.Now().UTC(),
	}
}

func (s *oauthAccountStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).Where("id = ?", id).Updates(oauthAccessUpdates(rec))
	if err := res.Error; err != nil {
		return NormalizeMySQLError(err)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	// Same MySQL no-op caveat as SaveOAuthTokens: zero affected rows alone does
	// not prove the account is missing.
	var exists int64
	if err := s.db.WithContext(ctx).Model(&OAuthAccount{}).Where("id = ?", id).Count(&exists).Error; err != nil {
		return NormalizeMySQLError(err)
	}
	if exists == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

// SaveOAuthAccessCAS writes the access columns only while the stored access
// ciphertext still matches the value the caller read. A miss reports false: a
// newer access envelope is stored, and MySQL would also report one for a write
// that changed nothing, which is the same outcome.
func (s *oauthAccountStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, expectedCiphertext string, rec db.OAuthTokenRecord) (bool, error) {
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND access_token_ciphertext = ?", id, expectedCiphertext).
		Updates(oauthAccessUpdates(rec))
	if err := res.Error; err != nil {
		return false, NormalizeMySQLError(err)
	}
	return res.RowsAffected > 0, nil
}

// ClearOAuthRefresh empties the refresh columns only, guarded on the fingerprint
// the caller read: the access envelope has its own writers and is never touched.
func (s *oauthAccountStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, expectedFingerprint string) (bool, error) {
	if expectedFingerprint == "" {
		return false, nil
	}
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND refresh_token_fingerprint = ?", id, expectedFingerprint).
		Updates(map[string]any{
			"refresh_token_ciphertext":  "",
			"refresh_token_fingerprint": "",
			"updated_at":                time.Now().UTC(),
		})
	if err := res.Error; err != nil {
		return false, NormalizeMySQLError(err)
	}
	return res.RowsAffected > 0, nil
}

// SaveOAuthRefreshIfUnset stores a rotated refresh pair over a row holding none,
// then fills the access columns only while the row still holds no access
// envelope, so a concurrent access-only winner keeps its own. Each guard lives
// in its own WHERE clause, which every backend evaluates against the original
// row: no assignment may read a column the same statement writes, because MySQL
// applies single-table SET assignments left to right against already-updated
// values.
//
// The two statements run sequentially, so the access write is skipped when the
// refresh guard misses — a stored refresh grant owns the row and the caller lost
// — and a failed access write reports (true, error): the refresh pair landed and
// the row keeps a usable grant.
func (s *oauthAccountStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	if rec.RefreshTokenFingerprint == "" {
		return false, nil
	}
	res := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND refresh_token_fingerprint = ?", id, "").
		Updates(map[string]any{
			"refresh_token_ciphertext":  rec.RefreshTokenCiphertext,
			"refresh_token_fingerprint": rec.RefreshTokenFingerprint,
			"updated_at":                time.Now().UTC(),
		})
	if err := res.Error; err != nil {
		return false, NormalizeMySQLError(err)
	}
	if res.RowsAffected == 0 {
		return false, nil
	}
	if rec.AccessTokenCiphertext == "" {
		return true, nil
	}
	access := s.db.WithContext(ctx).Model(&OAuthAccount{}).
		Where("id = ? AND access_token_ciphertext = ?", id, "").
		Updates(oauthAccessUpdates(rec))
	if err := access.Error; err != nil {
		return true, NormalizeMySQLError(err)
	}
	return true, nil
}

type totpStore struct {
	db *gorm.DB
}

func (s *totpStore) CreateSecret(ctx context.Context, secret *db.TOTPSecret) error {
	if secret == nil {
		return errors.New("gormstore: totp secret is nil")
	}
	if secret.ID == uuid.Nil {
		secret.ID = uuid.New()
	}
	if secret.BackupCodes == nil {
		secret.BackupCodes = []byte("[]")
	}
	model := totpSecretFromDomain(secret)
	err := s.db.WithContext(ctx).Create(model).Error
	if err != nil {
		return NormalizeMySQLError(err)
	}
	secret.CreatedAt = model.CreatedAt
	secret.UpdatedAt = model.UpdatedAt
	return nil
}

func (s *totpStore) GetSecretByUserID(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	var sec TOTPSecret
	if err := s.db.WithContext(ctx).Where("user_id = ?", userID).First(&sec).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return sec.toDomain(), nil
}

func (s *totpStore) GetSecretByUserIDExclusive(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	var sec TOTPSecret
	if err := lockForUpdate(s.db.WithContext(ctx)).Where("user_id = ? AND enabled = true", userID).First(&sec).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return sec.toDomain(), nil
}

// totpRewrapRow is the explicit projection the rewrap sweep reads.
type totpRewrapRow struct {
	ID              uuid.UUID `gorm:"column:id"`
	UserID          uuid.UUID `gorm:"column:user_id"`
	EncryptedSecret []byte    `gorm:"column:encrypted_secret"`
	SecretKid       string    `gorm:"column:secret_kid"`
}

func (s *totpStore) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	if limit <= 0 {
		return nil, nil
	}

	var rows []totpRewrapRow
	err := s.db.WithContext(ctx).
		Table("totp_secrets").
		Select("id, user_id, encrypted_secret, secret_kid").
		Where("id > ?", afterID.String()).
		Order("id ASC").
		Limit(limit).
		Scan(&rows).Error
	if err != nil {
		return nil, NormalizeMySQLError(err)
	}

	secrets := make([]db.TOTPSecretRewrap, 0, len(rows))
	for _, row := range rows {
		secrets = append(secrets, db.TOTPSecretRewrap{
			ID:              row.ID,
			UserID:          row.UserID,
			EncryptedSecret: row.EncryptedSecret,
			SecretKid:       row.SecretKid,
		})
	}
	return secrets, nil
}

func (s *totpStore) UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error) {
	res := s.db.WithContext(ctx).Exec(
		"UPDATE totp_secrets SET encrypted_secret = ?, secret_kid = ?, updated_at = ? WHERE id = ? AND encrypted_secret = ?",
		newCiphertext, newKid, time.Now().UTC(), id.String(), expectedCiphertext,
	)
	if res.Error != nil {
		return false, NormalizeMySQLError(res.Error)
	}
	return res.RowsAffected > 0, nil
}

func (s *totpStore) EnableSecret(ctx context.Context, secretID uuid.UUID, backupCodesJSON []byte) error {
	res := s.db.WithContext(ctx).Model(&TOTPSecret{}).Where("id = ? AND enabled = false", secretID).Updates(map[string]any{
		"enabled":      true,
		"backup_codes": backupCodesJSON,
		"updated_at":   time.Now().UTC(),
	})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return autherr.ErrTOTPAlreadyEnabled
	}
	return nil
}

func (s *totpStore) UpdateBackupCodesCAS(ctx context.Context, userID uuid.UUID, expectedCodes []string, newCodes []string) (bool, error) {
	expectedJSON, err := json.Marshal(expectedCodes)
	if err != nil {
		return false, err
	}
	newJSON, err := json.Marshal(newCodes)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC()

	var res *gorm.DB
	switch s.db.Name() {
	case "postgres":
		res = s.db.WithContext(ctx).Exec(
			"UPDATE totp_secrets SET backup_codes = CAST(? AS jsonb), updated_at = ? WHERE user_id = ? AND enabled = true AND (backup_codes = CAST(? AS jsonb) OR CAST(backup_codes AS TEXT) = ?)",
			string(newJSON), now, userID.String(), string(expectedJSON), string(expectedJSON),
		)
	case "mysql":
		res = s.db.WithContext(ctx).Exec(
			"UPDATE totp_secrets SET backup_codes = CAST(? AS JSON), updated_at = ? WHERE user_id = ? AND enabled = true AND (backup_codes = CAST(? AS JSON) OR backup_codes = ?)",
			string(newJSON), now, userID.String(), string(expectedJSON), string(expectedJSON),
		)
	default:
		res = s.db.WithContext(ctx).Exec(
			"UPDATE totp_secrets SET backup_codes = ?, updated_at = ? WHERE user_id = ? AND enabled = true AND (backup_codes = ? OR backup_codes = ?)",
			string(newJSON), now, userID.String(), string(expectedJSON), expectedJSON,
		)
	}

	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (s *totpStore) DeleteSecret(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&TOTPSecret{}).Error
}

func (s *totpStore) DeleteUnconfirmedSecret(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("user_id = ? AND enabled = false", userID).Delete(&TOTPSecret{}).Error
}

func (s *totpStore) IsTOTPEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&TOTPSecret{}).Where("user_id = ? AND enabled = true", userID).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *totpStore) HasUsedCode(ctx context.Context, userID uuid.UUID, codeHash []byte, since time.Time) (bool, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&TOTPUsedCode{}).Where("user_id = ? AND code_hash = ? AND used_at > ?", userID, codeHash, since).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *totpStore) RecordUsedCode(ctx context.Context, usedCode *db.TOTPUsedCode) error {
	if usedCode == nil {
		return errors.New("gormstore: totp used code is nil")
	}
	if usedCode.ID == uuid.Nil {
		usedCode.ID = uuid.New()
	}
	err := s.db.WithContext(ctx).Create(totpUsedCodeFromDomain(usedCode)).Error
	if err != nil {
		return NormalizeMySQLError(err)
	}
	return nil
}

func (s *totpStore) PruneUsedCodes(ctx context.Context, userID uuid.UUID, before time.Time) error {
	return s.db.WithContext(ctx).Where("user_id = ? AND used_at < ?", userID, before).Delete(&TOTPUsedCode{}).Error
}

func (s *totpStore) CreateTwoFactorToken(ctx context.Context, token *db.TwoFactorToken) error {
	if token == nil {
		return errors.New("gormstore: two-factor token is nil")
	}
	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	return s.db.WithContext(ctx).Create(twoFactorTokenFromDomain(token)).Error
}

func (s *totpStore) GetTwoFactorToken(ctx context.Context, tokenHash []byte) (*db.TwoFactorToken, error) {
	var tok TwoFactorToken
	if err := s.db.WithContext(ctx).Where("token_hash = ?", tokenHash).First(&tok).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return tok.toDomain(), nil
}

func (s *totpStore) IncrementTwoFactorAttempts(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (int, error) {
	var newAttempts int
	var resErr error
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var token TwoFactorToken
		query := lockForUpdate(tx)
		if err := query.Where("token_hash = ?", tokenHash).First(&token).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				resErr = autherr.ErrTwoFactorTokenInvalid
				return nil
			}
			return err
		}
		if now.After(token.ExpiresAt) {
			_ = tx.Where("id = ?", token.ID).Delete(&TwoFactorToken{}).Error
			resErr = autherr.ErrTwoFactorTokenExpired
			return nil
		}
		if maxAttempts <= 0 {
			maxAttempts = 5
		}
		newAttempts = token.Attempts + 1
		if newAttempts >= maxAttempts {
			_ = tx.Where("id = ?", token.ID).Delete(&TwoFactorToken{}).Error
			resErr = autherr.ErrTwoFactorMaxAttemptsExceeded
			return nil
		}
		return tx.Model(&TwoFactorToken{}).Where("id = ?", token.ID).Update("attempts", gorm.Expr("attempts + 1")).Error
	})
	if err != nil {
		return 0, err
	}
	if resErr != nil {
		return newAttempts, resErr
	}
	return newAttempts, nil
}

func (s *totpStore) ConsumeTwoFactorToken(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (bool, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	res := s.db.WithContext(ctx).
		Where("token_hash = ? AND expires_at > ? AND attempts < ?", tokenHash, now.UTC(), maxAttempts).
		Delete(&TwoFactorToken{})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (s *totpStore) DeleteTwoFactorToken(ctx context.Context, id uuid.UUID) (int64, error) {
	res := s.db.WithContext(ctx).Where("id = ?", id).Delete(&TwoFactorToken{})
	return res.RowsAffected, res.Error
}

func (s *totpStore) DeleteTwoFactorTokensByUserID(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&TwoFactorToken{}).Error
}

func (s *totpStore) DeleteExpiredTwoFactorTokens(ctx context.Context, now time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("expires_at <= ?", now.UTC()).Delete(&TwoFactorToken{})
	return res.RowsAffected, res.Error
}

type claimedEmailStore struct {
	db *gorm.DB
}

func (s *claimedEmailStore) Claim(ctx context.Context, email string, ownerID uuid.UUID, verified bool) error {
	return ClaimWithin(ctx, s.db, email, ownerID, verified)
}

func (s *claimedEmailStore) Get(ctx context.Context, email string) (*db.ClaimedEmail, error) {
	key, kerr := db.ClaimKey(email)
	if kerr != nil || key == "" {
		return nil, autherr.ErrNotFound
	}
	var claim ClaimedEmail
	if err := s.db.WithContext(ctx).Where("email = ?", key).First(&claim).Error; err != nil {
		return nil, normalizeNotFound(err)
	}
	return claim.toDomain(), nil
}

// Release deletes the holder's claim. It keys on NormalizeEmail rather than
// ClaimKey, so a legacy row stored under an address the current rule would not
// create is still matched and removed; a value that matches no row is a no-op.
func (s *claimedEmailStore) Release(ctx context.Context, email string, ownerID uuid.UUID) error {
	key := db.NormalizeEmail(email)
	if key == "" {
		return nil
	}
	return s.db.WithContext(ctx).Where("email = ? AND owner_user_id = ?", key, ownerID).Delete(&ClaimedEmail{}).Error
}

func (s *claimedEmailStore) ReleaseByUserID(ctx context.Context, ownerID uuid.UUID) error {
	return s.db.WithContext(ctx).Where("owner_user_id = ?", ownerID).Delete(&ClaimedEmail{}).Error
}

// GormStore is a GORM-backed implementation of the db capability bundles.
type GormStore struct {
	db                 *gorm.DB
	users              *userStore
	sessions           *sessionStore
	verificationTokens *verificationTokenStore
	passwordReset      *passwordResetTokenStore
	oauthAccounts      *oauthAccountStore
	totp               *totpStore
	claimedEmails      *claimedEmailStore
	auditLogs          *auditLogStore
	webauthn           *webauthnStore
	magicLinkTokens    *magicLinkTokenStore
}

var (
	_ db.Store                   = (*GormStore)(nil)
	_ db.CoreStore               = (*GormStore)(nil)
	_ db.OAuthStore              = (*GormStore)(nil)
	_ db.TwoFactorStore          = (*GormStore)(nil)
	_ db.AccountStore            = (*GormStore)(nil)
	_ db.MagicLinkBackingStore   = (*GormStore)(nil)
	_ db.PasskeyStore            = (*GormStore)(nil)
	_ db.AuditStore              = (*GormStore)(nil)
	_ db.UserStore               = (*userStore)(nil)
	_ db.SessionStore            = (*sessionStore)(nil)
	_ db.VerificationTokenStore  = (*verificationTokenStore)(nil)
	_ db.PasswordResetTokenStore = (*passwordResetTokenStore)(nil)
	_ db.OAuthAccountStore       = (*oauthAccountStore)(nil)
	_ db.OAuthLinkStore          = (*oauthAccountStore)(nil)
	_ db.OAuthTokenGrantStore    = (*oauthAccountStore)(nil)
	_ db.TOTPStore               = (*totpStore)(nil)
	_ db.TOTPSecretStore         = (*totpStore)(nil)
	_ db.TOTPBackupCodeStore     = (*totpStore)(nil)
	_ db.TOTPRewrapStore         = (*totpStore)(nil)
	_ db.TOTPReplayStore         = (*totpStore)(nil)
	_ db.TOTPChallengeStore      = (*totpStore)(nil)
	_ db.ClaimedEmailStore       = (*claimedEmailStore)(nil)
	_ db.AuditLogStore           = (*auditLogStore)(nil)
	_ db.MagicLinkTokenStore     = (*magicLinkTokenStore)(nil)
)

// New constructs a GORM-backed implementation of the db capability bundles.
func New(database *gorm.DB) (*GormStore, error) {
	if database == nil {
		return nil, autherr.New(autherr.CodeInvalidConfig, "gorm database cannot be nil", autherr.ErrInvalidConfig)
	}
	registerUUIDCallback(database)
	return &GormStore{
		db:                 database,
		users:              &userStore{db: database},
		sessions:           &sessionStore{db: database},
		verificationTokens: &verificationTokenStore{db: database},
		passwordReset:      &passwordResetTokenStore{db: database},
		oauthAccounts:      &oauthAccountStore{db: database},
		totp:               &totpStore{db: database},
		claimedEmails:      &claimedEmailStore{db: database},
		auditLogs:          &auditLogStore{db: database},
		webauthn:           &webauthnStore{db: database},
		magicLinkTokens:    &magicLinkTokenStore{db: database},
	}, nil
}

// Users returns the GORM-backed user store.
func (s *GormStore) Users() db.UserStore { return s.users }

// Sessions returns the GORM-backed session store.
func (s *GormStore) Sessions() db.SessionStore { return s.sessions }

// VerificationTokens returns the GORM-backed verification token store.
func (s *GormStore) VerificationTokens() db.VerificationTokenStore { return s.verificationTokens }

// PasswordResetTokens returns the GORM-backed password reset token store.
func (s *GormStore) PasswordResetTokens() db.PasswordResetTokenStore { return s.passwordReset }

// OAuthAccounts returns the GORM-backed OAuth account store.
func (s *GormStore) OAuthAccounts() db.OAuthAccountStore { return s.oauthAccounts }

// TOTP returns the GORM-backed TOTP store.
func (s *GormStore) TOTP() db.TOTPStore { return s.totp }

// ClaimedEmails returns the GORM-backed claimed email store.
func (s *GormStore) ClaimedEmails() db.ClaimedEmailStore { return s.claimedEmails }

// AuditLogs returns the GORM-backed audit log store.
func (s *GormStore) AuditLogs() db.AuditLogStore { return s.auditLogs }

// MagicLinkTokens returns the GORM-backed magic link token store.
func (s *GormStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.magicLinkTokens }

// WebAuthn returns the GORM-backed WebAuthn store.
func (s *GormStore) WebAuthn() db.WebAuthnStore { return s.webauthn }

// Transaction executes fn inside a database transaction with a transaction-scoped store.
func (s *GormStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		txStore, err := New(tx)
		if err != nil {
			return err
		}
		return fn(txStore)
	})
}

// Ping verifies database connectivity.
func (s *GormStore) Ping(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// Close closes the underlying SQL database connection pool.
func (s *GormStore) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// DB returns the underlying *gorm.DB instance.
func (s *GormStore) DB() *gorm.DB {
	return s.db
}

// --- AuditLogStore ---

type auditLogStore struct{ db *gorm.DB }

func (s *auditLogStore) Create(ctx context.Context, entry *db.AuditLog) error {
	if entry == nil {
		return autherr.New(autherr.CodeValidationError, "audit log entry is required", nil)
	}
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	row := auditLogFromDomain(entry)
	if err := s.db.WithContext(ctx).Create(row).Error; err != nil {
		return err
	}
	return nil
}

func (s *auditLogStore) List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	if filter.UserID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	limit := db.ClampPaginationLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	q := s.db.WithContext(ctx).Model(&AuditLog{}).
		Where("user_id = ?", filter.UserID)
	if filter.EventType != "" {
		q = q.Where("event_type = ?", filter.EventType)
	}

	var rows []AuditLog
	if err := q.Order("created_at DESC, id DESC").
		Limit(limit).
		Offset(offset).
		Find(&rows).Error; err != nil {
		return nil, err
	}

	out := make([]*db.AuditLog, len(rows))
	for i := range rows {
		out[i] = rows[i].toDomain()
	}
	return out, nil
}
