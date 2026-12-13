package gormstore

import (
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/db"
)

// User is the GORM persistence model for the "users" table.
type User struct {
	ID                uuid.UUID `gorm:"type:uuid;primaryKey"`
	Email             string    `gorm:"type:varchar(255);not null"`
	PasswordHash      string    `gorm:"type:varchar(255);not null"`
	CredentialVersion uint32    `gorm:"not null;default:0"`
	EmailVerified     bool      `gorm:"not null;default:false"`
	CreatedAt         time.Time `gorm:"not null"`
	UpdatedAt         time.Time `gorm:"not null"`
}

// TableName returns the database table name for User.
func (User) TableName() string { return "users" }

func userFromDomain(u *db.User) *User {
	if u == nil {
		return nil
	}
	return &User{
		ID:                u.ID,
		Email:             u.Email,
		PasswordHash:      u.PasswordHash,
		CredentialVersion: u.CredentialVersion,
		EmailVerified:     u.EmailVerified,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
}

func (u *User) toDomain() *db.User {
	if u == nil {
		return nil
	}
	return &db.User{
		ID:                u.ID,
		Email:             u.Email,
		PasswordHash:      u.PasswordHash,
		CredentialVersion: u.CredentialVersion,
		EmailVerified:     u.EmailVerified,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
}

// ClaimedEmail is the GORM persistence model for the "claimed_emails" table.
type ClaimedEmail struct {
	Email       db.ClaimKeyValue `gorm:"column:email;type:varchar(255);primaryKey"`
	OwnerUserID uuid.UUID        `gorm:"column:owner_user_id;type:uuid;not null;index:idx_claimed_emails_owner_user_id"`
	Verified    bool             `gorm:"column:verified;not null;default:false"`
	CreatedAt   time.Time        `gorm:"column:created_at;not null"`
	UpdatedAt   time.Time        `gorm:"column:updated_at;not null"`
}

// TableName returns the database table name for ClaimedEmail.
func (ClaimedEmail) TableName() string { return "claimed_emails" }

func (c *ClaimedEmail) toDomain() *db.ClaimedEmail {
	if c == nil {
		return nil
	}
	return &db.ClaimedEmail{
		Email:       c.Email,
		OwnerUserID: c.OwnerUserID,
		Verified:    c.Verified,
		CreatedAt:   c.CreatedAt,
		UpdatedAt:   c.UpdatedAt,
	}
}

// Session is the GORM persistence model for the "sessions" table.
type Session struct {
	ID                uuid.UUID      `gorm:"type:uuid;primaryKey"`
	UserID            uuid.UUID      `gorm:"type:uuid;not null;index:idx_sessions_user_id"`
	IDHash            string         `gorm:"column:id_hash;type:varchar(64);uniqueIndex;not null"`
	SessionType       db.SessionType `gorm:"column:session_type;type:varchar(16);not null;default:cookie"`
	IPAddress         string         `gorm:"column:ip_address;type:varchar(45);not null;default:''"`
	UserAgent         string         `gorm:"column:user_agent;type:text;not null"`
	CredentialVersion uint32         `gorm:"not null;default:0"`
	LastActiveAt      time.Time      `gorm:"not null"`
	AbsoluteExpiresAt time.Time      `gorm:"not null"`
	CreatedAt         time.Time      `gorm:"not null"`
}

// TableName returns the database table name for Session.
func (Session) TableName() string { return "sessions" }

func sessionFromDomain(s *db.Session) *Session {
	if s == nil {
		return nil
	}
	return &Session{
		ID:                s.ID,
		UserID:            s.UserID,
		IDHash:            s.IDHash,
		SessionType:       s.SessionType,
		IPAddress:         s.IPAddress,
		UserAgent:         s.UserAgent,
		CredentialVersion: s.CredentialVersion,
		LastActiveAt:      s.LastActiveAt,
		AbsoluteExpiresAt: s.AbsoluteExpiresAt,
		CreatedAt:         s.CreatedAt,
	}
}

func (s *Session) toDomain() *db.Session {
	if s == nil {
		return nil
	}
	return &db.Session{
		ID:                s.ID,
		UserID:            s.UserID,
		IDHash:            s.IDHash,
		SessionType:       s.SessionType,
		IPAddress:         s.IPAddress,
		UserAgent:         s.UserAgent,
		CredentialVersion: s.CredentialVersion,
		LastActiveAt:      s.LastActiveAt,
		AbsoluteExpiresAt: s.AbsoluteExpiresAt,
		CreatedAt:         s.CreatedAt,
	}
}

// VerificationToken is the GORM persistence model for the "verification_tokens" table.
type VerificationToken struct {
	TokenHash []byte    `gorm:"size:32;primaryKey"`
	UserID    uuid.UUID `gorm:"type:uuid;not null;index:idx_verification_tokens_user_id"`
	ExpiresAt time.Time `gorm:"not null;index:idx_verification_tokens_expires_at"`
	CreatedAt time.Time `gorm:"not null"`
}

// TableName returns the database table name for VerificationToken.
func (VerificationToken) TableName() string { return "verification_tokens" }

func verificationTokenFromDomain(v *db.VerificationToken) *VerificationToken {
	if v == nil {
		return nil
	}
	return &VerificationToken{
		TokenHash: v.TokenHash,
		UserID:    v.UserID,
		ExpiresAt: v.ExpiresAt,
		CreatedAt: v.CreatedAt,
	}
}

func (v *VerificationToken) toDomain() *db.VerificationToken {
	if v == nil {
		return nil
	}
	return &db.VerificationToken{
		TokenHash: v.TokenHash,
		UserID:    v.UserID,
		ExpiresAt: v.ExpiresAt,
		CreatedAt: v.CreatedAt,
	}
}

// PasswordResetToken is the GORM persistence model for the "password_reset_tokens" table.
type PasswordResetToken struct {
	TokenHash []byte    `gorm:"size:32;primaryKey"`
	UserID    uuid.UUID `gorm:"type:uuid;not null;index:idx_password_reset_tokens_user_id"`
	ExpiresAt time.Time `gorm:"not null;index:idx_password_reset_tokens_expires_at"`
	CreatedAt time.Time `gorm:"not null"`
}

// TableName returns the database table name for PasswordResetToken.
func (PasswordResetToken) TableName() string { return "password_reset_tokens" }

func passwordResetTokenFromDomain(p *db.PasswordResetToken) *PasswordResetToken {
	if p == nil {
		return nil
	}
	return &PasswordResetToken{
		TokenHash: p.TokenHash,
		UserID:    p.UserID,
		ExpiresAt: p.ExpiresAt,
		CreatedAt: p.CreatedAt,
	}
}

func (p *PasswordResetToken) toDomain() *db.PasswordResetToken {
	if p == nil {
		return nil
	}
	return &db.PasswordResetToken{
		TokenHash: p.TokenHash,
		UserID:    p.UserID,
		ExpiresAt: p.ExpiresAt,
		CreatedAt: p.CreatedAt,
	}
}

// MagicLinkToken is the GORM persistence model for the "magic_link_tokens" table.
type MagicLinkToken struct {
	ID         uuid.UUID  `gorm:"type:uuid;primaryKey"`
	UserID     uuid.UUID  `gorm:"type:uuid;not null;index:idx_magic_link_tokens_user_id"`
	Email      string     `gorm:"type:varchar(320);not null;default:''"`
	TokenHash  []byte     `gorm:"size:32;not null;uniqueIndex:uq_magic_link_tokens_token_hash"`
	ExpiresAt  time.Time  `gorm:"not null;index:idx_magic_link_tokens_expires_at"`
	ConsumedAt *time.Time `gorm:""`
	CreatedAt  time.Time  `gorm:"not null"`
}

// TableName returns the database table name for MagicLinkToken.
func (MagicLinkToken) TableName() string { return "magic_link_tokens" }

func magicLinkTokenFromDomain(m *db.MagicLinkToken) *MagicLinkToken {
	if m == nil {
		return nil
	}
	return &MagicLinkToken{
		ID:         m.ID,
		UserID:     m.UserID,
		Email:      m.Email,
		TokenHash:  m.TokenHash,
		ExpiresAt:  m.ExpiresAt,
		ConsumedAt: m.ConsumedAt,
		CreatedAt:  m.CreatedAt,
	}
}

func (m *MagicLinkToken) toDomain() *db.MagicLinkToken {
	if m == nil {
		return nil
	}
	return &db.MagicLinkToken{
		ID:         m.ID,
		UserID:     m.UserID,
		Email:      m.Email,
		TokenHash:  m.TokenHash,
		ExpiresAt:  m.ExpiresAt,
		ConsumedAt: m.ConsumedAt,
		CreatedAt:  m.CreatedAt,
	}
}

// OAuthAccount is the GORM persistence model for the "oauth_accounts" table.
type OAuthAccount struct {
	ID                      uuid.UUID  `gorm:"type:uuid;primaryKey"`
	UserID                  uuid.UUID  `gorm:"type:uuid;not null;index"`
	ProviderID              string     `gorm:"type:varchar(64);not null"`
	ProviderTenantID        string     `gorm:"column:provider_tenant_id;type:varchar(128);not null;default:''"`
	ProviderUserID          string     `gorm:"type:varchar(255);not null"`
	Email                   string     `gorm:"type:varchar(255)"`
	Verified                bool       `gorm:"column:verified;not null;default:false"`
	AccessTokenCiphertext   string     `gorm:"column:access_token_ciphertext;type:text"`
	RefreshTokenCiphertext  string     `gorm:"column:refresh_token_ciphertext;type:text"`
	RefreshTokenFingerprint string     `gorm:"column:refresh_token_fingerprint;type:varchar(64)"`
	TokenExpiresAt          *time.Time `gorm:"column:token_expires_at"`
	TokenScope              string     `gorm:"column:token_scope;type:text"`
	CreatedAt               time.Time  `gorm:"not null"`
	UpdatedAt               time.Time  `gorm:"not null"`
}

// TableName returns the database table name for OAuthAccount.
func (OAuthAccount) TableName() string { return "oauth_accounts" }

func oauthAccountFromDomain(o *db.OAuthAccount) *OAuthAccount {
	if o == nil {
		return nil
	}
	return &OAuthAccount{
		ID:                      o.ID,
		UserID:                  o.UserID,
		ProviderID:              o.ProviderID,
		ProviderTenantID:        o.ProviderTenantID,
		ProviderUserID:          o.ProviderUserID,
		Email:                   o.Email,
		Verified:                o.Verified,
		AccessTokenCiphertext:   o.AccessTokenCiphertext,
		RefreshTokenCiphertext:  o.RefreshTokenCiphertext,
		RefreshTokenFingerprint: o.RefreshTokenFingerprint,
		TokenExpiresAt:          o.TokenExpiresAt,
		TokenScope:              o.TokenScope,
		CreatedAt:               o.CreatedAt,
		UpdatedAt:               o.UpdatedAt,
	}
}

func (o *OAuthAccount) toDomain() *db.OAuthAccount {
	if o == nil {
		return nil
	}
	return &db.OAuthAccount{
		ID:                      o.ID,
		UserID:                  o.UserID,
		ProviderID:              o.ProviderID,
		ProviderTenantID:        o.ProviderTenantID,
		ProviderUserID:          o.ProviderUserID,
		Email:                   o.Email,
		Verified:                o.Verified,
		AccessTokenCiphertext:   o.AccessTokenCiphertext,
		RefreshTokenCiphertext:  o.RefreshTokenCiphertext,
		RefreshTokenFingerprint: o.RefreshTokenFingerprint,
		TokenExpiresAt:          o.TokenExpiresAt,
		TokenScope:              o.TokenScope,
		CreatedAt:               o.CreatedAt,
		UpdatedAt:               o.UpdatedAt,
	}
}

// TOTPSecret is the GORM persistence model for the "totp_secrets" table.
type TOTPSecret struct {
	ID              uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID          uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:uq_totp_secrets_user_id"`
	EncryptedSecret []byte    `gorm:"type:bytea;not null"`
	BackupCodes     []byte    `gorm:"type:bytea"`
	SecretKid       string    `gorm:"column:secret_kid;type:varchar(32);not null;default:''"`
	Enabled         bool      `gorm:"not null;default:false"`
	CreatedAt       time.Time `gorm:"not null"`
	UpdatedAt       time.Time `gorm:"not null"`
}

// TableName returns the database table name for TOTPSecret.
func (TOTPSecret) TableName() string { return "totp_secrets" }

func totpSecretFromDomain(t *db.TOTPSecret) *TOTPSecret {
	if t == nil {
		return nil
	}
	return &TOTPSecret{
		ID:              t.ID,
		UserID:          t.UserID,
		EncryptedSecret: t.EncryptedSecret,
		BackupCodes:     t.BackupCodes,
		SecretKid:       t.SecretKid,
		Enabled:         t.Enabled,
		CreatedAt:       t.CreatedAt,
		UpdatedAt:       t.UpdatedAt,
	}
}

func (t *TOTPSecret) toDomain() *db.TOTPSecret {
	if t == nil {
		return nil
	}
	return &db.TOTPSecret{
		ID:              t.ID,
		UserID:          t.UserID,
		EncryptedSecret: t.EncryptedSecret,
		BackupCodes:     t.BackupCodes,
		SecretKid:       t.SecretKid,
		Enabled:         t.Enabled,
		CreatedAt:       t.CreatedAt,
		UpdatedAt:       t.UpdatedAt,
	}
}

// TOTPUsedCode is the GORM persistence model for the "totp_used_codes" table.
type TOTPUsedCode struct {
	ID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID   uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:uq_totp_used_codes_user_code;index:idx_totp_used_codes_user_used_at"`
	CodeHash []byte    `gorm:"size:32;not null;uniqueIndex:uq_totp_used_codes_user_code"`
	UsedAt   time.Time `gorm:"not null;index:idx_totp_used_codes_user_used_at"`
}

// TableName returns the database table name for TOTPUsedCode.
func (TOTPUsedCode) TableName() string { return "totp_used_codes" }

func totpUsedCodeFromDomain(c *db.TOTPUsedCode) *TOTPUsedCode {
	if c == nil {
		return nil
	}
	return &TOTPUsedCode{
		ID:       c.ID,
		UserID:   c.UserID,
		CodeHash: c.CodeHash,
		UsedAt:   c.UsedAt,
	}
}

// TwoFactorToken is the GORM persistence model for the "two_factor_tokens" table.
type TwoFactorToken struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID    uuid.UUID `gorm:"type:uuid;not null;index:idx_two_factor_tokens_user_id"`
	TokenHash []byte    `gorm:"size:32;not null;uniqueIndex:uq_two_factor_tokens_token_hash"`
	ExpiresAt time.Time `gorm:"not null;index:idx_two_factor_tokens_expires_at"`
	Attempts  int       `gorm:"not null;default:0"`
}

// TableName returns the database table name for TwoFactorToken.
func (TwoFactorToken) TableName() string { return "two_factor_tokens" }

func twoFactorTokenFromDomain(t *db.TwoFactorToken) *TwoFactorToken {
	if t == nil {
		return nil
	}
	return &TwoFactorToken{
		ID:        t.ID,
		UserID:    t.UserID,
		TokenHash: t.TokenHash,
		ExpiresAt: t.ExpiresAt,
		Attempts:  t.Attempts,
	}
}

func (t *TwoFactorToken) toDomain() *db.TwoFactorToken {
	if t == nil {
		return nil
	}
	return &db.TwoFactorToken{
		ID:        t.ID,
		UserID:    t.UserID,
		TokenHash: t.TokenHash,
		ExpiresAt: t.ExpiresAt,
		Attempts:  t.Attempts,
	}
}

// AuditLog is the GORM persistence model for the "audit_logs" table.
type AuditLog struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID    uuid.UUID `gorm:"type:uuid;not null;index:idx_audit_logs_user_created,priority:1"`
	EventType string    `gorm:"type:varchar(128);not null;index:idx_audit_logs_event_type"`
	IPAddress string    `gorm:"type:varchar(64);not null;default:''"`
	UserAgent string    `gorm:"type:varchar(512);not null;default:''"`
	Metadata  string    `gorm:"type:text;not null"`
	CreatedAt time.Time `gorm:"not null;index:idx_audit_logs_user_created,priority:2,sort:desc"`
}

// TableName returns the database table name for AuditLog.
func (AuditLog) TableName() string { return "audit_logs" }

func auditLogFromDomain(a *db.AuditLog) *AuditLog {
	if a == nil {
		return nil
	}
	return &AuditLog{
		ID:        a.ID,
		UserID:    a.UserID,
		EventType: a.EventType,
		IPAddress: a.IPAddress,
		UserAgent: a.UserAgent,
		Metadata:  a.Metadata,
		CreatedAt: a.CreatedAt,
	}
}

func (a *AuditLog) toDomain() *db.AuditLog {
	if a == nil {
		return nil
	}
	return &db.AuditLog{
		ID:        a.ID,
		UserID:    a.UserID,
		EventType: a.EventType,
		IPAddress: a.IPAddress,
		UserAgent: a.UserAgent,
		Metadata:  a.Metadata,
		CreatedAt: a.CreatedAt,
	}
}

// WebAuthnCredential is the GORM model for webauthn_credentials.
type WebAuthnCredential struct {
	ID              uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID          uuid.UUID `gorm:"type:uuid;not null;index"`
	CredentialID    []byte    `gorm:"size:1024;not null;uniqueIndex"`
	PublicKey       []byte    `gorm:"not null"`
	AttestationType string    `gorm:"type:varchar(64);not null;default:''"`
	AAGUID          []byte    `gorm:"column:aaguid"`
	SignCount       uint32    `gorm:"not null;default:0"`
	CloneWarning    bool      `gorm:"not null;default:false"`
	BackupEligible  bool      `gorm:"not null;default:false"`
	BackupState     bool      `gorm:"not null;default:false"`
	Transports      string    `gorm:"type:text;not null"`
	Name            string    `gorm:"type:varchar(128);not null;default:''"`
	CreatedAt       time.Time `gorm:"not null"`
	UpdatedAt       time.Time `gorm:"not null"`
}

// TableName returns the database table name for WebAuthnCredential.
func (WebAuthnCredential) TableName() string { return "webauthn_credentials" }

// WebAuthnChallenge is the GORM model for webauthn_challenges.
type WebAuthnChallenge struct {
	ID          uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Challenge   string     `gorm:"type:varchar(255);not null;uniqueIndex"`
	UserID      *uuid.UUID `gorm:"type:uuid;index"`
	Ceremony    string     `gorm:"type:varchar(32);not null"`
	SessionData []byte     `gorm:"not null"`
	ExpiresAt   time.Time  `gorm:"not null;index"`
	CreatedAt   time.Time  `gorm:"not null"`
}

// TableName returns the database table name for WebAuthnChallenge.
func (WebAuthnChallenge) TableName() string { return "webauthn_challenges" }
