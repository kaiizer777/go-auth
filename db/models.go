package db

import (
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// User represents an authenticated account record in the database.
type User struct {
	ID                uuid.UUID
	Email             string
	PasswordHash      string `json:"-"`
	CredentialVersion uint32
	EmailVerified     bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// LogValue implements slog.LogValuer to prevent credential leakage in logs.
func (u User) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", u.ID.String()),
		slog.String("email", u.Email),
		slog.String("password_hash", "[REDACTED]"),
		slog.Uint64("credential_version", uint64(u.CredentialVersion)),
		slog.Bool("email_verified", u.EmailVerified),
		slog.Time("created_at", u.CreatedAt),
		slog.Time("updated_at", u.UpdatedAt),
	)
}

// UserView is the secret-free user projection returned by service boundaries.
type UserView struct {
	ID                uuid.UUID
	Email             string
	CredentialVersion uint32
	EmailVerified     bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// View returns a secret-free UserView projection of u.
func (u *User) View() *UserView {
	if u == nil {
		return nil
	}
	return &UserView{
		ID:                u.ID,
		Email:             u.Email,
		CredentialVersion: u.CredentialVersion,
		EmailVerified:     u.EmailVerified,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
}

// ClaimKeyValue is the stored form of a claim key: NormalizeEmail output, compared
// byte for byte.
type ClaimKeyValue string

// ClaimedEmail is the cross-table reservation of one normalised address. The
// per-table keys cannot serialise a signup against an OAuth link, so the unique
// key on Email is the lock both writers take with an insert inside their own
// transaction. Email is NormalizeEmail output and is compared byte for byte:
// the key never depends on a database collation.
//
// The byte comparison is a property of the deployed column, not of a struct tag
// here: the migrations define a binary-collation key (PostgreSQL PRIMARY KEY on
// a plain varchar, MySQL utf8mb4_bin), and ClaimKeyValue makes an AutoMigrate-created
// column match on MySQL (GORM persistence tags live in db/gorm/models.go).
//
// A claim does not imply users.email. A provider-attested address is claimed by
// the account that linked it even when that is not the account's own address.
//
// Verified records that the holder proved the mailbox: either locally through
// verification, or through a provider that attested the address. An unverified
// claim is a reservation by a credential nobody proved yet, so a provider that
// attests the address may take the account over; a verified claim cannot be
// taken over and keeps reporting a conflict.
type ClaimedEmail struct {
	Email       ClaimKeyValue
	OwnerUserID uuid.UUID
	Verified    bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// SessionType represents the session transport type enum.
type SessionType string

// Supported session transport types.
const (
	SessionTypeCookie SessionType = "cookie"
	SessionTypeBearer SessionType = "bearer"
)

// Session represents an active authenticated user session.
type Session struct {
	ID                uuid.UUID
	UserID            uuid.UUID
	IDHash            string `json:"-"`
	SessionType       SessionType
	IPAddress         string
	UserAgent         string
	CredentialVersion uint32
	LastActiveAt      time.Time
	AbsoluteExpiresAt time.Time
	CreatedAt         time.Time
}

// LogValue implements slog.LogValuer to prevent session hash leakage in logs.
func (s Session) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", s.ID.String()),
		slog.String("user_id", s.UserID.String()),
		slog.String("id_hash", "[REDACTED]"),
		slog.String("session_type", string(s.SessionType)),
		slog.String("ip_address", s.IPAddress),
		slog.String("user_agent", s.UserAgent),
		slog.Uint64("credential_version", uint64(s.CredentialVersion)),
		slog.Time("last_active_at", s.LastActiveAt),
		slog.Time("absolute_expires_at", s.AbsoluteExpiresAt),
		slog.Time("created_at", s.CreatedAt),
	)
}

// VerificationToken represents an email verification token record.
type VerificationToken struct {
	TokenHash []byte `json:"-"`
	UserID    uuid.UUID
	ExpiresAt time.Time
	CreatedAt time.Time
}

// LogValue implements slog.LogValuer to prevent token hash leakage in logs.
func (v VerificationToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("token_hash", "[REDACTED]"),
		slog.String("user_id", v.UserID.String()),
		slog.Time("expires_at", v.ExpiresAt),
		slog.Time("created_at", v.CreatedAt),
	)
}

// PasswordResetToken represents a single-use password reset token record.
type PasswordResetToken struct {
	TokenHash []byte `json:"-"`
	UserID    uuid.UUID
	ExpiresAt time.Time
	CreatedAt time.Time
}

// LogValue implements slog.LogValuer to prevent token hash leakage in logs.
func (p PasswordResetToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("token_hash", "[REDACTED]"),
		slog.String("user_id", p.UserID.String()),
		slog.Time("expires_at", p.ExpiresAt),
		slog.Time("created_at", p.CreatedAt),
	)
}

// MagicLinkToken represents a single-use magic link authentication token record.
type MagicLinkToken struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Email      string
	TokenHash  []byte `json:"-"`
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

// LogValue implements slog.LogValuer to prevent token hash leakage in logs.
func (m MagicLinkToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", m.ID.String()),
		slog.String("user_id", m.UserID.String()),
		slog.String("token_hash", "[REDACTED]"),
		slog.Time("expires_at", m.ExpiresAt),
		slog.Time("created_at", m.CreatedAt),
	)
}

// OAuthAccount represents an external federated identity linked to a user.
// Uniqueness of (provider_id, provider_tenant_id, provider_user_id) is enforced
// by the uq_oauth_accounts_provider_tenant_uid composite unique index (migration
// 000011), not by the single-column indexes below. ProviderTenantID scopes an
// identity to the tenant that issued it: a pairwise subject is only unique
// within its tenant. Providers without a tenant namespace store "".
//
// Verified records that the provider attested Email for this identity. An
// unverified link may only sign in the account it was created on, and only
// while that account still holds no proven credential; it can never merge,
// recover, or resolve by email. Legacy rows decode as false (fail-closed).
//
// The token columns hold opaque AES-256-GCM envelopes, never plaintext: this
// package is plaintext-blind and does no crypto. AccessTokenCiphertext and
// RefreshTokenCiphertext are the sealed envelopes, RefreshTokenFingerprint is
// the hex SHA-256 fingerprint of the stored refresh token, and TokenExpiresAt is
// nil while no token is stored.
type OAuthAccount struct {
	ID                      uuid.UUID
	UserID                  uuid.UUID
	ProviderID              string
	ProviderTenantID        string
	ProviderUserID          string `json:"-"`
	Email                   string
	Verified                bool
	AccessTokenCiphertext   string `json:"-"`
	RefreshTokenCiphertext  string `json:"-"`
	RefreshTokenFingerprint string `json:"-"`
	TokenExpiresAt          *time.Time
	TokenScope              string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

// LogValue implements slog.LogValuer to prevent federated identifier and token
// leakage in logs.
func (o OAuthAccount) LogValue() slog.Value {
	// A nil expiry is the honest "no token stored" state; a zero time.Time
	// would render as year 1 and read like a real expiry.
	expiresAt := slog.Any("token_expires_at", nil)
	if o.TokenExpiresAt != nil {
		expiresAt = slog.Time("token_expires_at", o.TokenExpiresAt.UTC())
	}
	return slog.GroupValue(
		slog.String("id", o.ID.String()),
		slog.String("user_id", o.UserID.String()),
		slog.String("provider_id", o.ProviderID),
		slog.String("provider_tenant_id", o.ProviderTenantID),
		slog.String("provider_user_id", "[REDACTED]"),
		slog.String("email", o.Email),
		slog.Bool("verified", o.Verified),
		slog.String("access_token_ciphertext", "[REDACTED]"),
		slog.String("refresh_token_ciphertext", "[REDACTED]"),
		slog.String("refresh_token_fingerprint", "[REDACTED]"),
		expiresAt,
		slog.String("token_scope", o.TokenScope),
		slog.Time("created_at", o.CreatedAt),
		slog.Time("updated_at", o.UpdatedAt),
	)
}

// TOTPSecret represents an enrolled TOTP two-factor configuration for a user.
type TOTPSecret struct {
	ID              uuid.UUID
	UserID          uuid.UUID
	EncryptedSecret []byte `json:"-"`
	BackupCodes     []byte `json:"-"`
	SecretKid       string
	Enabled         bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// LogValue implements slog.LogValuer to prevent TOTP secret and backup code leakage in logs.
func (t TOTPSecret) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", t.ID.String()),
		slog.String("user_id", t.UserID.String()),
		slog.String("encrypted_secret", "[REDACTED]"),
		slog.String("backup_codes", "[REDACTED]"),
		slog.String("secret_kid", t.SecretKid),
		slog.Bool("enabled", t.Enabled),
		slog.Time("created_at", t.CreatedAt),
		slog.Time("updated_at", t.UpdatedAt),
	)
}

// TOTPUsedCode tracks consumed TOTP verification codes to enforce single-use replay protection.
type TOTPUsedCode struct {
	ID       uuid.UUID
	UserID   uuid.UUID
	CodeHash []byte `json:"-"`
	UsedAt   time.Time
}

// LogValue implements slog.LogValuer to prevent code hash leakage in logs.
func (c TOTPUsedCode) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", c.ID.String()),
		slog.String("user_id", c.UserID.String()),
		slog.String("code_hash", "[REDACTED]"),
		slog.Time("used_at", c.UsedAt),
	)
}

// TwoFactorToken represents an ephemeral challenge token issued pending 2FA completion.
// INVARIANT: Soft deletes are strictly banned on security tokens; hard delete only.
type TwoFactorToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash []byte `json:"-"`
	ExpiresAt time.Time
	Attempts  int
}

// LogValue implements slog.LogValuer to prevent challenge token hash leakage in logs.
func (t TwoFactorToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", t.ID.String()),
		slog.String("user_id", t.UserID.String()),
		slog.String("token_hash", "[REDACTED]"),
		slog.Time("expires_at", t.ExpiresAt),
		slog.Int("attempts", t.Attempts),
	)
}

// Pagination limits: default when limit <= 0, and maximum ceiling.
const (
	DefaultPaginationLimit = 20
	MaxPaginationLimit     = 100
)

// ClampPaginationLimit clamps limit to [1, MaxPaginationLimit], defaulting to DefaultPaginationLimit when <= 0.
func ClampPaginationLimit(limit int) int {
	if limit <= 0 {
		return DefaultPaginationLimit
	}
	if limit > MaxPaginationLimit {
		return MaxPaginationLimit
	}
	return limit
}

// AuditLog represents a secret-free security audit event record.
type AuditLog struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	EventType string
	IPAddress string
	UserAgent string
	Metadata  string
	CreatedAt time.Time
}

// LogValue implements slog.LogValuer for structured audit log output.
func (a AuditLog) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", a.ID.String()),
		slog.String("user_id", a.UserID.String()),
		slog.String("event_type", a.EventType),
		slog.String("ip_address", a.IPAddress),
		slog.String("user_agent", a.UserAgent),
		slog.Time("created_at", a.CreatedAt),
	)
}

// AuditLogFilter specifies bounded query parameters for listing audit logs.
type AuditLogFilter struct {
	UserID    uuid.UUID
	EventType string
	Limit     int
	Offset    int
}

// WebAuthnCredential represents a persisted WebAuthn / Passkey credential.
type WebAuthnCredential struct {
	ID              uuid.UUID
	UserID          uuid.UUID
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       uint32
	CloneWarning    bool
	BackupEligible  bool
	BackupState     bool
	Transports      []string
	Name            string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// WebAuthnChallenge represents a single-use, time-bounded WebAuthn ceremony challenge.
type WebAuthnChallenge struct {
	ID          uuid.UUID
	Challenge   string
	UserID      *uuid.UUID
	Ceremony    string
	SessionData []byte
	ExpiresAt   time.Time
	CreatedAt   time.Time
}
