package mongostore

import (
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/db"
)

// UserDoc represents a user account document in the "users" collection.
type UserDoc struct {
	ID                string    `bson:"_id"`
	Email             string    `bson:"email"`
	PasswordHash      string    `bson:"password_hash"`
	CredentialVersion uint32    `bson:"credential_version"`
	EmailVerified     bool      `bson:"email_verified"`
	CreatedAt         time.Time `bson:"created_at"`
	UpdatedAt         time.Time `bson:"updated_at"`
}

func userDocFromDomain(u *db.User) *UserDoc {
	if u == nil {
		return nil
	}
	id := u.ID
	if id == uuid.Nil {
		id = uuid.New()
		u.ID = id
	}
	createdAt := u.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		u.CreatedAt = createdAt
	}
	updatedAt := u.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
		u.UpdatedAt = updatedAt
	}
	return &UserDoc{
		ID:                id.String(),
		Email:             u.Email,
		PasswordHash:      u.PasswordHash,
		CredentialVersion: u.CredentialVersion,
		EmailVerified:     u.EmailVerified,
		CreatedAt:         createdAt,
		UpdatedAt:         updatedAt,
	}
}

func (d *UserDoc) toDomain() *db.User {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	return &db.User{
		ID:                id,
		Email:             d.Email,
		PasswordHash:      d.PasswordHash,
		CredentialVersion: d.CredentialVersion,
		EmailVerified:     d.EmailVerified,
		CreatedAt:         d.CreatedAt.UTC(),
		UpdatedAt:         d.UpdatedAt.UTC(),
	}
}

// SessionDoc represents an authenticated session document in the "sessions" collection.
type SessionDoc struct {
	ID                string         `bson:"_id"`
	UserID            string         `bson:"user_id"`
	IDHash            string         `bson:"id_hash"`
	SessionType       db.SessionType `bson:"session_type"`
	IPAddress         string         `bson:"ip_address"`
	UserAgent         string         `bson:"user_agent"`
	CredentialVersion uint32         `bson:"credential_version"`
	LastActiveAt      time.Time      `bson:"last_active_at"`
	AbsoluteExpiresAt time.Time      `bson:"absolute_expires_at"`
	CreatedAt         time.Time      `bson:"created_at"`
}

func sessionDocFromDomain(s *db.Session) *SessionDoc {
	if s == nil {
		return nil
	}
	id := s.ID
	if id == uuid.Nil {
		id = uuid.New()
		s.ID = id
	}
	createdAt := s.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		s.CreatedAt = createdAt
	}
	return &SessionDoc{
		ID:                id.String(),
		UserID:            s.UserID.String(),
		IDHash:            s.IDHash,
		SessionType:       s.SessionType,
		IPAddress:         s.IPAddress,
		UserAgent:         s.UserAgent,
		CredentialVersion: s.CredentialVersion,
		LastActiveAt:      s.LastActiveAt.UTC(),
		AbsoluteExpiresAt: s.AbsoluteExpiresAt.UTC(),
		CreatedAt:         createdAt,
	}
}

func (d *SessionDoc) toDomain() *db.Session {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.Session{
		ID:                id,
		UserID:            userID,
		IDHash:            d.IDHash,
		SessionType:       d.SessionType,
		IPAddress:         d.IPAddress,
		UserAgent:         d.UserAgent,
		CredentialVersion: d.CredentialVersion,
		LastActiveAt:      d.LastActiveAt.UTC(),
		AbsoluteExpiresAt: d.AbsoluteExpiresAt.UTC(),
		CreatedAt:         d.CreatedAt.UTC(),
	}
}

// VerificationTokenDoc represents an email verification token document in the "verification_tokens" collection.
type VerificationTokenDoc struct {
	TokenHash []byte    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	ExpiresAt time.Time `bson:"expires_at"`
	CreatedAt time.Time `bson:"created_at"`
}

func verificationTokenDocFromDomain(v *db.VerificationToken) *VerificationTokenDoc {
	if v == nil {
		return nil
	}
	createdAt := v.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		v.CreatedAt = createdAt
	}
	return &VerificationTokenDoc{
		TokenHash: v.TokenHash,
		UserID:    v.UserID.String(),
		ExpiresAt: v.ExpiresAt.UTC(),
		CreatedAt: createdAt,
	}
}

func (d *VerificationTokenDoc) toDomain() *db.VerificationToken {
	if d == nil {
		return nil
	}
	userID, _ := uuid.Parse(d.UserID)
	return &db.VerificationToken{
		TokenHash: d.TokenHash,
		UserID:    userID,
		ExpiresAt: d.ExpiresAt.UTC(),
		CreatedAt: d.CreatedAt.UTC(),
	}
}

// PasswordResetTokenDoc represents a password reset token document in the "password_reset_tokens" collection.
type PasswordResetTokenDoc struct {
	TokenHash []byte    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	ExpiresAt time.Time `bson:"expires_at"`
	CreatedAt time.Time `bson:"created_at"`
}

func passwordResetTokenDocFromDomain(p *db.PasswordResetToken) *PasswordResetTokenDoc {
	if p == nil {
		return nil
	}
	createdAt := p.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		p.CreatedAt = createdAt
	}
	return &PasswordResetTokenDoc{
		TokenHash: p.TokenHash,
		UserID:    p.UserID.String(),
		ExpiresAt: p.ExpiresAt.UTC(),
		CreatedAt: createdAt,
	}
}

func (d *PasswordResetTokenDoc) toDomain() *db.PasswordResetToken {
	if d == nil {
		return nil
	}
	userID, _ := uuid.Parse(d.UserID)
	return &db.PasswordResetToken{
		TokenHash: d.TokenHash,
		UserID:    userID,
		ExpiresAt: d.ExpiresAt.UTC(),
		CreatedAt: d.CreatedAt.UTC(),
	}
}

// MagicLinkTokenDoc represents a magic link token document in the "magic_link_tokens" collection.
type MagicLinkTokenDoc struct {
	ID         string     `bson:"_id"`
	UserID     string     `bson:"user_id"`
	Email      string     `bson:"email"`
	TokenHash  []byte     `bson:"token_hash"`
	ExpiresAt  time.Time  `bson:"expires_at"`
	ConsumedAt *time.Time `bson:"consumed_at,omitempty"`
	CreatedAt  time.Time  `bson:"created_at"`
}

func magicLinkTokenDocFromDomain(m *db.MagicLinkToken) *MagicLinkTokenDoc {
	if m == nil {
		return nil
	}
	createdAt := m.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		m.CreatedAt = createdAt
	}
	var consumedAt *time.Time
	if m.ConsumedAt != nil {
		t := m.ConsumedAt.UTC()
		consumedAt = &t
	}
	return &MagicLinkTokenDoc{
		ID:         m.ID.String(),
		UserID:     m.UserID.String(),
		Email:      m.Email,
		TokenHash:  m.TokenHash,
		ExpiresAt:  m.ExpiresAt.UTC(),
		ConsumedAt: consumedAt,
		CreatedAt:  createdAt,
	}
}

func (d *MagicLinkTokenDoc) toDomain() *db.MagicLinkToken {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	var consumedAt *time.Time
	if d.ConsumedAt != nil {
		t := d.ConsumedAt.UTC()
		consumedAt = &t
	}
	return &db.MagicLinkToken{
		ID:         id,
		UserID:     userID,
		Email:      d.Email,
		TokenHash:  d.TokenHash,
		ExpiresAt:  d.ExpiresAt.UTC(),
		ConsumedAt: consumedAt,
		CreatedAt:  d.CreatedAt.UTC(),
	}
}

// OAuthAccountDoc represents a federated identity document in the "oauth_accounts" collection.
// A document written before the verified flag existed decodes as false: missing
// fields land on the Go zero value, which is the fail-closed default. Startup
// re-derives the flag from the owning user (BackfillOAuthAccountVerified), so a
// legacy link on a locally verified account keeps signing in.
//
// provider_tenant_id scopes the identity to the tenant that issued it; it is
// part of the unique index, so a pairwise subject can exist once per tenant.
//
// The token fields mirror db.OAuthAccount: opaque ciphertext envelopes this
// package never opens, plus the rotation fingerprint and scope. token_expires_at
// is a pointer so a document without a stored token keeps a nil expiry instead
// of a year-1 timestamp.
type OAuthAccountDoc struct {
	ID                      string     `bson:"_id"`
	UserID                  string     `bson:"user_id"`
	ProviderID              string     `bson:"provider_id"`
	ProviderTenantID        string     `bson:"provider_tenant_id"`
	ProviderUserID          string     `bson:"provider_user_id"`
	Email                   string     `bson:"email"`
	Verified                bool       `bson:"verified"`
	AccessTokenCiphertext   string     `bson:"access_token_ciphertext"`
	RefreshTokenCiphertext  string     `bson:"refresh_token_ciphertext"`
	RefreshTokenFingerprint string     `bson:"refresh_token_fingerprint"`
	TokenExpiresAt          *time.Time `bson:"token_expires_at"`
	TokenScope              string     `bson:"token_scope"`
	CreatedAt               time.Time  `bson:"created_at"`
	UpdatedAt               time.Time  `bson:"updated_at"`
}

func oauthAccountDocFromDomain(o *db.OAuthAccount) *OAuthAccountDoc {
	if o == nil {
		return nil
	}
	id := o.ID
	if id == uuid.Nil {
		id = uuid.New()
		o.ID = id
	}
	createdAt := o.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		o.CreatedAt = createdAt
	}
	updatedAt := o.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
		o.UpdatedAt = updatedAt
	}
	var tokenExpiresAt *time.Time
	if o.TokenExpiresAt != nil {
		expiresAt := o.TokenExpiresAt.UTC()
		tokenExpiresAt = &expiresAt
	}
	return &OAuthAccountDoc{
		ID:                      id.String(),
		UserID:                  o.UserID.String(),
		ProviderID:              o.ProviderID,
		ProviderTenantID:        o.ProviderTenantID,
		ProviderUserID:          o.ProviderUserID,
		Email:                   o.Email,
		Verified:                o.Verified,
		AccessTokenCiphertext:   o.AccessTokenCiphertext,
		RefreshTokenCiphertext:  o.RefreshTokenCiphertext,
		RefreshTokenFingerprint: o.RefreshTokenFingerprint,
		TokenExpiresAt:          tokenExpiresAt,
		TokenScope:              o.TokenScope,
		CreatedAt:               createdAt,
		UpdatedAt:               updatedAt,
	}
}

func (d *OAuthAccountDoc) toDomain() *db.OAuthAccount {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.OAuthAccount{
		ID:                      id,
		UserID:                  userID,
		ProviderID:              d.ProviderID,
		ProviderTenantID:        d.ProviderTenantID,
		ProviderUserID:          d.ProviderUserID,
		Email:                   d.Email,
		Verified:                d.Verified,
		AccessTokenCiphertext:   d.AccessTokenCiphertext,
		RefreshTokenCiphertext:  d.RefreshTokenCiphertext,
		RefreshTokenFingerprint: d.RefreshTokenFingerprint,
		TokenExpiresAt:          d.TokenExpiresAt,
		TokenScope:              d.TokenScope,
		CreatedAt:               d.CreatedAt.UTC(),
		UpdatedAt:               d.UpdatedAt.UTC(),
	}
}

// TOTPSecretDoc represents an enrolled TOTP configuration document in the "totp_secrets" collection.
type TOTPSecretDoc struct {
	ID              string    `bson:"_id"`
	UserID          string    `bson:"user_id"`
	EncryptedSecret []byte    `bson:"encrypted_secret"`
	BackupCodes     []byte    `bson:"backup_codes"`
	Enabled         bool      `bson:"enabled"`
	CreatedAt       time.Time `bson:"created_at"`
	UpdatedAt       time.Time `bson:"updated_at"`
}

func totpSecretDocFromDomain(t *db.TOTPSecret) *TOTPSecretDoc {
	if t == nil {
		return nil
	}
	id := t.ID
	if id == uuid.Nil {
		id = uuid.New()
		t.ID = id
	}
	createdAt := t.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		t.CreatedAt = createdAt
	}
	updatedAt := t.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
		t.UpdatedAt = updatedAt
	}
	backupCodes := t.BackupCodes
	if backupCodes == nil {
		backupCodes = []byte("[]")
	}
	return &TOTPSecretDoc{
		ID:              id.String(),
		UserID:          t.UserID.String(),
		EncryptedSecret: t.EncryptedSecret,
		BackupCodes:     backupCodes,
		Enabled:         t.Enabled,
		CreatedAt:       createdAt,
		UpdatedAt:       updatedAt,
	}
}

func (d *TOTPSecretDoc) toDomain() *db.TOTPSecret {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.TOTPSecret{
		ID:              id,
		UserID:          userID,
		EncryptedSecret: d.EncryptedSecret,
		BackupCodes:     d.BackupCodes,
		Enabled:         d.Enabled,
		CreatedAt:       d.CreatedAt.UTC(),
		UpdatedAt:       d.UpdatedAt.UTC(),
	}
}

// TOTPUsedCodeDoc tracks consumed TOTP verification codes in the "totp_used_codes" collection.
type TOTPUsedCodeDoc struct {
	ID       string    `bson:"_id"`
	UserID   string    `bson:"user_id"`
	CodeHash []byte    `bson:"code_hash"`
	UsedAt   time.Time `bson:"used_at"`
}

func totpUsedCodeDocFromDomain(c *db.TOTPUsedCode) *TOTPUsedCodeDoc {
	if c == nil {
		return nil
	}
	id := c.ID
	if id == uuid.Nil {
		id = uuid.New()
		c.ID = id
	}
	usedAt := c.UsedAt.UTC()
	if usedAt.IsZero() {
		usedAt = time.Now().UTC()
		c.UsedAt = usedAt
	}
	return &TOTPUsedCodeDoc{
		ID:       id.String(),
		UserID:   c.UserID.String(),
		CodeHash: c.CodeHash,
		UsedAt:   usedAt,
	}
}

func (d *TOTPUsedCodeDoc) toDomain() *db.TOTPUsedCode {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.TOTPUsedCode{
		ID:       id,
		UserID:   userID,
		CodeHash: d.CodeHash,
		UsedAt:   d.UsedAt.UTC(),
	}
}

// TwoFactorTokenDoc represents an ephemeral challenge token document in the "two_factor_tokens" collection.
type TwoFactorTokenDoc struct {
	ID        string    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	TokenHash []byte    `bson:"token_hash"`
	ExpiresAt time.Time `bson:"expires_at"`
	Attempts  int       `bson:"attempts"`
}

func twoFactorTokenDocFromDomain(t *db.TwoFactorToken) *TwoFactorTokenDoc {
	if t == nil {
		return nil
	}
	id := t.ID
	if id == uuid.Nil {
		id = uuid.New()
		t.ID = id
	}
	return &TwoFactorTokenDoc{
		ID:        id.String(),
		UserID:    t.UserID.String(),
		TokenHash: t.TokenHash,
		ExpiresAt: t.ExpiresAt.UTC(),
		Attempts:  t.Attempts,
	}
}

func (d *TwoFactorTokenDoc) toDomain() *db.TwoFactorToken {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.TwoFactorToken{
		ID:        id,
		UserID:    userID,
		TokenHash: d.TokenHash,
		ExpiresAt: d.ExpiresAt.UTC(),
		Attempts:  d.Attempts,
	}
}

// ClaimedEmailDoc represents one reserved address in the "claimed_emails"
// collection. _id is the Go-normalised address, so the unique key on _id is the
// claim and is compared byte for byte, exactly as the SQL primary key is.
type ClaimedEmailDoc struct {
	Email       string    `bson:"_id"`
	OwnerUserID string    `bson:"owner_user_id"`
	Verified    bool      `bson:"verified"`
	CreatedAt   time.Time `bson:"created_at"`
	UpdatedAt   time.Time `bson:"updated_at"`
}

func (d *ClaimedEmailDoc) toDomain() *db.ClaimedEmail {
	if d == nil {
		return nil
	}
	ownerID, _ := uuid.Parse(d.OwnerUserID)
	return &db.ClaimedEmail{
		Email:       db.ClaimKeyValue(d.Email),
		OwnerUserID: ownerID,
		Verified:    d.Verified,
		CreatedAt:   d.CreatedAt.UTC(),
		UpdatedAt:   d.UpdatedAt.UTC(),
	}
}

// AuditLogDoc represents an audit log document in the "audit_logs" collection.
type AuditLogDoc struct {
	ID        string    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	EventType string    `bson:"event_type"`
	IPAddress string    `bson:"ip_address"`
	UserAgent string    `bson:"user_agent"`
	Metadata  string    `bson:"metadata"`
	CreatedAt time.Time `bson:"created_at"`
}

func auditLogFromDomain(a *db.AuditLog) *AuditLogDoc {
	if a == nil {
		return nil
	}
	id := a.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	createdAt := a.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return &AuditLogDoc{
		ID:        id.String(),
		UserID:    a.UserID.String(),
		EventType: a.EventType,
		IPAddress: a.IPAddress,
		UserAgent: a.UserAgent,
		Metadata:  a.Metadata,
		CreatedAt: createdAt.UTC(),
	}
}

func (d *AuditLogDoc) toDomain() *db.AuditLog {
	if d == nil {
		return nil
	}
	id, _ := uuid.Parse(d.ID)
	userID, _ := uuid.Parse(d.UserID)
	return &db.AuditLog{
		ID:        id,
		UserID:    userID,
		EventType: d.EventType,
		IPAddress: d.IPAddress,
		UserAgent: d.UserAgent,
		Metadata:  d.Metadata,
		CreatedAt: d.CreatedAt.UTC(),
	}
}

type webauthnCredentialDoc struct {
	ID              string    `bson:"_id"`
	UserID          string    `bson:"user_id"`
	CredentialID    []byte    `bson:"credential_id"`
	PublicKey       []byte    `bson:"public_key"`
	AttestationType string    `bson:"attestation_type"`
	AAGUID          []byte    `bson:"aaguid,omitempty"`
	SignCount       uint32    `bson:"sign_count"`
	CloneWarning    bool      `bson:"clone_warning"`
	BackupEligible  bool      `bson:"backup_eligible"`
	BackupState     bool      `bson:"backup_state"`
	Transports      []string  `bson:"transports"`
	Name            string    `bson:"name"`
	CreatedAt       time.Time `bson:"created_at"`
	UpdatedAt       time.Time `bson:"updated_at"`
}

type webauthnChallengeDoc struct {
	ID          string    `bson:"_id"`
	Challenge   string    `bson:"challenge"`
	UserID      string    `bson:"user_id,omitempty"`
	Ceremony    string    `bson:"ceremony"`
	SessionData []byte    `bson:"session_data"`
	ExpiresAt   time.Time `bson:"expires_at"`
	CreatedAt   time.Time `bson:"created_at"`
}
