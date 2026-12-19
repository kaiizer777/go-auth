package db

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// UserStore defines storage operations for user account persistence and lifecycle.
type UserStore interface {
	// Create persists a new user record.
	Create(ctx context.Context, user *User) error
	// GetByID returns the user with the given ID.
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	// GetByIDExclusive returns the user with per-user serialization for read-modify-write workflows.
	// Callers must invoke it inside Store.Transaction so row/user locks hold until commit or rollback.
	// Implementations must not mutate user fields (including UpdatedAt) on read.
	GetByIDExclusive(ctx context.Context, id uuid.UUID) (*User, error)
	// GetByEmail returns the user matching the normalized email address.
	GetByEmail(ctx context.Context, email string) (*User, error)
	// Update persists a full replacement of mutable user fields (Email, PasswordHash,
	// CredentialVersion, EmailVerified, UpdatedAt), leaving ID and CreatedAt unchanged.
	// Callers set UpdatedAt; implementations persist it as provided.
	Update(ctx context.Context, user *User) error
	// UpdatePassword updates a user's password hash.
	UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error
	// IncrementCredentialVersion atomically bumps and returns the user's credential version.
	IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error)
	// SetEmailVerified updates a user's email verification status.
	SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error
	// List returns a bounded page of users ordered deterministically by created_at DESC, id DESC.
	// Limit is clamped to [1, MaxPaginationLimit] (default DefaultPaginationLimit).
	List(ctx context.Context, limit, offset int) ([]*User, error)
	// Delete removes a user record by ID.
	Delete(ctx context.Context, id uuid.UUID) error
}

// SessionStore defines storage operations for authenticated session persistence.
type SessionStore interface {
	// Create persists a new session record.
	Create(ctx context.Context, session *Session) error
	// GetByID returns the session with the given ID.
	GetByID(ctx context.Context, id uuid.UUID) (*Session, error)
	// GetByIDHash returns the session matching the SHA-256 hex token hash.
	GetByIDHash(ctx context.Context, idHash string) (*Session, error)
	// ListByUserID returns all sessions belonging to userID.
	ListByUserID(ctx context.Context, userID uuid.UUID) ([]*Session, error)
	// UpdateLastActive updates the session's last-active timestamp.
	UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error
	// Delete removes a session by ID and returns the affected row count.
	Delete(ctx context.Context, id uuid.UUID) (int64, error)
	// DeleteByIDHash removes a session by token hash and returns the affected row count.
	DeleteByIDHash(ctx context.Context, idHash string) (int64, error)
	// DeleteIfStale removes a session by ID only if its lastActive matches.
	DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error)
	// DeleteIfStaleByIDHash removes a session by token hash only if its lastActive matches.
	DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error)
	// DeleteByUserID removes all sessions belonging to userID and returns the affected row count.
	DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error)
	// DeleteExpired removes expired or idle sessions and returns the affected row count.
	DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error)
	// DeleteExpiredByUserID removes expired or idle sessions for userID and returns the affected row count.
	DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error)
}

// VerificationTokenStore defines storage operations for email verification tokens.
type VerificationTokenStore interface {
	// Create persists a new email verification token.
	Create(ctx context.Context, token *VerificationToken) error
	// GetByTokenHash returns the verification token matching tokenHash.
	GetByTokenHash(ctx context.Context, tokenHash []byte) (*VerificationToken, error)
	// Delete removes a verification token by hash and returns the affected row count.
	Delete(ctx context.Context, tokenHash []byte) (int64, error)
	// DeleteByUserID removes all verification tokens belonging to userID and returns the affected row count.
	DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error)
	// DeleteExpired removes expired verification tokens and returns the affected row count.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
}

// PasswordResetTokenStore defines storage operations for password reset tokens.
// Token creation and invalidation are serialized per-user inside transactional boundaries
// to guarantee atomic replacement of active reset tokens.
type PasswordResetTokenStore interface {
	// Create persists a new password reset token.
	Create(ctx context.Context, token *PasswordResetToken) error
	// GetByTokenHash returns the password reset token matching tokenHash.
	GetByTokenHash(ctx context.Context, tokenHash []byte) (*PasswordResetToken, error)
	// Delete removes a password reset token by hash and returns the affected row count.
	Delete(ctx context.Context, tokenHash []byte) (int64, error)
	// DeleteByUserID removes all password reset tokens belonging to userID and returns the affected row count.
	DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error)
	// ConsumeToken atomically marks a valid, unexpired reset token as consumed.
	ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error)
	// DeleteExpired removes expired password reset tokens and returns the affected row count.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
}

// MagicLinkTokenStore defines storage operations for single-use magic link tokens.
type MagicLinkTokenStore interface {
	// Create persists a new magic link token.
	Create(ctx context.Context, token *MagicLinkToken) error
	// ConsumeByHash atomically marks a valid, unexpired magic link token as consumed and returns it.
	ConsumeByHash(ctx context.Context, tokenHash []byte, now time.Time) (*MagicLinkToken, error)
	// DeleteExpired removes expired magic link tokens and returns the affected row count.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
	// DeleteByHash removes the magic link token with the given hash.
	DeleteByHash(ctx context.Context, tokenHash []byte) error
	// DeleteByUserID removes all magic link tokens belonging to userID.
	DeleteByUserID(ctx context.Context, userID uuid.UUID) error
}

// OAuthTokenRecord is the opaque token payload written by OAuthAccountStore.
// It carries sealed envelopes and the rotation fingerprint only: this package
// holds no plaintext token and performs no crypto, so a credential cannot be
// stored through this type. A nil TokenExpiresAt means "no expiry stored" and
// an all-empty record clears the tokens.
type OAuthTokenRecord struct {
	AccessTokenCiphertext   string
	RefreshTokenCiphertext  string
	RefreshTokenFingerprint string
	TokenScope              string
	TokenExpiresAt          *time.Time
}

// OAuthLinkStore defines storage operations for external identity provider links.
// Identities are keyed by (provider, tenant, provider user id): a pairwise
// subject is only unique within the tenant that issued it.
type OAuthLinkStore interface {
	// Create persists a new OAuth account link.
	Create(ctx context.Context, account *OAuthAccount) error
	// GetByProvider returns the link matching (providerID, providerTenantID, providerUserID).
	GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*OAuthAccount, error)
	// GetByUserID returns every link the user holds, most recently updated
	// first. A user may hold more than one link for one provider, so callers
	// that resolve a single row take the first match for that provider.
	GetByUserID(ctx context.Context, userID uuid.UUID) ([]*OAuthAccount, error)
	// UpdateProviderUserID updates the external subject identifier on an existing link.
	UpdateProviderUserID(ctx context.Context, id uuid.UUID, providerUserID string) error
	// Delete removes an OAuth account link by ID.
	Delete(ctx context.Context, id uuid.UUID) error
	// DeleteByUserID removes all OAuth account links belonging to userID.
	DeleteByUserID(ctx context.Context, userID uuid.UUID) error
}

// OAuthTokenGrantStore defines token-grant storage operations for linked OAuth accounts.
type OAuthTokenGrantStore interface {
	// SaveOAuthTokens overwrites every token field on the account. It reports
	// the backend not-found error when no account holds id.
	SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec OAuthTokenRecord) error
	// SaveOAuthTokensCAS writes the record only when the stored refresh-token
	// fingerprint equals expectedFingerprint, reporting whether it won. A miss
	// is (false, nil): another writer rotated first and the caller re-reads. An
	// empty expectation never matches, so a tokenless account cannot be
	// overwritten by a refresh that has no stored fingerprint to prove.
	SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, expectedFingerprint string, rec OAuthTokenRecord) (bool, error)
	// SaveOAuthTokensIfUnset writes the record only while the account holds no
	// refresh token, reporting whether it won. It is the guarded write for a
	// first grant: a row that already stored one is never overwritten.
	SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec OAuthTokenRecord) (bool, error)
	// SaveOAuthAccess writes only the access fields (ciphertext, expiry, scope)
	// and leaves the refresh columns untouched, so a grant that carries no
	// refresh token cannot erase one another writer stored. It reports the
	// backend not-found error when no account holds id.
	SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec OAuthTokenRecord) error
	// ClearOAuthRefresh empties only the refresh columns (ciphertext,
	// fingerprint) when the stored fingerprint equals expectedFingerprint, and
	// never writes the access, scope, or expiry columns, so a discard cannot
	// restore an envelope another writer already replaced. A miss is
	// (false, nil): another writer owns the grant. An empty expectation never
	// matches.
	ClearOAuthRefresh(ctx context.Context, id uuid.UUID, expectedFingerprint string) (bool, error)
	// SaveOAuthRefreshIfUnset writes the record's refresh columns only while the
	// account holds no refresh token, and its access columns only while the
	// account holds no access token, so a concurrent access-only winner keeps
	// its envelope. A miss is (false, nil): a refresh grant is already stored.
	// An empty rec fingerprint never matches the guard and is never written. A
	// backend that cannot apply both groups in one statement reports an error
	// after the refresh pair landed as (true, error): the pair stands, and the
	// caller retries or serves the stored grant.
	SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec OAuthTokenRecord) (bool, error)
	// SaveOAuthAccessCAS writes only the access fields when the stored access
	// ciphertext equals expectedCiphertext, so an older grant cannot replace a
	// newer access envelope. An empty expectation asserts only that the access
	// column is still empty, which is a value it can prove. A miss is
	// (false, nil).
	SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, expectedCiphertext string, rec OAuthTokenRecord) (bool, error)
}

// OAuthAccountStore defines storage operations for external identity provider links
// and their token grants.
type OAuthAccountStore interface {
	OAuthLinkStore
	OAuthTokenGrantStore
}

// TOTPSecretRewrap is one stored TOTP secret as the rewrap sweep needs it: the
// ciphertext plus the recorded key-id hint, which is "" when unknown.
type TOTPSecretRewrap struct {
	ID              uuid.UUID
	UserID          uuid.UUID
	EncryptedSecret []byte
	SecretKid       string
}

// TOTPSecretStore defines storage operations for TOTP secret lifecycle.
type TOTPSecretStore interface {
	// CreateSecret persists a new TOTP secret record for a user.
	CreateSecret(ctx context.Context, secret *TOTPSecret) error
	// GetSecretByUserID returns the user's TOTP secret record.
	GetSecretByUserID(ctx context.Context, userID uuid.UUID) (*TOTPSecret, error)
	// GetSecretByUserIDExclusive returns the user's enabled TOTP secret with per-user serialization
	// for read-modify-write workflows. Callers must invoke this inside Store.Transaction.
	// Implementations must not mutate domain fields (including UpdatedAt) on read.
	// An adapter-private fencing write that is not part of the returned
	// TOTPSecret (such as the Mongo _lock_seq increment) is not a domain
	// mutation and is permitted.
	GetSecretByUserIDExclusive(ctx context.Context, userID uuid.UUID) (*TOTPSecret, error)
	// EnableSecret activates a pending TOTP secret and stores its hashed backup codes.
	EnableSecret(ctx context.Context, secretID uuid.UUID, backupCodesJSON []byte) error
	// DeleteSecret removes the user's TOTP secret record.
	DeleteSecret(ctx context.Context, userID uuid.UUID) error
	// DeleteUnconfirmedSecret removes any unconfirmed TOTP enrollment for userID.
	DeleteUnconfirmedSecret(ctx context.Context, userID uuid.UUID) error
	// IsTOTPEnabled reports whether userID has an active TOTP enrollment.
	IsTOTPEnabled(ctx context.Context, userID uuid.UUID) (bool, error)
}

// TOTPBackupCodeStore defines CAS storage operations for TOTP backup codes.
type TOTPBackupCodeStore interface {
	// UpdateBackupCodesCAS atomically replaces expectedCodes with newCodes for userID.
	UpdateBackupCodesCAS(ctx context.Context, userID uuid.UUID, expectedCodes []string, newCodes []string) (bool, error)
}

// TOTPRewrapStore defines storage operations for TOTP secret key-rotation rewrap sweeps.
type TOTPRewrapStore interface {
	// ListSecretsForRewrap returns up to limit secrets ordered by id, starting
	// after afterID; uuid.Nil starts at the first row and limit <= 0 selects
	// nothing. Both enabled and pending rows are returned.
	ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]TOTPSecretRewrap, error)
	// UpdateSecretForRewrap replaces one row's ciphertext and key-id hint in a
	// single statement, but only while the ciphertext still equals
	// expectedCiphertext. A miss means a concurrent writer owns the row and is
	// reported as (false, nil).
	UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error)
}

// TOTPReplayStore defines storage operations for TOTP replay protection.
type TOTPReplayStore interface {
	// HasUsedCode reports whether codeHash was already recorded for userID since the given time.
	HasUsedCode(ctx context.Context, userID uuid.UUID, codeHash []byte, since time.Time) (bool, error)
	// RecordUsedCode records a consumed TOTP code hash for replay protection.
	RecordUsedCode(ctx context.Context, usedCode *TOTPUsedCode) error
	// PruneUsedCodes removes used code records for userID older than before.
	PruneUsedCodes(ctx context.Context, userID uuid.UUID, before time.Time) error
}

// TOTPChallengeStore defines storage operations for two-factor challenge tokens.
type TOTPChallengeStore interface {
	// CreateTwoFactorToken persists a new two-factor challenge token.
	CreateTwoFactorToken(ctx context.Context, token *TwoFactorToken) error
	// GetTwoFactorToken returns the challenge token matching tokenHash.
	GetTwoFactorToken(ctx context.Context, tokenHash []byte) (*TwoFactorToken, error)
	// IncrementTwoFactorAttempts atomically increments failed attempts up to maxAttempts.
	IncrementTwoFactorAttempts(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (int, error)
	// ConsumeTwoFactorToken atomically consumes a valid challenge token.
	ConsumeTwoFactorToken(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (bool, error)
	// DeleteTwoFactorToken removes a challenge token by ID and returns the affected row count.
	DeleteTwoFactorToken(ctx context.Context, id uuid.UUID) (int64, error)
	// DeleteTwoFactorTokensByUserID removes all challenge tokens belonging to userID.
	DeleteTwoFactorTokensByUserID(ctx context.Context, userID uuid.UUID) error
	// DeleteExpiredTwoFactorTokens removes expired challenge tokens and returns the affected row count.
	DeleteExpiredTwoFactorTokens(ctx context.Context, now time.Time) (int64, error)
}

// TOTPStore defines storage operations for RFC 6238 TOTP two-factor authentication.
type TOTPStore interface {
	TOTPSecretStore
	TOTPBackupCodeStore
	TOTPRewrapStore
	TOTPReplayStore
	TOTPChallengeStore
}

// ClaimedEmailStore serialises ownership of a normalised address across the
// account tables. A claim exists at most once per address and records the account
// that holds it, so a released address can never be taken by a second writer while
// the first is still committing.
type ClaimedEmailStore interface {
	// Claim records ownerID as the holder of email and reports
	// ErrEmailClaimed when a different account holds it. It is idempotent for
	// the current holder: repeating the write succeeds, and a verified write
	// promotes an unverified claim the same holder already has. It never takes
	// an address away from another account. An empty or whitespace-only address
	// claims nothing and reports nil.
	Claim(ctx context.Context, email string, ownerID uuid.UUID, verified bool) error
	// Get returns the claim for email. A missing key is the backend not-found
	// error, not a nil claim.
	Get(ctx context.Context, email string) (*ClaimedEmail, error)
	// Release removes the claim for email when ownerID holds it. An absent
	// claim, or one held by another account, is a no-op.
	Release(ctx context.Context, email string, ownerID uuid.UUID) error
	// ReleaseByUserID removes every claim ownerID holds.
	ReleaseByUserID(ctx context.Context, ownerID uuid.UUID) error
}

// AuditLogStore defines storage operations for security audit log persistence and querying.
type AuditLogStore interface {
	// Create persists a new security audit log record. A nil entry is rejected.
	Create(ctx context.Context, entry *AuditLog) error
	// List returns a bounded page of audit logs matching filter, ordered by created_at DESC, id DESC.
	// A filter with no user ID is rejected.
	List(ctx context.Context, filter AuditLogFilter) ([]*AuditLog, error)
}

// WebAuthnStore defines storage operations for WebAuthn credentials and single-use challenges.
type WebAuthnStore interface {
	CreateCredential(ctx context.Context, cred *WebAuthnCredential) error
	GetCredentialByID(ctx context.Context, credentialID []byte) (*WebAuthnCredential, error)
	ListCredentialsByUserID(ctx context.Context, userID uuid.UUID) ([]*WebAuthnCredential, error)
	UpdateSignCount(ctx context.Context, credentialID []byte, signCount uint32, cloneWarning bool) error
	DeleteCredential(ctx context.Context, userID uuid.UUID, id uuid.UUID) error
	CreateChallenge(ctx context.Context, challenge *WebAuthnChallenge) error
	ConsumeChallenge(ctx context.Context, challenge string, ceremony string, now time.Time) (*WebAuthnChallenge, error)
}

// CoreStore is the always-required identity substrate: accounts, sessions,
// email-verification and password-reset tokens, email claims, transactions,
// and lifecycle. Every Auth boot requires it; optional capabilities do not.
type CoreStore interface {
	Users() UserStore
	Sessions() SessionStore
	VerificationTokens() VerificationTokenStore
	PasswordResetTokens() PasswordResetTokenStore
	ClaimedEmails() ClaimedEmailStore
	Transaction(ctx context.Context, fn func(txStore Store) error) error
	Ping(ctx context.Context) error
	Close() error
}

// OAuthStore is the substrate the oauth service requires.
type OAuthStore interface {
	Users() UserStore
	Sessions() SessionStore
	ClaimedEmails() ClaimedEmailStore
	OAuthAccounts() OAuthAccountStore
	Transaction(ctx context.Context, fn func(txStore Store) error) error
}

// TwoFactorStore is the substrate the totp service requires.
type TwoFactorStore interface {
	Users() UserStore
	TOTP() TOTPStore
	Transaction(ctx context.Context, fn func(txStore Store) error) error
}

// AccountStore is the substrate the user service requires, including the
// audit write its transactions record through recordTx.
type AccountStore interface {
	Users() UserStore
	Sessions() SessionStore
	VerificationTokens() VerificationTokenStore
	PasswordResetTokens() PasswordResetTokenStore
	ClaimedEmails() ClaimedEmailStore
	AuditLogs() AuditLogStore
	Transaction(ctx context.Context, fn func(txStore Store) error) error
}

// MagicLinkBackingStore is the substrate the magiclink service requires.
type MagicLinkBackingStore interface {
	Users() UserStore
	Sessions() SessionStore
	VerificationTokens() VerificationTokenStore
	ClaimedEmails() ClaimedEmailStore
	MagicLinkTokens() MagicLinkTokenStore
	Transaction(ctx context.Context, fn func(txStore Store) error) error
}

// PasskeyStore is the substrate the passkey service requires. It never
// transacts through db.Store: WebAuthn writes are single statements.
type PasskeyStore interface {
	Users() UserStore
	WebAuthn() WebAuthnStore
}

// AuditStore is the substrate the audit service requires.
type AuditStore interface {
	AuditLogs() AuditLogStore
}

// Store is the full capability composition: CoreStore plus every optional
// capability. Service constructors require only the bundle they use;
// Store remains the full set for the root facade, db claim helpers, and
// transaction callbacks. A transaction handle's MagicLinkTokens() must
// work even when magic-link login is disabled: password reset, email
// verification, and profile email change revoke outstanding magic-link
// tokens inside their transactions and abort if that fails.
type Store interface {
	CoreStore
	OAuthAccounts() OAuthAccountStore
	TOTP() TOTPStore
	AuditLogs() AuditLogStore
	WebAuthn() WebAuthnStore
	MagicLinkTokens() MagicLinkTokenStore
}
