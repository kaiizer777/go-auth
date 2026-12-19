package memstore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

type totpSecretRecord struct {
	secret    *db.TOTPSecret
	secretKid string
}

type storeData struct {
	users               map[uuid.UUID]*db.User
	sessions            map[uuid.UUID]*db.Session
	verificationTokens  map[string]*db.VerificationToken
	passwordResetTokens map[string]*db.PasswordResetToken
	oauthAccounts       map[uuid.UUID]*db.OAuthAccount
	totpSecrets         map[uuid.UUID]*totpSecretRecord
	totpUsedCodes       map[uuid.UUID]*db.TOTPUsedCode
	twoFactorTokens     map[uuid.UUID]*db.TwoFactorToken
	claimedEmails       map[db.ClaimKeyValue]*db.ClaimedEmail
	auditLogs           []*db.AuditLog
	webauthnCredentials map[uuid.UUID]*db.WebAuthnCredential
	webauthnChallenges  map[string]*db.WebAuthnChallenge
	magicLinkTokens     map[string]*db.MagicLinkToken
}

func newStoreData() *storeData {
	return &storeData{
		users:               make(map[uuid.UUID]*db.User),
		sessions:            make(map[uuid.UUID]*db.Session),
		verificationTokens:  make(map[string]*db.VerificationToken),
		passwordResetTokens: make(map[string]*db.PasswordResetToken),
		oauthAccounts:       make(map[uuid.UUID]*db.OAuthAccount),
		totpSecrets:         make(map[uuid.UUID]*totpSecretRecord),
		totpUsedCodes:       make(map[uuid.UUID]*db.TOTPUsedCode),
		twoFactorTokens:     make(map[uuid.UUID]*db.TwoFactorToken),
		claimedEmails:       make(map[db.ClaimKeyValue]*db.ClaimedEmail),
		webauthnCredentials: make(map[uuid.UUID]*db.WebAuthnCredential),
		webauthnChallenges:  make(map[string]*db.WebAuthnChallenge),
		magicLinkTokens:     make(map[string]*db.MagicLinkToken),
	}
}

func (d *storeData) clone() *storeData {
	cp := &storeData{
		users:               make(map[uuid.UUID]*db.User, len(d.users)),
		sessions:            make(map[uuid.UUID]*db.Session, len(d.sessions)),
		verificationTokens:  make(map[string]*db.VerificationToken, len(d.verificationTokens)),
		passwordResetTokens: make(map[string]*db.PasswordResetToken, len(d.passwordResetTokens)),
		oauthAccounts:       make(map[uuid.UUID]*db.OAuthAccount, len(d.oauthAccounts)),
		totpSecrets:         make(map[uuid.UUID]*totpSecretRecord, len(d.totpSecrets)),
		totpUsedCodes:       make(map[uuid.UUID]*db.TOTPUsedCode, len(d.totpUsedCodes)),
		twoFactorTokens:     make(map[uuid.UUID]*db.TwoFactorToken, len(d.twoFactorTokens)),
		claimedEmails:       make(map[db.ClaimKeyValue]*db.ClaimedEmail, len(d.claimedEmails)),
		auditLogs:           make([]*db.AuditLog, len(d.auditLogs)),
		webauthnCredentials: make(map[uuid.UUID]*db.WebAuthnCredential, len(d.webauthnCredentials)),
		webauthnChallenges:  make(map[string]*db.WebAuthnChallenge, len(d.webauthnChallenges)),
		magicLinkTokens:     make(map[string]*db.MagicLinkToken, len(d.magicLinkTokens)),
	}
	for k, v := range d.users {
		cp.users[k] = cloneUser(v)
	}
	for k, v := range d.sessions {
		cp.sessions[k] = cloneSession(v)
	}
	for k, v := range d.verificationTokens {
		cp.verificationTokens[k] = cloneVerificationToken(v)
	}
	for k, v := range d.passwordResetTokens {
		cp.passwordResetTokens[k] = clonePasswordResetToken(v)
	}
	for k, v := range d.magicLinkTokens {
		cp.magicLinkTokens[k] = cloneMagicLinkToken(v)
	}
	for k, v := range d.oauthAccounts {
		cp.oauthAccounts[k] = cloneOAuthAccount(v)
	}
	for k, v := range d.totpSecrets {
		cp.totpSecrets[k] = &totpSecretRecord{
			secret:    cloneTotpSecret(v.secret),
			secretKid: v.secretKid,
		}
	}
	for k, v := range d.totpUsedCodes {
		cp.totpUsedCodes[k] = cloneTotpUsedCode(v)
	}
	for k, v := range d.twoFactorTokens {
		cp.twoFactorTokens[k] = cloneTwoFactorToken(v)
	}
	for k, v := range d.claimedEmails {
		cp.claimedEmails[k] = cloneClaimedEmail(v)
	}
	for i, v := range d.auditLogs {
		cp.auditLogs[i] = cloneAuditLog(v)
	}
	for k, v := range d.webauthnCredentials {
		cp.webauthnCredentials[k] = cloneWebAuthnCredential(v)
	}
	for k, v := range d.webauthnChallenges {
		cp.webauthnChallenges[k] = cloneWebAuthnChallenge(v)
	}
	return cp
}

// Store is a thread-safe, in-memory implementation of the db capability bundles for unit tests.
type Store struct {
	mu   *sync.RWMutex
	data *storeData
}

var (
	_ db.Store                   = (*Store)(nil)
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
	_ db.WebAuthnStore           = (*webauthnStore)(nil)
	_ db.MagicLinkTokenStore     = (*magicLinkTokenStore)(nil)
)

// New constructs an empty in-memory store.
func New() *Store {
	return newWithData(newStoreData())
}

func newWithData(data *storeData) *Store {
	return &Store{
		mu:   &sync.RWMutex{},
		data: data,
	}
}

var (
	_ db.CoreStore             = (*Store)(nil)
	_ db.OAuthStore            = (*Store)(nil)
	_ db.TwoFactorStore        = (*Store)(nil)
	_ db.AccountStore          = (*Store)(nil)
	_ db.MagicLinkBackingStore = (*Store)(nil)
	_ db.PasskeyStore          = (*Store)(nil)
	_ db.AuditStore            = (*Store)(nil)
)

// Users returns the in-memory UserStore.
func (s *Store) Users() db.UserStore { return &userStore{s: s} }

// Sessions returns the in-memory SessionStore.
func (s *Store) Sessions() db.SessionStore { return &sessionStore{s: s} }

// VerificationTokens returns the in-memory VerificationTokenStore.
func (s *Store) VerificationTokens() db.VerificationTokenStore { return &verificationTokenStore{s: s} }

// PasswordResetTokens returns the in-memory PasswordResetTokenStore.
func (s *Store) PasswordResetTokens() db.PasswordResetTokenStore {
	return &passwordResetTokenStore{s: s}
}

// OAuthAccounts returns the in-memory OAuthAccountStore.
func (s *Store) OAuthAccounts() db.OAuthAccountStore { return &oauthAccountStore{s: s} }

// TOTP returns the in-memory TOTPStore.
func (s *Store) TOTP() db.TOTPStore { return &totpStore{s: s} }

// ClaimedEmails returns the in-memory ClaimedEmailStore.
func (s *Store) ClaimedEmails() db.ClaimedEmailStore { return &claimedEmailStore{s: s} }

// AuditLogs returns the in-memory AuditLogStore.
func (s *Store) AuditLogs() db.AuditLogStore { return &auditLogStore{s: s} }

// MagicLinkTokens returns the in-memory MagicLinkTokenStore.
func (s *Store) MagicLinkTokens() db.MagicLinkTokenStore { return &magicLinkTokenStore{s: s} }

// WebAuthn returns the in-memory WebAuthnStore.
func (s *Store) WebAuthn() db.WebAuthnStore { return &webauthnStore{s: s} }

func checkCtx(ctx context.Context) error {
	if ctx != nil {
		return ctx.Err()
	}
	return nil
}

// Transaction executes fn against an isolated store snapshot and commits on success.
func (s *Store) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	txStore := newWithData(s.data.clone())
	if err := fn(txStore); err != nil {
		return err
	}
	txStore.mu.RLock()
	committed := txStore.data.clone()
	txStore.mu.RUnlock()
	s.data = committed
	return nil
}

// Ping checks context cancellation for store availability.
func (s *Store) Ping(ctx context.Context) error {
	return checkCtx(ctx)
}

// Close releases store resources.
func (s *Store) Close() error {
	return nil
}

// CountUsers returns the number of stored user records.
func (s *Store) CountUsers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.users)
}

// CountOAuthAccounts returns the number of stored OAuth account records.
func (s *Store) CountOAuthAccounts() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.oauthAccounts)
}

// CountSessions returns the number of stored session records.
func (s *Store) CountSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.sessions)
}

// GetOAuthAccountByID returns a deep copy of the OAuth account with id, or autherr.ErrNotFound.
func (s *Store) GetOAuthAccountByID(id uuid.UUID) (*db.OAuthAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	acc, ok := s.data.oauthAccounts[id]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return cloneOAuthAccount(acc), nil
}

func cloneUser(u *db.User) *db.User {
	cp := *u
	return &cp
}

func cloneSession(sess *db.Session) *db.Session {
	cp := *sess
	return &cp
}

func cloneVerificationToken(t *db.VerificationToken) *db.VerificationToken {
	cp := *t
	cp.TokenHash = bytes.Clone(t.TokenHash)
	return &cp
}

func clonePasswordResetToken(t *db.PasswordResetToken) *db.PasswordResetToken {
	cp := *t
	cp.TokenHash = bytes.Clone(t.TokenHash)
	return &cp
}

func cloneMagicLinkToken(t *db.MagicLinkToken) *db.MagicLinkToken {
	cp := *t
	cp.TokenHash = bytes.Clone(t.TokenHash)
	cp.ConsumedAt = cloneTimePtr(t.ConsumedAt)
	return &cp
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneOAuthAccount(a *db.OAuthAccount) *db.OAuthAccount {
	cp := *a
	cp.TokenExpiresAt = cloneTimePtr(a.TokenExpiresAt)
	return &cp
}

func cloneTotpSecret(sec *db.TOTPSecret) *db.TOTPSecret {
	cp := *sec
	cp.EncryptedSecret = bytes.Clone(sec.EncryptedSecret)
	cp.BackupCodes = bytes.Clone(sec.BackupCodes)
	return &cp
}

func cloneTotpUsedCode(c *db.TOTPUsedCode) *db.TOTPUsedCode {
	cp := *c
	cp.CodeHash = bytes.Clone(c.CodeHash)
	return &cp
}

func cloneTwoFactorToken(t *db.TwoFactorToken) *db.TwoFactorToken {
	cp := *t
	cp.TokenHash = bytes.Clone(t.TokenHash)
	return &cp
}

func cloneClaimedEmail(c *db.ClaimedEmail) *db.ClaimedEmail {
	cp := *c
	return &cp
}

func cloneAuditLog(a *db.AuditLog) *db.AuditLog {
	cp := *a
	return &cp
}

// --- UserStore ---

type userStore struct{ s *Store }

func (u *userStore) Create(ctx context.Context, user *db.User) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	if _, exists := u.s.data.users[user.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	norm := db.NormalizeEmail(user.Email)
	for _, existing := range u.s.data.users {
		if db.NormalizeEmail(existing.Email) == norm {
			return autherr.ErrDuplicateKey
		}
	}
	now := time.Now().UTC()
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	if user.UpdatedAt.IsZero() {
		user.UpdatedAt = now
	}
	u.s.data.users[user.ID] = cloneUser(user)
	return nil
}

func (u *userStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	u.s.mu.RLock()
	defer u.s.mu.RUnlock()

	user, ok := u.s.data.users[id]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return cloneUser(user), nil
}

func (u *userStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.GetByID(ctx, id)
}

func (u *userStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	u.s.mu.RLock()
	defer u.s.mu.RUnlock()

	norm := db.NormalizeEmail(email)
	for _, user := range u.s.data.users {
		if db.NormalizeEmail(user.Email) == norm {
			return cloneUser(user), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (u *userStore) Update(ctx context.Context, user *db.User) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	existing, ok := u.s.data.users[user.ID]
	if !ok {
		return autherr.New(autherr.CodeUserNotFound, "user not found", autherr.ErrNotFound)
	}
	norm := db.NormalizeEmail(user.Email)
	for _, other := range u.s.data.users {
		if other.ID != user.ID && db.NormalizeEmail(other.Email) == norm {
			return autherr.ErrDuplicateKey
		}
	}
	cp := cloneUser(user)
	cp.CreatedAt = existing.CreatedAt
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	u.s.data.users[user.ID] = cp
	return nil
}

func (u *userStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	if user, ok := u.s.data.users[id]; ok {
		user.PasswordHash = passwordHash
		user.UpdatedAt = time.Now().UTC()
	}
	return nil
}

func (u *userStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	user, ok := u.s.data.users[userID]
	if !ok {
		return 0, nil
	}
	if user.CredentialVersion >= math.MaxInt32 {
		return 0, autherr.New(autherr.CodeDatabaseError, "credential version out of range", nil)
	}
	user.CredentialVersion++
	user.UpdatedAt = time.Now().UTC()
	return user.CredentialVersion, nil
}

func (u *userStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	if user, ok := u.s.data.users[id]; ok {
		user.EmailVerified = verified
		user.UpdatedAt = time.Now().UTC()
	}
	return nil
}

func (u *userStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	u.s.mu.RLock()
	defer u.s.mu.RUnlock()

	limit = db.ClampPaginationLimit(limit)
	if offset < 0 {
		offset = 0
	}

	all := make([]*db.User, 0, len(u.s.data.users))
	for _, usr := range u.s.data.users {
		all = append(all, cloneUser(usr))
	}
	slices.SortFunc(all, func(a, b *db.User) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return bytes.Compare(b.ID[:], a.ID[:])
	})

	if offset >= len(all) {
		return []*db.User{}, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], nil
}

func (u *userStore) Delete(ctx context.Context, id uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()

	delete(u.s.data.users, id)
	maps.DeleteFunc(u.s.data.claimedEmails, func(_ db.ClaimKeyValue, c *db.ClaimedEmail) bool {
		return c.OwnerUserID == id
	})
	maps.DeleteFunc(u.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		return sess.UserID == id
	})
	maps.DeleteFunc(u.s.data.verificationTokens, func(_ string, tok *db.VerificationToken) bool {
		return tok.UserID == id
	})
	maps.DeleteFunc(u.s.data.passwordResetTokens, func(_ string, tok *db.PasswordResetToken) bool {
		return tok.UserID == id
	})
	maps.DeleteFunc(u.s.data.oauthAccounts, func(_ uuid.UUID, acc *db.OAuthAccount) bool {
		return acc.UserID == id
	})
	maps.DeleteFunc(u.s.data.totpSecrets, func(_ uuid.UUID, rec *totpSecretRecord) bool {
		return rec.secret.UserID == id
	})
	maps.DeleteFunc(u.s.data.totpUsedCodes, func(_ uuid.UUID, c *db.TOTPUsedCode) bool {
		return c.UserID == id
	})
	maps.DeleteFunc(u.s.data.twoFactorTokens, func(_ uuid.UUID, tok *db.TwoFactorToken) bool {
		return tok.UserID == id
	})
	maps.DeleteFunc(u.s.data.magicLinkTokens, func(_ string, tok *db.MagicLinkToken) bool {
		return tok.UserID == id
	})
	maps.DeleteFunc(u.s.data.webauthnCredentials, func(_ uuid.UUID, cred *db.WebAuthnCredential) bool {
		return cred.UserID == id
	})
	maps.DeleteFunc(u.s.data.webauthnChallenges, func(_ string, c *db.WebAuthnChallenge) bool {
		return c.UserID != nil && *c.UserID == id
	})
	return nil
}

// --- SessionStore ---

type sessionStore struct{ s *Store }

func (ss *sessionStore) Create(ctx context.Context, session *db.Session) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	if session.ID == uuid.Nil {
		session.ID = uuid.New()
	}
	if _, exists := ss.s.data.sessions[session.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	for _, existing := range ss.s.data.sessions {
		if existing.IDHash == session.IDHash {
			return autherr.ErrDuplicateKey
		}
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	ss.s.data.sessions[session.ID] = cloneSession(session)
	return nil
}

func (ss *sessionStore) GetByID(ctx context.Context, id uuid.UUID) (*db.Session, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	ss.s.mu.RLock()
	defer ss.s.mu.RUnlock()

	sess, ok := ss.s.data.sessions[id]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return cloneSession(sess), nil
}

func (ss *sessionStore) GetByIDHash(ctx context.Context, idHash string) (*db.Session, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	ss.s.mu.RLock()
	defer ss.s.mu.RUnlock()

	for _, sess := range ss.s.data.sessions {
		if sess.IDHash == idHash {
			return cloneSession(sess), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (ss *sessionStore) ListByUserID(ctx context.Context, userID uuid.UUID) ([]*db.Session, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	ss.s.mu.RLock()
	defer ss.s.mu.RUnlock()

	var out []*db.Session
	for _, sess := range ss.s.data.sessions {
		if sess.UserID == userID {
			out = append(out, cloneSession(sess))
		}
	}
	slices.SortFunc(out, func(a, b *db.Session) int {
		return b.LastActiveAt.Compare(a.LastActiveAt)
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out, nil
}

func (ss *sessionStore) UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	if sess, ok := ss.s.data.sessions[id]; ok && sess.LastActiveAt.Before(lastActive) {
		sess.LastActiveAt = lastActive
	}
	return nil
}

func (ss *sessionStore) Delete(ctx context.Context, id uuid.UUID) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	if _, ok := ss.s.data.sessions[id]; !ok {
		return 0, nil
	}
	delete(ss.s.data.sessions, id)
	return 1, nil
}

func (ss *sessionStore) DeleteByIDHash(ctx context.Context, idHash string) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(ss.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		if sess.IDHash == idHash {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (ss *sessionStore) DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	if sess, ok := ss.s.data.sessions[id]; ok && !sess.LastActiveAt.After(lastActive) {
		delete(ss.s.data.sessions, id)
		return 1, nil
	}
	return 0, nil
}

func (ss *sessionStore) DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(ss.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		if sess.IDHash == idHash && !sess.LastActiveAt.After(lastActive) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (ss *sessionStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(ss.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		if sess.UserID == userID {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (ss *sessionStore) DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(ss.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		if !sess.AbsoluteExpiresAt.After(now) || !sess.LastActiveAt.After(idleCutoff) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (ss *sessionStore) DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(ss.s.data.sessions, func(_ uuid.UUID, sess *db.Session) bool {
		if sess.UserID == userID && (!sess.AbsoluteExpiresAt.After(now) || !sess.LastActiveAt.After(idleCutoff)) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

// --- VerificationTokenStore ---

type verificationTokenStore struct{ s *Store }

func (v *verificationTokenStore) Create(ctx context.Context, token *db.VerificationToken) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	v.s.mu.Lock()
	defer v.s.mu.Unlock()

	key := string(token.TokenHash)
	if _, exists := v.s.data.verificationTokens[key]; exists {
		return autherr.ErrDuplicateKey
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	v.s.data.verificationTokens[key] = cloneVerificationToken(token)
	return nil
}

func (v *verificationTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.VerificationToken, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	v.s.mu.RLock()
	defer v.s.mu.RUnlock()

	tok, ok := v.s.data.verificationTokens[string(tokenHash)]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return cloneVerificationToken(tok), nil
}

func (v *verificationTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	v.s.mu.Lock()
	defer v.s.mu.Unlock()

	key := string(tokenHash)
	if _, ok := v.s.data.verificationTokens[key]; !ok {
		return 0, nil
	}
	delete(v.s.data.verificationTokens, key)
	return 1, nil
}

func (v *verificationTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	v.s.mu.Lock()
	defer v.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(v.s.data.verificationTokens, func(_ string, tok *db.VerificationToken) bool {
		if tok.UserID == userID {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (v *verificationTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	v.s.mu.Lock()
	defer v.s.mu.Unlock()

	cutoff := now.UTC()
	var count int64
	maps.DeleteFunc(v.s.data.verificationTokens, func(_ string, tok *db.VerificationToken) bool {
		if !tok.ExpiresAt.After(cutoff) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

// --- PasswordResetTokenStore ---

type passwordResetTokenStore struct{ s *Store }

func (p *passwordResetTokenStore) Create(ctx context.Context, token *db.PasswordResetToken) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()

	key := string(token.TokenHash)
	if _, exists := p.s.data.passwordResetTokens[key]; exists {
		return autherr.ErrDuplicateKey
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	p.s.data.passwordResetTokens[key] = clonePasswordResetToken(token)
	return nil
}

func (p *passwordResetTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.PasswordResetToken, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	p.s.mu.RLock()
	defer p.s.mu.RUnlock()

	tok, ok := p.s.data.passwordResetTokens[string(tokenHash)]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return clonePasswordResetToken(tok), nil
}

func (p *passwordResetTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()

	key := string(tokenHash)
	if _, ok := p.s.data.passwordResetTokens[key]; !ok {
		return 0, nil
	}
	delete(p.s.data.passwordResetTokens, key)
	return 1, nil
}

func (p *passwordResetTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()

	var count int64
	maps.DeleteFunc(p.s.data.passwordResetTokens, func(_ string, tok *db.PasswordResetToken) bool {
		if tok.UserID == userID {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (p *passwordResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()

	key := string(tokenHash)
	tok, ok := p.s.data.passwordResetTokens[key]
	if !ok || !tok.ExpiresAt.After(now) {
		return false, nil
	}
	delete(p.s.data.passwordResetTokens, key)
	return true, nil
}

func (p *passwordResetTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()

	cutoff := now.UTC()
	var count int64
	maps.DeleteFunc(p.s.data.passwordResetTokens, func(_ string, tok *db.PasswordResetToken) bool {
		if !tok.ExpiresAt.After(cutoff) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

// --- MagicLinkTokenStore ---

type magicLinkTokenStore struct{ s *Store }

func (m *magicLinkTokenStore) Create(ctx context.Context, token *db.MagicLinkToken) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if token == nil || len(token.TokenHash) == 0 {
		return errors.New("magic link token hash must not be empty")
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()

	key := string(token.TokenHash)
	if _, exists := m.s.data.magicLinkTokens[key]; exists {
		return autherr.ErrDuplicateKey
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	m.s.data.magicLinkTokens[key] = cloneMagicLinkToken(token)
	return nil
}

func (m *magicLinkTokenStore) ConsumeByHash(ctx context.Context, tokenHash []byte, now time.Time) (*db.MagicLinkToken, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if len(tokenHash) == 0 {
		return nil, autherr.ErrNotFound
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()

	tok, ok := m.s.data.magicLinkTokens[string(tokenHash)]
	if !ok || tok.ConsumedAt != nil || !tok.ExpiresAt.After(now) {
		return nil, autherr.ErrNotFound
	}
	consumedAt := now.UTC()
	tok.ConsumedAt = &consumedAt
	return cloneMagicLinkToken(tok), nil
}

func (m *magicLinkTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()

	cutoff := now.UTC()
	var count int64
	maps.DeleteFunc(m.s.data.magicLinkTokens, func(_ string, tok *db.MagicLinkToken) bool {
		if !tok.ExpiresAt.After(cutoff) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

func (m *magicLinkTokenStore) DeleteByHash(ctx context.Context, tokenHash []byte) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()

	delete(m.s.data.magicLinkTokens, string(tokenHash))
	return nil
}

func (m *magicLinkTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()

	maps.DeleteFunc(m.s.data.magicLinkTokens, func(_ string, tok *db.MagicLinkToken) bool {
		return tok.UserID == userID
	})
	return nil
}

// --- OAuthAccountStore ---

type oauthAccountStore struct{ s *Store }

func (o *oauthAccountStore) Create(ctx context.Context, account *db.OAuthAccount) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	if account.ID == uuid.Nil {
		account.ID = uuid.New()
	}
	if _, exists := o.s.data.oauthAccounts[account.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	for _, existing := range o.s.data.oauthAccounts {
		if existing.ProviderID == account.ProviderID &&
			existing.ProviderTenantID == account.ProviderTenantID &&
			existing.ProviderUserID == account.ProviderUserID {
			return autherr.ErrDuplicateKey
		}
	}
	now := time.Now().UTC()
	if account.CreatedAt.IsZero() {
		account.CreatedAt = now
	}
	if account.UpdatedAt.IsZero() {
		account.UpdatedAt = now
	}
	o.s.data.oauthAccounts[account.ID] = cloneOAuthAccount(account)
	return nil
}

func (o *oauthAccountStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	o.s.mu.RLock()
	defer o.s.mu.RUnlock()

	for _, acc := range o.s.data.oauthAccounts {
		if acc.ProviderID == providerID &&
			acc.ProviderTenantID == providerTenantID &&
			acc.ProviderUserID == providerUserID {
			return cloneOAuthAccount(acc), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (o *oauthAccountStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	o.s.mu.RLock()
	defer o.s.mu.RUnlock()

	var out []*db.OAuthAccount
	for _, acc := range o.s.data.oauthAccounts {
		if acc.UserID == userID {
			out = append(out, cloneOAuthAccount(acc))
		}
	}
	slices.SortFunc(out, func(a, b *db.OAuthAccount) int {
		return b.UpdatedAt.Compare(a.UpdatedAt)
	})
	return out, nil
}

func (o *oauthAccountStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, providerUserID string) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok {
		return autherr.ErrNotFound
	}
	for _, other := range o.s.data.oauthAccounts {
		if other.ID != id &&
			other.ProviderID == acc.ProviderID &&
			other.ProviderTenantID == acc.ProviderTenantID &&
			other.ProviderUserID == providerUserID {
			return autherr.ErrDuplicateKey
		}
	}
	acc.ProviderUserID = providerUserID
	acc.UpdatedAt = time.Now().UTC()
	return nil
}

func (o *oauthAccountStore) Delete(ctx context.Context, id uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	delete(o.s.data.oauthAccounts, id)
	return nil
}

func (o *oauthAccountStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	maps.DeleteFunc(o.s.data.oauthAccounts, func(_ uuid.UUID, acc *db.OAuthAccount) bool {
		return acc.UserID == userID
	})
	return nil
}

func applyOAuthTokens(acc *db.OAuthAccount, rec db.OAuthTokenRecord) {
	acc.AccessTokenCiphertext = rec.AccessTokenCiphertext
	acc.RefreshTokenCiphertext = rec.RefreshTokenCiphertext
	acc.RefreshTokenFingerprint = rec.RefreshTokenFingerprint
	acc.TokenScope = rec.TokenScope
	acc.TokenExpiresAt = cloneTimePtr(rec.TokenExpiresAt)
	acc.UpdatedAt = time.Now().UTC()
}

func applyOAuthAccess(acc *db.OAuthAccount, rec db.OAuthTokenRecord) {
	acc.AccessTokenCiphertext = rec.AccessTokenCiphertext
	acc.TokenScope = rec.TokenScope
	acc.TokenExpiresAt = cloneTimePtr(rec.TokenExpiresAt)
	acc.UpdatedAt = time.Now().UTC()
}

func (o *oauthAccountStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok {
		return autherr.ErrNotFound
	}
	applyOAuthTokens(acc, rec)
	return nil
}

func (o *oauthAccountStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, expectedFingerprint string, rec db.OAuthTokenRecord) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	if expectedFingerprint == "" {
		return false, nil
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok || acc.RefreshTokenFingerprint != expectedFingerprint {
		return false, nil
	}
	applyOAuthTokens(acc, rec)
	return true, nil
}

func (o *oauthAccountStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok || acc.RefreshTokenFingerprint != "" {
		return false, nil
	}
	applyOAuthTokens(acc, rec)
	return true, nil
}

func (o *oauthAccountStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok {
		return autherr.ErrNotFound
	}
	applyOAuthAccess(acc, rec)
	return nil
}

func (o *oauthAccountStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, expectedCiphertext string, rec db.OAuthTokenRecord) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok || acc.AccessTokenCiphertext != expectedCiphertext {
		return false, nil
	}
	applyOAuthAccess(acc, rec)
	return true, nil
}

func (o *oauthAccountStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, expectedFingerprint string) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	if expectedFingerprint == "" {
		return false, nil
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok || acc.RefreshTokenFingerprint != expectedFingerprint {
		return false, nil
	}
	acc.RefreshTokenCiphertext = ""
	acc.RefreshTokenFingerprint = ""
	acc.UpdatedAt = time.Now().UTC()
	return true, nil
}

func (o *oauthAccountStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	if rec.RefreshTokenFingerprint == "" {
		return false, nil
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()

	acc, ok := o.s.data.oauthAccounts[id]
	if !ok || acc.RefreshTokenFingerprint != "" {
		return false, nil
	}
	acc.RefreshTokenCiphertext = rec.RefreshTokenCiphertext
	acc.RefreshTokenFingerprint = rec.RefreshTokenFingerprint
	acc.UpdatedAt = time.Now().UTC()
	if rec.AccessTokenCiphertext != "" && acc.AccessTokenCiphertext == "" {
		applyOAuthAccess(acc, rec)
	}
	return true, nil
}

// --- TOTPStore ---

type totpStore struct{ s *Store }

func (t *totpStore) CreateSecret(ctx context.Context, secret *db.TOTPSecret) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	if secret.ID == uuid.Nil {
		secret.ID = uuid.New()
	}
	if _, exists := t.s.data.totpSecrets[secret.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	for _, existing := range t.s.data.totpSecrets {
		if existing.secret.UserID == secret.UserID {
			return autherr.ErrDuplicateKey
		}
	}
	now := time.Now().UTC()
	if secret.CreatedAt.IsZero() {
		secret.CreatedAt = now
	}
	if secret.UpdatedAt.IsZero() {
		secret.UpdatedAt = now
	}
	cp := cloneTotpSecret(secret)
	if cp.BackupCodes == nil {
		cp.BackupCodes = []byte("[]")
	}
	t.s.data.totpSecrets[secret.ID] = &totpSecretRecord{secret: cp}
	return nil
}

func (t *totpStore) GetSecretByUserID(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	for _, rec := range t.s.data.totpSecrets {
		if rec.secret.UserID == userID {
			return cloneTotpSecret(rec.secret), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (t *totpStore) GetSecretByUserIDExclusive(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	for _, rec := range t.s.data.totpSecrets {
		if rec.secret.UserID == userID && rec.secret.Enabled {
			return cloneTotpSecret(rec.secret), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (t *totpStore) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	afterStr := afterID.String()
	var items []db.TOTPSecretRewrap
	for _, rec := range t.s.data.totpSecrets {
		if rec.secret.ID.String() > afterStr {
			items = append(items, db.TOTPSecretRewrap{
				ID:              rec.secret.ID,
				UserID:          rec.secret.UserID,
				EncryptedSecret: bytes.Clone(rec.secret.EncryptedSecret),
				SecretKid:       rec.secretKid,
			})
		}
	}
	slices.SortFunc(items, func(a, b db.TOTPSecretRewrap) int {
		return cmp.Compare(a.ID.String(), b.ID.String())
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

func (t *totpStore) UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	rec, ok := t.s.data.totpSecrets[id]
	if !ok || !bytes.Equal(rec.secret.EncryptedSecret, expectedCiphertext) {
		return false, nil
	}
	rec.secret.EncryptedSecret = bytes.Clone(newCiphertext)
	rec.secretKid = newKid
	rec.secret.UpdatedAt = time.Now().UTC()
	return true, nil
}

func (t *totpStore) EnableSecret(ctx context.Context, secretID uuid.UUID, backupCodesJSON []byte) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	rec, ok := t.s.data.totpSecrets[secretID]
	if !ok || rec.secret.Enabled {
		return autherr.ErrTOTPAlreadyEnabled
	}
	rec.secret.Enabled = true
	rec.secret.BackupCodes = bytes.Clone(backupCodesJSON)
	rec.secret.UpdatedAt = time.Now().UTC()
	return nil
}

func (t *totpStore) UpdateBackupCodesCAS(ctx context.Context, userID uuid.UUID, expectedCodes []string, newCodes []string) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	expectedJSON, err := json.Marshal(expectedCodes)
	if err != nil {
		return false, err
	}
	newJSON, err := json.Marshal(newCodes)
	if err != nil {
		return false, err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	for _, rec := range t.s.data.totpSecrets {
		if rec.secret.UserID == userID && rec.secret.Enabled && bytes.Equal(rec.secret.BackupCodes, expectedJSON) {
			rec.secret.BackupCodes = newJSON
			rec.secret.UpdatedAt = time.Now().UTC()
			return true, nil
		}
	}
	return false, nil
}

func (t *totpStore) DeleteSecret(ctx context.Context, userID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	maps.DeleteFunc(t.s.data.totpSecrets, func(_ uuid.UUID, rec *totpSecretRecord) bool {
		return rec.secret.UserID == userID
	})
	return nil
}

func (t *totpStore) DeleteUnconfirmedSecret(ctx context.Context, userID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	maps.DeleteFunc(t.s.data.totpSecrets, func(_ uuid.UUID, rec *totpSecretRecord) bool {
		return rec.secret.UserID == userID && !rec.secret.Enabled
	})
	return nil
}

func (t *totpStore) IsTOTPEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	for _, rec := range t.s.data.totpSecrets {
		if rec.secret.UserID == userID && rec.secret.Enabled {
			return true, nil
		}
	}
	return false, nil
}

func (t *totpStore) HasUsedCode(ctx context.Context, userID uuid.UUID, codeHash []byte, since time.Time) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	for _, c := range t.s.data.totpUsedCodes {
		if c.UserID == userID && bytes.Equal(c.CodeHash, codeHash) && c.UsedAt.After(since) {
			return true, nil
		}
	}
	return false, nil
}

func (t *totpStore) RecordUsedCode(ctx context.Context, usedCode *db.TOTPUsedCode) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	if usedCode.ID == uuid.Nil {
		usedCode.ID = uuid.New()
	}
	if _, exists := t.s.data.totpUsedCodes[usedCode.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	for _, existing := range t.s.data.totpUsedCodes {
		if existing.UserID == usedCode.UserID && bytes.Equal(existing.CodeHash, usedCode.CodeHash) {
			return autherr.ErrDuplicateKey
		}
	}
	t.s.data.totpUsedCodes[usedCode.ID] = cloneTotpUsedCode(usedCode)
	return nil
}

func (t *totpStore) PruneUsedCodes(ctx context.Context, userID uuid.UUID, before time.Time) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	maps.DeleteFunc(t.s.data.totpUsedCodes, func(_ uuid.UUID, c *db.TOTPUsedCode) bool {
		return c.UserID == userID && c.UsedAt.Before(before)
	})
	return nil
}

func (t *totpStore) CreateTwoFactorToken(ctx context.Context, token *db.TwoFactorToken) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	if _, exists := t.s.data.twoFactorTokens[token.ID]; exists {
		return autherr.ErrDuplicateKey
	}
	for _, existing := range t.s.data.twoFactorTokens {
		if bytes.Equal(existing.TokenHash, token.TokenHash) {
			return autherr.ErrDuplicateKey
		}
	}
	t.s.data.twoFactorTokens[token.ID] = cloneTwoFactorToken(token)
	return nil
}

func (t *totpStore) GetTwoFactorToken(ctx context.Context, tokenHash []byte) (*db.TwoFactorToken, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()

	for _, tok := range t.s.data.twoFactorTokens {
		if bytes.Equal(tok.TokenHash, tokenHash) {
			return cloneTwoFactorToken(tok), nil
		}
	}
	return nil, autherr.ErrNotFound
}

func (t *totpStore) IncrementTwoFactorAttempts(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (int, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	var found *db.TwoFactorToken
	for _, tok := range t.s.data.twoFactorTokens {
		if bytes.Equal(tok.TokenHash, tokenHash) {
			found = tok
			break
		}
	}
	if found == nil {
		return 0, autherr.ErrTwoFactorTokenInvalid
	}
	if now.After(found.ExpiresAt) {
		delete(t.s.data.twoFactorTokens, found.ID)
		return 0, autherr.ErrTwoFactorTokenExpired
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	newAttempts := found.Attempts + 1
	if newAttempts >= maxAttempts {
		delete(t.s.data.twoFactorTokens, found.ID)
		return newAttempts, autherr.ErrTwoFactorMaxAttemptsExceeded
	}
	found.Attempts = newAttempts
	return newAttempts, nil
}

func (t *totpStore) ConsumeTwoFactorToken(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (bool, error) {
	if err := checkCtx(ctx); err != nil {
		return false, err
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	nowUTC := now.UTC()
	for id, tok := range t.s.data.twoFactorTokens {
		if bytes.Equal(tok.TokenHash, tokenHash) {
			if tok.ExpiresAt.After(nowUTC) && tok.Attempts < maxAttempts {
				delete(t.s.data.twoFactorTokens, id)
				return true, nil
			}
			return false, nil
		}
	}
	return false, nil
}

func (t *totpStore) DeleteTwoFactorToken(ctx context.Context, id uuid.UUID) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	if _, ok := t.s.data.twoFactorTokens[id]; !ok {
		return 0, nil
	}
	delete(t.s.data.twoFactorTokens, id)
	return 1, nil
}

func (t *totpStore) DeleteTwoFactorTokensByUserID(ctx context.Context, userID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	maps.DeleteFunc(t.s.data.twoFactorTokens, func(_ uuid.UUID, tok *db.TwoFactorToken) bool {
		return tok.UserID == userID
	})
	return nil
}

func (t *totpStore) DeleteExpiredTwoFactorTokens(ctx context.Context, now time.Time) (int64, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()

	cutoff := now.UTC()
	var count int64
	maps.DeleteFunc(t.s.data.twoFactorTokens, func(_ uuid.UUID, tok *db.TwoFactorToken) bool {
		if !tok.ExpiresAt.After(cutoff) {
			count++
			return true
		}
		return false
	})
	return count, nil
}

// --- ClaimedEmailStore ---

type claimedEmailStore struct{ s *Store }

func (c *claimedEmailStore) Claim(ctx context.Context, email string, ownerID uuid.UUID, verified bool) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	key, err := db.ClaimKey(email)
	if err != nil {
		return err
	}
	if key == "" {
		return nil
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()

	k := db.ClaimKeyValue(key)
	now := time.Now().UTC()
	existing, ok := c.s.data.claimedEmails[k]
	if !ok {
		c.s.data.claimedEmails[k] = &db.ClaimedEmail{
			Email:       k,
			OwnerUserID: ownerID,
			Verified:    verified,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		return nil
	}
	if existing.OwnerUserID != ownerID {
		return autherr.ErrEmailClaimed
	}
	if verified && !existing.Verified {
		existing.Verified = true
		existing.UpdatedAt = now
	}
	return nil
}

func (c *claimedEmailStore) Get(ctx context.Context, email string) (*db.ClaimedEmail, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	key, err := db.ClaimKey(email)
	if err != nil || key == "" {
		return nil, autherr.ErrNotFound
	}
	c.s.mu.RLock()
	defer c.s.mu.RUnlock()

	claim, ok := c.s.data.claimedEmails[db.ClaimKeyValue(key)]
	if !ok {
		return nil, autherr.ErrNotFound
	}
	return cloneClaimedEmail(claim), nil
}

func (c *claimedEmailStore) Release(ctx context.Context, email string, ownerID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	key := db.NormalizeEmail(email)
	if key == "" {
		return nil
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()

	k := db.ClaimKeyValue(key)
	if claim, ok := c.s.data.claimedEmails[k]; ok && claim.OwnerUserID == ownerID {
		delete(c.s.data.claimedEmails, k)
	}
	return nil
}

func (c *claimedEmailStore) ReleaseByUserID(ctx context.Context, ownerID uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()

	maps.DeleteFunc(c.s.data.claimedEmails, func(_ db.ClaimKeyValue, claim *db.ClaimedEmail) bool {
		return claim.OwnerUserID == ownerID
	})
	return nil
}

// UpdateOAuthAccountUserID reassigns an OAuth account's owning user ID for test scenarios.
func (s *Store) UpdateOAuthAccountUserID(id, userID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.data.oauthAccounts[id]
	if !ok {
		return autherr.ErrNotFound
	}
	acc.UserID = userID
	acc.UpdatedAt = time.Now().UTC()
	return nil
}

// DeleteOAuthAccount removes an OAuth account by ID for test scenarios.
func (s *Store) DeleteOAuthAccount(id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.data.oauthAccounts[id]; !ok {
		return autherr.ErrNotFound
	}
	delete(s.data.oauthAccounts, id)
	return nil
}

// ListOAuthAccounts returns all stored OAuth accounts sorted by provider ID, then ID.
func (s *Store) ListOAuthAccounts() []db.OAuthAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]db.OAuthAccount, 0, len(s.data.oauthAccounts))
	for _, acc := range s.data.oauthAccounts {
		out = append(out, *cloneOAuthAccount(acc))
	}
	slices.SortFunc(out, func(a, b db.OAuthAccount) int {
		if c := cmp.Compare(a.ProviderID, b.ProviderID); c != 0 {
			return c
		}
		return cmp.Compare(a.ID.String(), b.ID.String())
	})
	return out
}

// CountUserSessions returns the number of active sessions for a user.
func (s *Store) CountUserSessions(userID uuid.UUID) int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, sess := range s.data.sessions {
		if sess.UserID == userID {
			n++
		}
	}
	return n
}

// CountVerificationTokensByUserID returns the number of verification tokens for a user.
func (s *Store) CountVerificationTokensByUserID(userID uuid.UUID) int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, tok := range s.data.verificationTokens {
		if tok.UserID == userID {
			n++
		}
	}
	return n
}

// CountPasswordResetTokens returns the number of stored password reset tokens.
func (s *Store) CountPasswordResetTokens() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.passwordResetTokens)
}

// CountClaimedEmails returns the number of stored claimed emails.
func (s *Store) CountClaimedEmails() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.claimedEmails)
}

// --- AuditLogStore ---

type auditLogStore struct{ s *Store }

func (a *auditLogStore) Create(ctx context.Context, entry *db.AuditLog) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()

	if entry == nil {
		return autherr.New(autherr.CodeValidationError, "audit log entry is required", nil)
	}
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	for _, existing := range a.s.data.auditLogs {
		if existing.ID == entry.ID {
			return autherr.ErrDuplicateKey
		}
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	a.s.data.auditLogs = append(a.s.data.auditLogs, cloneAuditLog(entry))
	return nil
}

func (a *auditLogStore) List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if filter.UserID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	a.s.mu.RLock()
	defer a.s.mu.RUnlock()

	limit := db.ClampPaginationLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	matched := make([]*db.AuditLog, 0, len(a.s.data.auditLogs))
	for _, entry := range a.s.data.auditLogs {
		if entry.UserID != filter.UserID {
			continue
		}
		if filter.EventType != "" && entry.EventType != filter.EventType {
			continue
		}
		matched = append(matched, cloneAuditLog(entry))
	}
	slices.SortFunc(matched, func(x, y *db.AuditLog) int {
		if c := y.CreatedAt.Compare(x.CreatedAt); c != 0 {
			return c
		}
		return bytes.Compare(y.ID[:], x.ID[:])
	})

	if offset >= len(matched) {
		return []*db.AuditLog{}, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	return matched[offset:end], nil
}

type webauthnStore struct{ s *Store }

func cloneWebAuthnCredential(c *db.WebAuthnCredential) *db.WebAuthnCredential {
	if c == nil {
		return nil
	}
	cp := *c
	cp.CredentialID = bytes.Clone(c.CredentialID)
	cp.PublicKey = bytes.Clone(c.PublicKey)
	cp.AAGUID = bytes.Clone(c.AAGUID)
	cp.Transports = slices.Clone(c.Transports)
	return &cp
}

func cloneWebAuthnChallenge(c *db.WebAuthnChallenge) *db.WebAuthnChallenge {
	if c == nil {
		return nil
	}
	cp := *c
	if c.UserID != nil {
		uid := *c.UserID
		cp.UserID = &uid
	}
	cp.SessionData = bytes.Clone(c.SessionData)
	return &cp
}

func (w *webauthnStore) CreateCredential(ctx context.Context, cred *db.WebAuthnCredential) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if cred == nil {
		return autherr.New(autherr.CodeValidationError, "webauthn credential is nil", nil)
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()

	for _, existing := range w.s.data.webauthnCredentials {
		if bytes.Equal(existing.CredentialID, cred.CredentialID) {
			return autherr.New(autherr.CodeWebAuthnCredentialExists, "webauthn credential already exists", nil)
		}
	}
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	now := time.Now().UTC()
	if cred.CreatedAt.IsZero() {
		cred.CreatedAt = now
	}
	if cred.UpdatedAt.IsZero() {
		cred.UpdatedAt = now
	}
	if _, exists := w.s.data.webauthnCredentials[cred.ID]; exists {
		return autherr.New(autherr.CodeWebAuthnCredentialExists, "webauthn credential already exists", nil)
	}
	w.s.data.webauthnCredentials[cred.ID] = cloneWebAuthnCredential(cred)
	return nil
}

func (w *webauthnStore) GetCredentialByID(ctx context.Context, credentialID []byte) (*db.WebAuthnCredential, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	w.s.mu.RLock()
	defer w.s.mu.RUnlock()

	for _, cred := range w.s.data.webauthnCredentials {
		if bytes.Equal(cred.CredentialID, credentialID) {
			return cloneWebAuthnCredential(cred), nil
		}
	}
	return nil, autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
}

func (w *webauthnStore) ListCredentialsByUserID(ctx context.Context, userID uuid.UUID) ([]*db.WebAuthnCredential, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	w.s.mu.RLock()
	defer w.s.mu.RUnlock()

	var out []*db.WebAuthnCredential
	for _, cred := range w.s.data.webauthnCredentials {
		if cred.UserID == userID {
			out = append(out, cloneWebAuthnCredential(cred))
		}
	}
	slices.SortFunc(out, func(a, b *db.WebAuthnCredential) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return bytes.Compare(a.ID[:], b.ID[:])
	})
	return out, nil
}

func (w *webauthnStore) UpdateSignCount(ctx context.Context, credentialID []byte, signCount uint32, cloneWarning bool) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()

	for _, cred := range w.s.data.webauthnCredentials {
		if bytes.Equal(cred.CredentialID, credentialID) {
			if signCount > cred.SignCount {
				cred.SignCount = signCount
			}
			if cloneWarning {
				cred.CloneWarning = true
			}
			cred.UpdatedAt = time.Now().UTC()
			return nil
		}
	}
	return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
}

func (w *webauthnStore) DeleteCredential(ctx context.Context, userID uuid.UUID, id uuid.UUID) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()

	cred, ok := w.s.data.webauthnCredentials[id]
	if !ok || cred.UserID != userID {
		return autherr.New(autherr.CodeWebAuthnCredentialNotFound, "webauthn credential not found", autherr.ErrNotFound)
	}
	delete(w.s.data.webauthnCredentials, id)
	return nil
}

func (w *webauthnStore) CreateChallenge(ctx context.Context, challenge *db.WebAuthnChallenge) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if challenge == nil || challenge.Challenge == "" {
		return autherr.New(autherr.CodeValidationError, "webauthn challenge is required", nil)
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()

	now := time.Now().UTC()
	for k, c := range w.s.data.webauthnChallenges {
		if now.After(c.ExpiresAt) {
			delete(w.s.data.webauthnChallenges, k)
		}
	}
	if challenge.ID == uuid.Nil {
		challenge.ID = uuid.New()
	}
	if challenge.CreatedAt.IsZero() {
		challenge.CreatedAt = now
	}
	if _, exists := w.s.data.webauthnChallenges[challenge.Challenge]; exists {
		return autherr.New(autherr.CodeWebAuthnChallengeInvalid, "webauthn challenge already exists", nil)
	}
	w.s.data.webauthnChallenges[challenge.Challenge] = cloneWebAuthnChallenge(challenge)
	return nil
}

func (w *webauthnStore) ConsumeChallenge(ctx context.Context, challenge string, ceremony string, now time.Time) (*db.WebAuthnChallenge, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()

	c, ok := w.s.data.webauthnChallenges[challenge]
	if !ok || c.Ceremony != ceremony {
		return nil, autherr.New(autherr.CodeWebAuthnChallengeInvalid, "webauthn challenge invalid", autherr.ErrNotFound)
	}
	delete(w.s.data.webauthnChallenges, challenge)
	if now.After(c.ExpiresAt) {
		return nil, autherr.New(autherr.CodeWebAuthnChallengeExpired, "webauthn challenge expired", nil)
	}
	return cloneWebAuthnChallenge(c), nil
}
