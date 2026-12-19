package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

var errInjectedDB = errors.New("injected database error")

func setupTestStore(t testing.TB) *memstore.Store {
	t.Helper()
	return memstore.New()
}

type fakeEmailDispatcher struct {
	onVerification   func(ctx context.Context, payload email.VerificationEmailPayload)
	onPasswordReset  func(ctx context.Context, payload email.PasswordResetEmailPayload)
	verificationErr  error
	passwordResetErr error
}

var _ EmailDispatcher = (*fakeEmailDispatcher)(nil)

func (f *fakeEmailDispatcher) DispatchVerification(ctx context.Context, payload email.VerificationEmailPayload) error {
	if f.onVerification != nil {
		f.onVerification(ctx, payload)
	}
	return f.verificationErr
}

func (f *fakeEmailDispatcher) DispatchPasswordReset(ctx context.Context, payload email.PasswordResetEmailPayload) error {
	if f.onPasswordReset != nil {
		f.onPasswordReset(ctx, payload)
	}
	return f.passwordResetErr
}

type faultConfig struct {
	failUserCreate           bool
	failUserGetByEmail       bool
	failUserUpdate           bool
	failUserUpdatePassword   bool
	failUserSetEmailVerified bool
	failVerifyCreate         bool
	failVerifyGet            bool
	failResetCreate          bool
	failResetGet             bool
	failResetConsume         bool
}

type faultStore struct {
	store db.Store
	cfg   *faultConfig
}

// staleReadStore hands user reads the snapshot captured before a concurrent
// verification commits, so a signup that acted on that snapshot would perform
// writes visible to the test. Reads stay stale until the store is discarded.
type staleReadStore struct {
	db.Store
	users *staleReadUserStore
}

func newStaleReadStore(store db.Store) *staleReadStore {
	return &staleReadStore{
		Store: store,
		users: &staleReadUserStore{
			UserStore: store.Users(),
			captured:  make(chan struct{}),
			release:   make(chan struct{}),
		},
	}
}

func (s *staleReadStore) Users() db.UserStore { return s.users }

func (s *staleReadStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		armed, stale := s.users.snapshot()
		txUsers := &staleReadUserStore{UserStore: tx.Users()}
		if armed && stale != nil {
			txUsers.armed = true
			txUsers.stale = stale
		}
		return fn(&staleReadStore{Store: tx, users: txUsers})
	})
}

type staleReadUserStore struct {
	db.UserStore
	mu       sync.Mutex
	armed    bool
	stale    *db.User
	captured chan struct{}
	release  chan struct{}
}

// arm makes the next email lookup block until release, then keep returning that
// pre-block row for every subsequent read of the same account.
func (u *staleReadUserStore) arm() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.armed = true
}

func (u *staleReadUserStore) snapshot() (bool, *db.User) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.armed, u.stale
}

func (u *staleReadUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	u.mu.Lock()
	armed, stale := u.armed, u.stale
	u.mu.Unlock()
	if !armed {
		return u.UserStore.GetByEmail(ctx, email)
	}
	if stale != nil {
		snapshot := *stale
		return &snapshot, nil
	}

	user, err := u.UserStore.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	u.stale = user
	u.mu.Unlock()
	close(u.captured)
	<-u.release
	snapshot := *user
	return &snapshot, nil
}

func (u *staleReadUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	u.mu.Lock()
	stale := u.stale
	u.mu.Unlock()
	if stale != nil && stale.ID == id {
		snapshot := *stale
		return &snapshot, nil
	}
	return u.UserStore.GetByID(ctx, id)
}

func (u *staleReadUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.GetByID(ctx, id)
}

var (
	_ db.Store                   = (*faultStore)(nil)
	_ db.UserStore               = (*faultUserStore)(nil)
	_ db.VerificationTokenStore  = (*faultVerifyTokenStore)(nil)
	_ db.PasswordResetTokenStore = (*faultResetTokenStore)(nil)
)

func newFaultStore() (*faultStore, *faultConfig) {
	cfg := &faultConfig{}
	return &faultStore{store: memstore.New(), cfg: cfg}, cfg
}

func (f *faultStore) Users() db.UserStore {
	return &faultUserStore{users: f.store.Users(), cfg: f.cfg}
}

func (f *faultStore) Sessions() db.SessionStore {
	return f.store.Sessions()
}

func (f *faultStore) VerificationTokens() db.VerificationTokenStore {
	return &faultVerifyTokenStore{tokens: f.store.VerificationTokens(), cfg: f.cfg}
}

func (f *faultStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return &faultResetTokenStore{tokens: f.store.PasswordResetTokens(), cfg: f.cfg}
}

func (f *faultStore) OAuthAccounts() db.OAuthAccountStore {
	return f.store.OAuthAccounts()
}

func (f *faultStore) TOTP() db.TOTPStore {
	return f.store.TOTP()
}

func (f *faultStore) ClaimedEmails() db.ClaimedEmailStore {
	return f.store.ClaimedEmails()
}
func (f *faultStore) AuditLogs() db.AuditLogStore {
	return f.store.AuditLogs()
}
func (f *faultStore) WebAuthn() db.WebAuthnStore {
	return f.store.WebAuthn()
}
func (f *faultStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return f.store.MagicLinkTokens()
}

func (f *faultStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return f.store.Transaction(ctx, func(tx db.Store) error {
		return fn(&faultStore{store: tx, cfg: f.cfg})
	})
}

func (f *faultStore) Ping(ctx context.Context) error {
	return f.store.Ping(ctx)
}

func (f *faultStore) Close() error {
	return f.store.Close()
}

type faultUserStore struct {
	users db.UserStore
	cfg   *faultConfig
}

func (u *faultUserStore) Create(ctx context.Context, user *db.User) error {
	if u.cfg.failUserCreate {
		return errInjectedDB
	}
	return u.users.Create(ctx, user)
}

func (u *faultUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.users.GetByID(ctx, id)
}

func (u *faultUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.users.GetByIDExclusive(ctx, id)
}

func (u *faultUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	if u.cfg.failUserGetByEmail {
		return nil, errInjectedDB
	}
	return u.users.GetByEmail(ctx, email)
}

func (u *faultUserStore) Update(ctx context.Context, user *db.User) error {
	if u.cfg.failUserUpdate {
		return errInjectedDB
	}
	return u.users.Update(ctx, user)
}

func (u *faultUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	if u.cfg.failUserUpdatePassword {
		return errInjectedDB
	}
	return u.users.UpdatePassword(ctx, id, passwordHash)
}

func (u *faultUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return u.users.IncrementCredentialVersion(ctx, userID)
}

func (u *faultUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	if u.cfg.failUserSetEmailVerified {
		return errInjectedDB
	}
	return u.users.SetEmailVerified(ctx, id, verified)
}

func (u *faultUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return u.users.Delete(ctx, id)
}

func (u *faultUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return u.users.List(ctx, limit, offset)
}

type faultVerifyTokenStore struct {
	tokens db.VerificationTokenStore
	cfg    *faultConfig
}

func (v *faultVerifyTokenStore) Create(ctx context.Context, token *db.VerificationToken) error {
	if v.cfg.failVerifyCreate {
		return errInjectedDB
	}
	return v.tokens.Create(ctx, token)
}

func (v *faultVerifyTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.VerificationToken, error) {
	if v.cfg.failVerifyGet {
		return nil, errInjectedDB
	}
	return v.tokens.GetByTokenHash(ctx, tokenHash)
}

func (v *faultVerifyTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	return v.tokens.Delete(ctx, tokenHash)
}

func (v *faultVerifyTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	return v.tokens.DeleteByUserID(ctx, userID)
}

func (v *faultVerifyTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	return v.tokens.DeleteExpired(ctx, now)
}

type faultResetTokenStore struct {
	tokens db.PasswordResetTokenStore
	cfg    *faultConfig
}

func (p *faultResetTokenStore) Create(ctx context.Context, token *db.PasswordResetToken) error {
	if p.cfg.failResetCreate {
		return errInjectedDB
	}
	return p.tokens.Create(ctx, token)
}

func (p *faultResetTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.PasswordResetToken, error) {
	if p.cfg.failResetGet {
		return nil, errInjectedDB
	}
	return p.tokens.GetByTokenHash(ctx, tokenHash)
}

func (p *faultResetTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	return p.tokens.Delete(ctx, tokenHash)
}

func (p *faultResetTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	return p.tokens.DeleteByUserID(ctx, userID)
}

func (p *faultResetTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	return p.tokens.DeleteExpired(ctx, now)
}

func (p *faultResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	if p.cfg.failResetConsume {
		return false, errInjectedDB
	}
	return p.tokens.ConsumeToken(ctx, tokenHash, now)
}
