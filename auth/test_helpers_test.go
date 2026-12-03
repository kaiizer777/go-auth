package auth

import (
	"context"
	"errors"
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
	onVerification  func(ctx context.Context, payload email.VerificationEmailPayload)
	onPasswordReset func(ctx context.Context, payload email.PasswordResetEmailPayload)
}

var _ EmailDispatcher = (*fakeEmailDispatcher)(nil)

func (f *fakeEmailDispatcher) DispatchVerification(ctx context.Context, payload email.VerificationEmailPayload) {
	if f.onVerification != nil {
		f.onVerification(ctx, payload)
	}
}

func (f *fakeEmailDispatcher) DispatchPasswordReset(ctx context.Context, payload email.PasswordResetEmailPayload) {
	if f.onPasswordReset != nil {
		f.onPasswordReset(ctx, payload)
	}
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

func (f *faultStore) Totp() db.TotpStore {
	return f.store.Totp()
}

func (f *faultStore) ClaimedEmails() db.ClaimedEmailStore {
	return f.store.ClaimedEmails()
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

func (u *faultUserStore) GetByIDForUpdate(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.users.GetByIDForUpdate(ctx, id)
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

func (v *faultVerifyTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return v.tokens.DeleteByUserID(ctx, userID)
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

func (p *faultResetTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return p.tokens.DeleteByUserID(ctx, userID)
}

func (p *faultResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	if p.cfg.failResetConsume {
		return false, errInjectedDB
	}
	return p.tokens.ConsumeToken(ctx, tokenHash, now)
}
