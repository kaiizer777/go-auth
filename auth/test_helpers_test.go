package auth

import (
	"context"
	stderrors "errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

var errInjectedDB = stderrors.New("injected database error")

func setupTestStore(t testing.TB) *memstore.Store {
	t.Helper()
	return memstore.New()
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
	db.Store
	cfg *faultConfig
}

func newFaultStore() (*faultStore, *faultConfig) {
	cfg := &faultConfig{}
	return &faultStore{Store: memstore.New(), cfg: cfg}, cfg
}

func (f *faultStore) Users() db.UserStore {
	return &faultUserStore{UserStore: f.Store.Users(), cfg: f.cfg}
}

func (f *faultStore) VerificationTokens() db.VerificationTokenStore {
	return &faultVerifyTokenStore{VerificationTokenStore: f.Store.VerificationTokens(), cfg: f.cfg}
}

func (f *faultStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return &faultResetTokenStore{PasswordResetTokenStore: f.Store.PasswordResetTokens(), cfg: f.cfg}
}

func (f *faultStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	return f.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&faultStore{Store: tx, cfg: f.cfg})
	})
}

type faultUserStore struct {
	db.UserStore
	cfg *faultConfig
}

func (u *faultUserStore) Create(ctx context.Context, user *db.User) error {
	if u.cfg.failUserCreate {
		return errInjectedDB
	}
	return u.UserStore.Create(ctx, user)
}

func (u *faultUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	if u.cfg.failUserGetByEmail {
		return nil, errInjectedDB
	}
	return u.UserStore.GetByEmail(ctx, email)
}

func (u *faultUserStore) Update(ctx context.Context, user *db.User) error {
	if u.cfg.failUserUpdate {
		return errInjectedDB
	}
	return u.UserStore.Update(ctx, user)
}

func (u *faultUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	if u.cfg.failUserUpdatePassword {
		return errInjectedDB
	}
	return u.UserStore.UpdatePassword(ctx, id, passwordHash)
}

func (u *faultUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	if u.cfg.failUserSetEmailVerified {
		return errInjectedDB
	}
	return u.UserStore.SetEmailVerified(ctx, id, verified)
}

type faultVerifyTokenStore struct {
	db.VerificationTokenStore
	cfg *faultConfig
}

func (v *faultVerifyTokenStore) Create(ctx context.Context, token *db.VerificationToken) error {
	if v.cfg.failVerifyCreate {
		return errInjectedDB
	}
	return v.VerificationTokenStore.Create(ctx, token)
}

func (v *faultVerifyTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.VerificationToken, error) {
	if v.cfg.failVerifyGet {
		return nil, errInjectedDB
	}
	return v.VerificationTokenStore.GetByTokenHash(ctx, tokenHash)
}

type faultResetTokenStore struct {
	db.PasswordResetTokenStore
	cfg *faultConfig
}

func (p *faultResetTokenStore) Create(ctx context.Context, token *db.PasswordResetToken) error {
	if p.cfg.failResetCreate {
		return errInjectedDB
	}
	return p.PasswordResetTokenStore.Create(ctx, token)
}

func (p *faultResetTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.PasswordResetToken, error) {
	if p.cfg.failResetGet {
		return nil, errInjectedDB
	}
	return p.PasswordResetTokenStore.GetByTokenHash(ctx, tokenHash)
}

func (p *faultResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	if p.cfg.failResetConsume {
		return false, errInjectedDB
	}
	return p.PasswordResetTokenStore.ConsumeToken(ctx, tokenHash, now)
}
