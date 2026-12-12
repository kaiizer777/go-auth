package user_test

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/user"
)

type stubUserStore struct {
	db.UserStore
	users map[uuid.UUID]*db.User
}

func (s *stubUserStore) Create(_ context.Context, u *db.User) error {
	s.users[u.ID] = u
	return nil
}

func (s *stubUserStore) GetByID(_ context.Context, id uuid.UUID) (*db.User, error) {
	u, ok := s.users[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *u
	return &cp, nil
}

func (s *stubUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.GetByID(ctx, id)
}

func (s *stubUserStore) Update(_ context.Context, u *db.User) error {
	s.users[u.ID] = u
	return nil
}

func (s *stubUserStore) Delete(_ context.Context, id uuid.UUID) error {
	delete(s.users, id)
	return nil
}

type stubSessionStore struct{ db.SessionStore }

func (s *stubSessionStore) DeleteByUserID(_ context.Context, _ uuid.UUID) error { return nil }

type stubClaimedEmailStore struct {
	db.ClaimedEmailStore
	claims map[string]uuid.UUID
}

func (s *stubClaimedEmailStore) Claim(_ context.Context, email string, userID uuid.UUID, _ bool) error {
	if _, exists := s.claims[email]; exists {
		return errors.New("email already claimed")
	}
	s.claims[email] = userID
	return nil
}

func (s *stubClaimedEmailStore) Release(_ context.Context, email string, _ uuid.UUID) error {
	delete(s.claims, email)
	return nil
}

type stubAuditStore struct{ db.AuditLogStore }

func (s *stubAuditStore) Create(_ context.Context, _ *db.AuditLog) error { return nil }

type stubStore struct {
	db.Store
	users    *stubUserStore
	sessions *stubSessionStore
	claims   *stubClaimedEmailStore
	audits   *stubAuditStore
}

func (s *stubStore) Users() db.UserStore                 { return s.users }
func (s *stubStore) Sessions() db.SessionStore           { return s.sessions }
func (s *stubStore) ClaimedEmails() db.ClaimedEmailStore { return s.claims }
func (s *stubStore) AuditLogs() db.AuditLogStore         { return s.audits }
func (s *stubStore) Transaction(_ context.Context, fn func(db.Store) error) error {
	return fn(s)
}

func newTestStore() *stubStore {
	return &stubStore{
		users:    &stubUserStore{users: make(map[uuid.UUID]*db.User)},
		sessions: &stubSessionStore{},
		claims:   &stubClaimedEmailStore{claims: make(map[string]uuid.UUID)},
		audits:   &stubAuditStore{},
	}
}

func seedUser(t *testing.T, store db.Store, email string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := uuid.New()
	if err := store.Users().Create(ctx, &db.User{
		ID:            id,
		Email:         email,
		EmailVerified: true,
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, email, id, true); err != nil {
		t.Fatalf("claim email: %v", err)
	}
	return id
}

func TestUserService_ProfileAndDelete(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}

	var hookCalled atomic.Bool
	h := hooks.Hooks{
		OnSessionInvalidated: func(ctx context.Context, ev hooks.Event) error {
			hookCalled.Store(true)
			return nil
		},
	}
	dispatcher := hooks.NewDispatcher(h, hooks.ModeBlocking, 0, slog.Default())

	svc, err := user.NewService(store, auditSvc, dispatcher, h)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}

	ctx := context.Background()
	u1 := seedUser(t, store, "alice@example.com")
	seedUser(t, store, "bob@example.com")

	view, err := svc.GetProfile(ctx, u1)
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if view.Email != "alice@example.com" {
		t.Fatalf("unexpected profile: %+v", view)
	}

	dupEmail := "bob@example.com"
	if _, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &dupEmail}); err == nil {
		t.Fatal("expected error when updating to already-claimed email")
	}

	badEmail := "not-an-email"
	if _, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &badEmail}); err == nil {
		t.Fatal("expected error for invalid email")
	}

	newEmail := "alice2@example.com"
	updated, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &newEmail})
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.Email != "alice2@example.com" || updated.EmailVerified {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}

	if err := svc.DeleteAccount(ctx, u1); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if !hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook to be called")
	}
	if _, err := svc.GetProfile(ctx, u1); err == nil {
		t.Fatal("expected GetProfile to fail after DeleteAccount")
	}
}

func TestUserService_DeleteAccountWithErrorHook(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}

	var hookCalled atomic.Bool
	h := hooks.Hooks{
		OnSessionInvalidated: func(ctx context.Context, ev hooks.Event) error {
			hookCalled.Store(true)
			return errors.New("hook failed")
		},
	}
	dispatcher := hooks.NewDispatcher(h, hooks.ModeBlocking, 0, slog.Default())

	svc, err := user.NewService(store, auditSvc, dispatcher, h)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}

	ctx := context.Background()
	u1 := seedUser(t, store, "carol@example.com")

	if err := svc.DeleteAccount(ctx, u1); err != nil {
		t.Fatalf("DeleteAccount with error hook: %v", err)
	}
	if !hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook to be called")
	}
	if _, err := svc.GetProfile(ctx, u1); err == nil {
		t.Fatal("expected GetProfile to fail after DeleteAccount")
	}
}
