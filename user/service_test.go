package user_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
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

type stubAuditStore struct {
	db.AuditLogStore
	logs []*db.AuditLog
	err  error
}

func (s *stubAuditStore) Create(_ context.Context, entry *db.AuditLog) error {
	if s.err != nil {
		return s.err
	}
	cp := *entry
	s.logs = append(s.logs, &cp)
	return nil
}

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
	users := make(map[uuid.UUID]*db.User, len(s.users.users))
	for id, u := range s.users.users {
		cp := *u
		users[id] = &cp
	}
	claims := make(map[string]uuid.UUID, len(s.claims.claims))
	for email, owner := range s.claims.claims {
		claims[email] = owner
	}
	audits := append([]*db.AuditLog(nil), s.audits.logs...)

	if err := fn(s); err != nil {
		s.users.users = users
		s.claims.claims = claims
		s.audits.logs = audits
		return err
	}
	return nil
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

func TestUserService_UpdateProfileEmailValidation(t *testing.T) {
	const domain = "@example.com"
	foldExpander := "Ⱥ"
	foldedOverlong := strings.Repeat("a", 255-len(domain)-len(foldExpander)) + foldExpander + domain
	maxLen := strings.Repeat("a", 255-len(domain)) + domain

	tests := []struct {
		name       string
		email      string
		wantOK     bool
		wantStored string
	}{
		{name: "empty", email: "", wantOK: false},
		{name: "whitespace only", email: "   ", wantOK: false},
		{name: "inner whitespace", email: "alice bob@example.com", wantOK: false},
		{name: "surrounding whitespace", email: " alice@example.com ", wantOK: false},
		{name: "display name", email: "Alice <alice@example.com>", wantOK: false},
		{name: "overlong", email: strings.Repeat("a", 256-len(domain)) + domain, wantOK: false},
		{name: "folded overlong", email: foldedOverlong, wantOK: false},
		{name: "dotless domain", email: "alice@example", wantOK: false},
		{name: "uppercase", email: "ALICE2@EXAMPLE.COM", wantOK: true, wantStored: "alice2@example.com"},
		{name: "exactly 255 bytes", email: maxLen, wantOK: true, wantStored: maxLen},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore()
			svc := newAuditTestService(t, store, nil)
			ctx := context.Background()
			uid := seedUser(t, store, "alice@example.com")

			email := tc.email
			_, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &email}, "127.0.0.1", "test-agent")
			if !tc.wantOK {
				var appErr *autherr.Error
				if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidEmail {
					t.Fatalf("err = %v; want CodeInvalidEmail", err)
				}
				view, gerr := svc.GetProfile(ctx, uid)
				if gerr != nil {
					t.Fatalf("GetProfile: %v", gerr)
				}
				if view.Email != "alice@example.com" || !view.EmailVerified {
					t.Fatalf("profile mutated on rejection: %+v", view)
				}
				if _, ok := store.claims.claims["alice@example.com"]; !ok {
					t.Fatal("old claim released on rejection")
				}
				if len(store.claims.claims) != 1 {
					t.Fatalf("claims mutated on rejection: %v", store.claims.claims)
				}
				if len(store.audits.logs) != 0 {
					t.Fatalf("audit written on rejection: %d rows", len(store.audits.logs))
				}
				return
			}
			if err != nil {
				t.Fatalf("UpdateProfile: %v", err)
			}
			view, gerr := svc.GetProfile(ctx, uid)
			if gerr != nil {
				t.Fatalf("GetProfile: %v", gerr)
			}
			if view.Email != tc.wantStored {
				t.Fatalf("stored email = %q; want %q", view.Email, tc.wantStored)
			}
		})
	}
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
	if _, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &dupEmail}, "127.0.0.1", "test-agent"); err == nil {
		t.Fatal("expected error when updating to already-claimed email")
	}

	badEmail := "not-an-email"
	if _, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &badEmail}, "127.0.0.1", "test-agent"); err == nil {
		t.Fatal("expected error for invalid email")
	}

	newEmail := "alice2@example.com"
	updated, err := svc.UpdateProfile(ctx, u1, user.UpdateProfileRequest{Email: &newEmail}, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.Email != "alice2@example.com" || updated.EmailVerified {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}

	if err := svc.DeleteAccount(ctx, u1, "127.0.0.1", "test-agent"); err != nil {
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

	if err := svc.DeleteAccount(ctx, u1, "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("DeleteAccount with error hook: %v", err)
	}
	if !hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook to be called")
	}
	if _, err := svc.GetProfile(ctx, u1); err == nil {
		t.Fatal("expected GetProfile to fail after DeleteAccount")
	}
}

func newAuditTestService(t *testing.T, store *stubStore, hookCalled *atomic.Bool) user.Service {
	t.Helper()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	h := hooks.Hooks{
		OnSessionInvalidated: func(_ context.Context, _ hooks.Event) error {
			if hookCalled != nil {
				hookCalled.Store(true)
			}
			return nil
		},
	}
	dispatcher := hooks.NewDispatcher(h, hooks.ModeBlocking, 0, slog.Default())
	svc, err := user.NewService(store, auditSvc, dispatcher, h)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}
	return svc
}

func TestUserService_UpdateProfilePersistsAuditRow(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	newEmail := "alice2@example.com"
	updated, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &newEmail}, "203.0.113.9", "test-agent")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.Email != "alice2@example.com" || updated.EmailVerified {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(store.audits.logs))
	}
	row := store.audits.logs[0]
	if row.UserID != uid || row.EventType != "audit.user_profile_updated" || row.IPAddress != "203.0.113.9" || row.UserAgent != "test-agent" {
		t.Fatalf("unexpected audit row: %+v", row)
	}
}

func TestUserService_DeleteAccountPersistsAuditRow(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	var hookCalled atomic.Bool
	svc := newAuditTestService(t, store, &hookCalled)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	if err := svc.DeleteAccount(ctx, uid, "203.0.113.9", "test-agent"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if !hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook to be called")
	}
	if _, err := svc.GetProfile(ctx, uid); err == nil {
		t.Fatal("expected GetProfile to fail after DeleteAccount")
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 audit row after deletion, got %d", len(store.audits.logs))
	}
	row := store.audits.logs[0]
	if row.UserID != uid || row.EventType != "audit.user_deleted" || row.IPAddress != "203.0.113.9" || row.UserAgent != "test-agent" {
		t.Fatalf("unexpected audit row: %+v", row)
	}
}

func TestUserService_FailingAuditRollsBackUpdate(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	store.audits.err = errors.New("audit create failed")
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	newEmail := "alice2@example.com"
	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &newEmail}, "203.0.113.9", "test-agent"); err == nil {
		t.Fatal("expected error when audit write fails")
	}
	view, err := svc.GetProfile(ctx, uid)
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if view.Email != "alice@example.com" || !view.EmailVerified {
		t.Fatalf("profile mutated despite audit failure: %+v", view)
	}
	if _, ok := store.claims.claims["alice@example.com"]; !ok {
		t.Fatal("expected original email claim intact")
	}
	if _, ok := store.claims.claims["alice2@example.com"]; ok {
		t.Fatal("expected new email claim absent after rollback")
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero audit rows, got %d", len(store.audits.logs))
	}
}

func TestUserService_FailingAuditRollsBackDelete(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	store.audits.err = errors.New("audit create failed")
	var hookCalled atomic.Bool
	svc := newAuditTestService(t, store, &hookCalled)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	if err := svc.DeleteAccount(ctx, uid, "203.0.113.9", "test-agent"); err == nil {
		t.Fatal("expected error when audit write fails")
	}
	if hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook not to be called")
	}
	if _, err := svc.GetProfile(ctx, uid); err != nil {
		t.Fatalf("expected user intact after rollback, got %v", err)
	}
	if _, ok := store.claims.claims["alice@example.com"]; !ok {
		t.Fatal("expected email claim intact after rollback")
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero audit rows, got %d", len(store.audits.logs))
	}
}

func TestUserService_DeleteNonexistentWritesNoAuditRow(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	var hookCalled atomic.Bool
	svc := newAuditTestService(t, store, &hookCalled)

	if err := svc.DeleteAccount(context.Background(), uuid.New(), "203.0.113.9", "test-agent"); err == nil {
		t.Fatal("expected error for nonexistent user")
	}
	if hookCalled.Load() {
		t.Fatal("expected hook not to be called")
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero audit rows, got %d", len(store.audits.logs))
	}
}

func TestUserService_NoOpUpdateWritesAuditRow(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{}, "", ""); err != nil {
		t.Fatalf("no-op UpdateProfile with empty actor context: %v", err)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(store.audits.logs))
	}
	row := store.audits.logs[0]
	if row.EventType != "audit.user_profile_updated" || row.IPAddress != "" || row.UserAgent != "" {
		t.Fatalf("unexpected audit row: %+v", row)
	}
}
