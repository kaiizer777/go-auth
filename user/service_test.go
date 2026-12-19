package user_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/internal/timing"
	"github.com/kaiizer777/go-auth/user"
)

type stubUserStore struct {
	db.UserStore
	users     map[uuid.UUID]*db.User
	updateErr error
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
	if s.updateErr != nil {
		return s.updateErr
	}
	s.users[u.ID] = u
	return nil
}

func (s *stubUserStore) Delete(_ context.Context, id uuid.UUID) error {
	delete(s.users, id)
	return nil
}

func (s *stubUserStore) IncrementCredentialVersion(_ context.Context, id uuid.UUID) (uint32, error) {
	u, ok := s.users[id]
	if !ok {
		return 0, errors.New("not found")
	}
	u.CredentialVersion++
	return u.CredentialVersion, nil
}

type stubSessionStore struct {
	db.SessionStore
	sessions map[uuid.UUID]uuid.UUID // sessionID -> userID
	err      error
}

func (s *stubSessionStore) DeleteByUserID(_ context.Context, userID uuid.UUID) (int64, error) {
	if s.err != nil {
		return 0, s.err
	}
	var n int64
	for id, uid := range s.sessions {
		if uid == userID {
			delete(s.sessions, id)
			n++
		}
	}
	return n, nil
}

func (s *stubSessionStore) countFor(userID uuid.UUID) int {
	n := 0
	for _, uid := range s.sessions {
		if uid == userID {
			n++
		}
	}
	return n
}

type stubVerificationTokenStore struct {
	db.VerificationTokenStore
	counts map[uuid.UUID]int
	err    error
}

func (s *stubVerificationTokenStore) DeleteByUserID(_ context.Context, userID uuid.UUID) (int64, error) {
	if s.err != nil {
		return 0, s.err
	}
	n := int64(s.counts[userID])
	delete(s.counts, userID)
	return n, nil
}

type stubPasswordResetTokenStore struct {
	db.PasswordResetTokenStore
	counts map[uuid.UUID]int
	err    error
}

func (s *stubPasswordResetTokenStore) DeleteByUserID(_ context.Context, userID uuid.UUID) (int64, error) {
	if s.err != nil {
		return 0, s.err
	}
	n := int64(s.counts[userID])
	delete(s.counts, userID)
	return n, nil
}

type stubMagicLinkTokenStore struct {
	db.MagicLinkTokenStore
	counts map[uuid.UUID]int
	err    error
}

func (s *stubMagicLinkTokenStore) DeleteByUserID(_ context.Context, userID uuid.UUID) error {
	if s.err != nil {
		return s.err
	}
	delete(s.counts, userID)
	return nil
}

type stubClaimedEmailStore struct {
	db.ClaimedEmailStore
	claims   map[string]uuid.UUID
	claimErr error
}

func (s *stubClaimedEmailStore) Claim(_ context.Context, email string, userID uuid.UUID, _ bool) error {
	if s.claimErr != nil {
		return s.claimErr
	}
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
	users       *stubUserStore
	sessions    *stubSessionStore
	claims      *stubClaimedEmailStore
	audits      *stubAuditStore
	verifTokens *stubVerificationTokenStore
	resetTokens *stubPasswordResetTokenStore
	magicTokens *stubMagicLinkTokenStore
	txCalls     atomic.Int32
}

func (s *stubStore) Users() db.UserStore                           { return s.users }
func (s *stubStore) Sessions() db.SessionStore                     { return s.sessions }
func (s *stubStore) ClaimedEmails() db.ClaimedEmailStore           { return s.claims }
func (s *stubStore) AuditLogs() db.AuditLogStore                   { return s.audits }
func (s *stubStore) VerificationTokens() db.VerificationTokenStore { return s.verifTokens }
func (s *stubStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.resetTokens
}
func (s *stubStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return s.magicTokens
}
func (s *stubStore) Transaction(_ context.Context, fn func(db.Store) error) error {
	s.txCalls.Add(1)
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
	sessions := make(map[uuid.UUID]uuid.UUID, len(s.sessions.sessions))
	for id, uid := range s.sessions.sessions {
		sessions[id] = uid
	}
	verifCounts := make(map[uuid.UUID]int, len(s.verifTokens.counts))
	for uid, n := range s.verifTokens.counts {
		verifCounts[uid] = n
	}
	resetCounts := make(map[uuid.UUID]int, len(s.resetTokens.counts))
	for uid, n := range s.resetTokens.counts {
		resetCounts[uid] = n
	}
	magicCounts := make(map[uuid.UUID]int, len(s.magicTokens.counts))
	for uid, n := range s.magicTokens.counts {
		magicCounts[uid] = n
	}

	if err := fn(s); err != nil {
		s.users.users = users
		s.claims.claims = claims
		s.audits.logs = audits
		s.sessions.sessions = sessions
		s.verifTokens.counts = verifCounts
		s.resetTokens.counts = resetCounts
		s.magicTokens.counts = magicCounts
		return err
	}
	return nil
}

func newTestStore() *stubStore {
	return &stubStore{
		users:       &stubUserStore{users: make(map[uuid.UUID]*db.User)},
		sessions:    &stubSessionStore{sessions: make(map[uuid.UUID]uuid.UUID)},
		claims:      &stubClaimedEmailStore{claims: make(map[string]uuid.UUID)},
		audits:      &stubAuditStore{},
		verifTokens: &stubVerificationTokenStore{counts: make(map[uuid.UUID]int)},
		resetTokens: &stubPasswordResetTokenStore{counts: make(map[uuid.UUID]int)},
		magicTokens: &stubMagicLinkTokenStore{counts: make(map[uuid.UUID]int)},
	}
}

func seedTokensAndSessions(store *stubStore, uid uuid.UUID) {
	store.verifTokens.counts[uid] = 2
	store.resetTokens.counts[uid] = 1
	store.magicTokens.counts[uid] = 3
	store.sessions.sessions[uuid.New()] = uid
	store.sessions.sessions[uuid.New()] = uid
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

func TestUserService_UpdateProfileTimingFloor(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")
	seedUser(t, store, "bob@example.com")

	cases := []struct {
		name  string
		email string
	}{
		{name: "success", email: "alice2@example.com"},
		{name: "validation failure", email: "not-an-email"},
		{name: "claim conflict", email: "bob@example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email := tc.email
			start := time.Now()
			_, _ = svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &email}, "127.0.0.1", "test-agent")
			if elapsed := time.Since(start); elapsed < timing.Floor {
				t.Fatalf("elapsed = %v; want >= %v", elapsed, timing.Floor)
			}
		})
	}
}

func TestUserService_UpdateProfileTimingFloorCancelledContext(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	uid := seedUser(t, store, "alice@example.com")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bad := "not-an-email"
	start := time.Now()
	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &bad}, "127.0.0.1", "test-agent"); err == nil {
		t.Fatal("expected validation error")
	}
	if elapsed := time.Since(start); elapsed >= timing.Floor {
		t.Fatalf("cancelled context waited out the floor, elapsed=%v", elapsed)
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

// newMemstoreTestService wires the real in-memory store exactly as production
// does, so concurrent tests exercise the actual locking instead of a stub.
func newMemstoreTestService(t *testing.T) (user.Service, *memstore.Store) {
	t.Helper()
	store := memstore.New()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	h := hooks.Hooks{
		OnSessionInvalidated: func(_ context.Context, _ hooks.Event) error {
			return nil
		},
	}
	dispatcher := hooks.NewDispatcher(h, hooks.ModeBlocking, 0, slog.Default())
	svc, err := user.NewService(store, auditSvc, dispatcher, h)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}
	return svc, store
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

func TestUserService_UpdateProfileBoundsOversizedUserAgentAudit(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	longUA := strings.Repeat("a", 1024)
	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{}, "203.0.113.9", longUA); err != nil {
		t.Fatalf("UpdateProfile with oversized user agent: %v", err)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(store.audits.logs))
	}
	if got := len(store.audits.logs[0].UserAgent); got != audit.MaxUserAgentBytes {
		t.Fatalf("stored user agent = %d bytes, want %d", got, audit.MaxUserAgentBytes)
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

func TestUserService_EmailChangePurgesTokensAndSessions(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	var hookCalled atomic.Bool
	svc := newAuditTestService(t, store, &hookCalled)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")
	other := seedUser(t, store, "bob@example.com")
	store.users.users[uid].CredentialVersion = 3
	seedTokensAndSessions(store, uid)
	seedTokensAndSessions(store, other)

	newEmail := "alice2@example.com"
	updated, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &newEmail}, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.Email != "alice2@example.com" || updated.EmailVerified {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}
	if updated.CredentialVersion != 4 {
		t.Fatalf("credential version = %d; want 4 (seed 3 + bump)", updated.CredentialVersion)
	}
	if got := store.verifTokens.counts[uid]; got != 0 {
		t.Fatalf("verification tokens for uid = %d; want 0", got)
	}
	if got := store.resetTokens.counts[uid]; got != 0 {
		t.Fatalf("reset tokens for uid = %d; want 0", got)
	}
	if got := store.sessions.countFor(uid); got != 0 {
		t.Fatalf("sessions for uid = %d; want 0", got)
	}
	if got := store.magicTokens.counts[uid]; got != 0 {
		t.Fatalf("magic tokens for uid = %d; want 0", got)
	}
	if store.verifTokens.counts[other] != 2 || store.resetTokens.counts[other] != 1 || store.magicTokens.counts[other] != 3 || store.sessions.countFor(other) != 2 {
		t.Fatalf("other user state mutated: verif=%d reset=%d magic=%d sessions=%d",
			store.verifTokens.counts[other], store.resetTokens.counts[other], store.magicTokens.counts[other], store.sessions.countFor(other))
	}
	if !hookCalled.Load() {
		t.Fatal("expected OnSessionInvalidated hook on email change")
	}
	stored, err := store.Users().GetByID(ctx, uid)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if stored.CredentialVersion != 4 {
		t.Fatalf("stored credential version = %d; want 4", stored.CredentialVersion)
	}
}

func TestUserService_EmailChangeBackDoesNotReviveMagicTokens(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")
	seedTokensAndSessions(store, uid)

	toB := "alice2@example.com"
	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &toB}, "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("change to B: %v", err)
	}
	if got := store.magicTokens.counts[uid]; got != 0 {
		t.Fatalf("magic tokens after A->B = %d; want 0", got)
	}
	backToA := "alice@example.com"
	if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &backToA}, "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("change back to A: %v", err)
	}
	if got := store.magicTokens.counts[uid]; got != 0 {
		t.Fatalf("magic tokens after B->A = %d; want 0 (no revival)", got)
	}
}

func TestUserService_SameAddressUpdatePurgesNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		email *string
	}{
		{name: "exact same", email: ptr("alice@example.com")},
		{name: "case variant", email: ptr("ALICE@EXAMPLE.COM")},
		{name: "nil email", email: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore()
			var hookCalled atomic.Bool
			svc := newAuditTestService(t, store, &hookCalled)
			ctx := context.Background()
			uid := seedUser(t, store, "alice@example.com")
			store.users.users[uid].CredentialVersion = 3
			seedTokensAndSessions(store, uid)

			updated, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: tc.email}, "127.0.0.1", "test-agent")
			if err != nil {
				t.Fatalf("UpdateProfile: %v", err)
			}
			if !updated.EmailVerified {
				t.Fatalf("same-address update unverified the address: %+v", updated)
			}
			if updated.CredentialVersion != 3 {
				t.Fatalf("credential version = %d; want 3 (no bump)", updated.CredentialVersion)
			}
			if store.verifTokens.counts[uid] != 2 || store.resetTokens.counts[uid] != 1 || store.magicTokens.counts[uid] != 3 || store.sessions.countFor(uid) != 2 {
				t.Fatalf("tokens/sessions purged on no-change update: verif=%d reset=%d sessions=%d",
					store.verifTokens.counts[uid], store.resetTokens.counts[uid], store.sessions.countFor(uid))
			}
			if hookCalled.Load() {
				t.Fatal("OnSessionInvalidated fired on no-change update")
			}
		})
	}
}

func ptr(s string) *string { return &s }

func TestUserService_EmptyStoredAddressPurges(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := uuid.New()
	if err := store.Users().Create(ctx, &db.User{ID: uid, Email: "", EmailVerified: true}); err != nil {
		t.Fatalf("seed empty-address user: %v", err)
	}
	seedTokensAndSessions(store, uid)

	newEmail := "fresh@example.com"
	updated, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &newEmail}, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.Email != "fresh@example.com" || updated.EmailVerified {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}
	if store.verifTokens.counts[uid] != 0 || store.resetTokens.counts[uid] != 0 || store.magicTokens.counts[uid] != 0 || store.sessions.countFor(uid) != 0 {
		t.Fatalf("tokens/sessions not purged for empty-stored-address switch: verif=%d reset=%d magic=%d sessions=%d",
			store.verifTokens.counts[uid], store.resetTokens.counts[uid], store.magicTokens.counts[uid], store.sessions.countFor(uid))
	}
}

func TestUserService_EmailChangeFaultInjectionRollsBack(t *testing.T) {
	t.Parallel()

	inject := errors.New("injected failure")
	tests := []struct {
		name  string
		setup func(store *stubStore)
	}{
		{name: "claim fails", setup: func(store *stubStore) { store.claims.claimErr = inject }},
		{name: "verification token delete fails", setup: func(store *stubStore) { store.verifTokens.err = inject }},
		{name: "reset token delete fails", setup: func(store *stubStore) { store.resetTokens.err = inject }},
		{name: "magic token delete fails", setup: func(store *stubStore) { store.magicTokens.err = inject }},
		{name: "session delete fails", setup: func(store *stubStore) { store.sessions.err = inject }},
		{name: "user update fails", setup: func(store *stubStore) { store.users.updateErr = inject }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore()
			var hookCalled atomic.Bool
			svc := newAuditTestService(t, store, &hookCalled)
			ctx := context.Background()
			uid := seedUser(t, store, "alice@example.com")
			store.users.users[uid].CredentialVersion = 3
			seedTokensAndSessions(store, uid)
			// Inject after seeding so seed claims/creates still succeed.
			tc.setup(store)

			newEmail := "alice2@example.com"
			if _, err := svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &newEmail}, "203.0.113.9", "test-agent"); err == nil {
				t.Fatal("expected error from injected failure")
			}
			view, err := svc.GetProfile(ctx, uid)
			if err != nil {
				t.Fatalf("GetProfile: %v", err)
			}
			if view.Email != "alice@example.com" || !view.EmailVerified {
				t.Fatalf("profile mutated despite injected failure: %+v", view)
			}
			if view.CredentialVersion != 3 {
				t.Fatalf("credential version = %d; want 3", view.CredentialVersion)
			}
			if _, ok := store.claims.claims["alice@example.com"]; !ok {
				t.Fatal("expected original email claim intact")
			}
			if _, ok := store.claims.claims["alice2@example.com"]; ok {
				t.Fatal("expected new email claim absent after rollback")
			}
			if store.verifTokens.counts[uid] != 2 || store.resetTokens.counts[uid] != 1 || store.magicTokens.counts[uid] != 3 || store.sessions.countFor(uid) != 2 {
				t.Fatalf("tokens/sessions mutated despite injected failure: verif=%d reset=%d sessions=%d",
					store.verifTokens.counts[uid], store.resetTokens.counts[uid], store.sessions.countFor(uid))
			}
			if len(store.audits.logs) != 0 {
				t.Fatalf("expected zero audit rows, got %d", len(store.audits.logs))
			}
			if hookCalled.Load() {
				t.Fatal("OnSessionInvalidated fired despite rollback")
			}
		})
	}
}

func TestUserService_FailingAuditRollsBackUpdate(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	store.audits.err = errors.New("audit create failed")
	svc := newAuditTestService(t, store, nil)
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")
	store.users.users[uid].CredentialVersion = 3
	seedTokensAndSessions(store, uid)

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
	if view.CredentialVersion != 3 {
		t.Fatalf("credential version = %d; want 3 (bump rolled back)", view.CredentialVersion)
	}
	if store.verifTokens.counts[uid] != 2 || store.resetTokens.counts[uid] != 1 || store.magicTokens.counts[uid] != 3 || store.sessions.countFor(uid) != 2 {
		t.Fatalf("tokens/sessions purged despite audit failure: verif=%d reset=%d sessions=%d",
			store.verifTokens.counts[uid], store.resetTokens.counts[uid], store.sessions.countFor(uid))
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

func TestUserService_NilUserIDRejectedWithoutMutation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tests := []struct {
		name string
		call func(user.Service) error
	}{
		{
			name: "GetProfile",
			call: func(svc user.Service) error {
				_, err := svc.GetProfile(ctx, uuid.Nil)
				return err
			},
		},
		{
			name: "UpdateProfile",
			call: func(svc user.Service) error {
				email := "new@example.com"
				_, err := svc.UpdateProfile(ctx, uuid.Nil,
					user.UpdateProfileRequest{Email: &email}, "127.0.0.1", "test-agent")
				return err
			},
		},
		{
			name: "DeleteAccount",
			call: func(svc user.Service) error {
				return svc.DeleteAccount(ctx, uuid.Nil, "127.0.0.1", "test-agent")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore()
			svc := newAuditTestService(t, store, nil)
			// No real store holds a nil-ID row; seeding one makes the
			// no-mutation assertions discriminate if a guard is dropped.
			store.users.users[uuid.Nil] = &db.User{ID: uuid.Nil, Email: "nil@example.com", EmailVerified: true}
			store.claims.claims["nil@example.com"] = uuid.Nil
			usersBefore := len(store.users.users)
			claimsBefore := maps.Clone(store.claims.claims)
			auditsBefore := len(store.audits.logs)

			err := tc.call(svc)

			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeValidationError {
				t.Fatalf("err = %v; want CodeValidationError", err)
			}
			if got := store.txCalls.Load(); got != 0 {
				t.Fatalf("transaction entered %d times for nil user ID; want 0", got)
			}
			if got := len(store.users.users); got != usersBefore {
				t.Fatalf("users mutated: %d rows before, %d after", usersBefore, got)
			}
			if !maps.Equal(claimsBefore, store.claims.claims) {
				t.Fatalf("claims mutated: %v before, %v after", claimsBefore, store.claims.claims)
			}
			if got := len(store.audits.logs); got != auditsBefore {
				t.Fatalf("audit rows mutated: %d before, %d after", auditsBefore, got)
			}
		})
	}
}

// The invalidation hook fires exactly once per successful deletion:
// a second delete fails at the exclusive lookup and must not re-fire.
func TestUserService_DeleteAccountHookFiresExactlyOnce(t *testing.T) {
	t.Parallel()
	store := newTestStore()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	var hookCalls atomic.Int32
	h := hooks.Hooks{
		OnSessionInvalidated: func(_ context.Context, _ hooks.Event) error {
			hookCalls.Add(1)
			return nil
		},
	}
	dispatcher := hooks.NewDispatcher(h, hooks.ModeBlocking, 0, slog.Default())
	svc, err := user.NewService(store, auditSvc, dispatcher, h)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}
	ctx := context.Background()
	uid := seedUser(t, store, "alice@example.com")

	if err := svc.DeleteAccount(ctx, uid, "203.0.113.9", "test-agent"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if got := hookCalls.Load(); got != 1 {
		t.Fatalf("hook calls after delete = %d, want 1", got)
	}

	if err := svc.DeleteAccount(ctx, uid, "203.0.113.9", "test-agent"); err == nil {
		t.Fatal("expected second DeleteAccount to fail")
	}
	if got := hookCalls.Load(); got != 1 {
		t.Fatalf("hook calls after second delete = %d, want 1", got)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(store.audits.logs))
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

func TestUserService_ConcurrentEmailClaimExactlyOneWinner(t *testing.T) {
	t.Parallel()
	svc, store := newMemstoreTestService(t)
	ctx := context.Background()

	const competitors = 8
	target := "target@example.com"
	ids := make([]uuid.UUID, competitors)
	oldEmails := make([]string, competitors)
	for i := range competitors {
		oldEmails[i] = fmt.Sprintf("user%d@example.com", i)
		ids[i] = seedUser(t, store, oldEmails[i])
	}

	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(competitors)
	errs := make([]error, competitors)
	var wg sync.WaitGroup
	wg.Add(competitors)
	for i := range competitors {
		go func() {
			defer wg.Done()
			ready.Done()
			<-start
			email := target
			_, errs[i] = svc.UpdateProfile(ctx, ids[i], user.UpdateProfileRequest{Email: &email}, "127.0.0.1", "test-agent")
		}()
	}
	ready.Wait()
	close(start)
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err != nil {
			continue
		}
		if winner >= 0 {
			t.Fatalf("competitors %d and %d both claimed %q", winner, i, target)
		}
		winner = i
	}
	if winner < 0 {
		t.Fatal("no competitor claimed the target email")
	}
	for i, err := range errs {
		if i == winner {
			continue
		}
		if !errors.Is(err, autherr.ErrEmailClaimed) {
			t.Fatalf("loser %d error = %v; want ErrEmailClaimed", i, err)
		}
	}

	// Post-race verification is read-only: wg.Wait joined every competitor,
	// so nothing can mutate the store while the assertions below run.
	for i := range competitors {
		u, err := store.Users().GetByID(ctx, ids[i])
		if err != nil {
			t.Fatalf("GetByID(%d): %v", i, err)
		}
		if i == winner {
			if u.Email != target || u.EmailVerified {
				t.Fatalf("winner state = %+v; want unverified target address", u)
			}
			if _, err := store.ClaimedEmails().Get(ctx, oldEmails[i]); !errors.Is(err, autherr.ErrNotFound) {
				t.Fatalf("winner old claim still present: %v", err)
			}
			continue
		}
		if u.Email != oldEmails[i] || !u.EmailVerified {
			t.Fatalf("loser %d state = %+v; want old verified address", i, u)
		}
		claim, err := store.ClaimedEmails().Get(ctx, oldEmails[i])
		if err != nil {
			t.Fatalf("loser %d claim: %v", i, err)
		}
		if claim.OwnerUserID != ids[i] || !claim.Verified {
			t.Fatalf("loser %d claim = %+v; want unchanged", i, claim)
		}
	}
	targetClaim, err := store.ClaimedEmails().Get(ctx, target)
	if err != nil {
		t.Fatalf("target claim: %v", err)
	}
	if targetClaim.OwnerUserID != ids[winner] {
		t.Fatalf("target owner = %s; want winner %s", targetClaim.OwnerUserID, ids[winner])
	}
	if got := store.CountClaimedEmails(); got != competitors {
		t.Fatalf("claimed emails = %d; want %d", got, competitors)
	}

	updates := 0
	auditUser := uuid.Nil
	for _, id := range ids {
		rows, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: id, EventType: "audit.user_profile_updated"})
		if err != nil {
			t.Fatalf("audit list for %s: %v", id, err)
		}
		updates += len(rows)
		if len(rows) == 1 {
			auditUser = id
		}
	}
	if updates != 1 {
		t.Fatalf("profile-updated audit rows = %d; want exactly 1", updates)
	}
	if auditUser != ids[winner] {
		t.Fatalf("audit row user = %s; want winner %s", auditUser, ids[winner])
	}
}

func TestUserService_ConcurrentUpdateAndDeleteSerializable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	const rounds = 10
	updateFirst := 0
	for round := range rounds {
		svc, store := newMemstoreTestService(t)
		uid := seedUser(t, store, "alice@example.com")
		target := "next@example.com"

		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		var updateErr, deleteErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			ready.Done()
			<-start
			email := target
			_, updateErr = svc.UpdateProfile(ctx, uid, user.UpdateProfileRequest{Email: &email}, "127.0.0.1", "test-agent")
		}()
		go func() {
			defer wg.Done()
			ready.Done()
			<-start
			deleteErr = svc.DeleteAccount(ctx, uid, "127.0.0.1", "test-agent")
		}()
		ready.Wait()
		close(start)
		wg.Wait()

		if deleteErr != nil {
			t.Fatalf("round %d: DeleteAccount: %v", round, deleteErr)
		}
		if updateErr == nil {
			updateFirst++
		} else if !errors.Is(updateErr, autherr.ErrNotFound) {
			t.Fatalf("round %d: UpdateProfile: %v; want nil or ErrNotFound", round, updateErr)
		}

		if _, err := store.Users().GetByID(ctx, uid); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("round %d: user survived: %v", round, err)
		}
		for _, email := range []string{"alice@example.com", target} {
			if _, err := store.ClaimedEmails().Get(ctx, email); !errors.Is(err, autherr.ErrNotFound) {
				t.Fatalf("round %d: claim %q survived: %v", round, email, err)
			}
		}
		deleted, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: uid, EventType: "audit.user_deleted"})
		if err != nil {
			t.Fatalf("round %d: audit list: %v", round, err)
		}
		if len(deleted) != 1 {
			t.Fatalf("round %d: user_deleted audit rows = %d; want 1", round, len(deleted))
		}
	}
	t.Logf("update-first serializations: %d/%d", updateFirst, rounds)
}
