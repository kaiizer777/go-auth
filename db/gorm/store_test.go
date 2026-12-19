package gormstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	gormdriver "gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

func setupTestDB(t *testing.T) (*gormdriver.DB, db.Store) {
	t.Helper()
	dbName := fmt.Sprintf("file:mem_%s?mode=memory&cache=shared", uuid.New().String())
	database, err := gormdriver.Open(sqlite.Open(dbName), &gormdriver.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("failed to open sqlite database: %v", err)
	}

	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("failed to get sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)

	if err := AutoMigrate(database); err != nil {
		t.Fatalf("failed to auto-migrate models: %v", err)
	}

	store, err := New(database)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	return database, store
}

func TestStore_ConstructorsAndAccessors(t *testing.T) {
	if s, err := New(nil); s != nil || !errors.Is(err, autherr.ErrInvalidConfig) {
		t.Fatalf("expected New(nil) to return (nil, ErrInvalidConfig), got (%v, %v)", s, err)
	}

	database, store := setupTestDB(t)

	if store.Users() == nil {
		t.Fatal("Users() is nil")
	}
	if store.Sessions() == nil {
		t.Fatal("Sessions() is nil")
	}
	if store.VerificationTokens() == nil {
		t.Fatal("VerificationTokens() is nil")
	}
	if store.PasswordResetTokens() == nil {
		t.Fatal("PasswordResetTokens() is nil")
	}
	if store.OAuthAccounts() == nil {
		t.Fatal("OAuthAccounts() is nil")
	}
	if store.TOTP() == nil {
		t.Fatal("TOTP() is nil")
	}

	var s db.Store = store
	gs, ok := s.(*GormStore)
	if !ok || gs.DB() != database {
		t.Fatal("DB() did not return underlying database")
	}
}

func TestStore_PingAndClose(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

func TestStore_Transaction(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()

	// Commit path
	uid := uuid.New()
	err := store.Transaction(ctx, func(txStore db.Store) error {
		return txStore.Users().Create(ctx, &db.User{
			ID:    uid,
			Email: "tx_commit@example.com",
		})
	})
	if err != nil {
		t.Fatalf("Transaction commit failed: %v", err)
	}

	u, err := store.Users().GetByID(ctx, uid)
	if err != nil || u == nil {
		t.Fatalf("user not found after tx commit: %v", err)
	}

	// Rollback path
	rollbackUID := uuid.New()
	testErr := errors.New("simulated error")
	err = store.Transaction(ctx, func(txStore db.Store) error {
		_ = txStore.Users().Create(ctx, &db.User{
			ID:    rollbackUID,
			Email: "tx_rollback@example.com",
		})
		return testErr
	})
	if !errors.Is(err, testErr) {
		t.Fatalf("expected testErr, got: %v", err)
	}

	_, err = store.Users().GetByID(ctx, rollbackUID)
	if !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound after rollback, got %v", err)
	}
}

func TestUserStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := store.Users()

	// 1. Create with empty ID (generates UUID via BeforeCreate)
	u1 := &db.User{
		Email:             "user1@example.com",
		PasswordHash:      "hash1",
		CredentialVersion: 1,
		EmailVerified:     false,
	}
	if err := users.Create(ctx, u1); err != nil {
		t.Fatalf("Create user1 failed: %v", err)
	}
	if u1.ID == uuid.Nil {
		t.Fatal("expected UUID to be generated")
	}

	// 2. GetByID
	got, err := users.GetByID(ctx, u1.ID)
	if err != nil || got.Email != u1.Email {
		t.Fatalf("GetByID mismatch: %v, %v", got, err)
	}

	// 3. GetByID non-existent
	if _, err := users.GetByID(ctx, uuid.New()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for missing user, got %v", err)
	}

	// 4. GetByIDExclusive
	gotUp, err := users.GetByIDExclusive(ctx, u1.ID)
	if err != nil || gotUp.ID != u1.ID {
		t.Fatalf("GetByIDExclusive failed: %v", err)
	}

	// 5. GetByEmail (case-insensitive)
	gotEmail, err := users.GetByEmail(ctx, "USER1@EXAMPLE.COM")
	if err != nil || gotEmail.ID != u1.ID {
		t.Fatalf("GetByEmail case-insensitive failed: %v", err)
	}
	if _, err := users.GetByEmail(ctx, "missing@example.com"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for missing email, got %v", err)
	}

	// 6. Update
	u1.Email = "user1_updated@example.com"
	if err := users.Update(ctx, u1); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	gotUpdated, err := users.GetByID(ctx, u1.ID)
	if err != nil || gotUpdated.Email != "user1_updated@example.com" {
		t.Fatalf("Update not reflected: %v", gotUpdated)
	}
	// Update non-existent user must return ErrUserNotFound
	missingUser := &db.User{ID: uuid.New(), Email: "nonexistent@example.com"}
	if err := users.Update(ctx, missingUser); !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound updating non-existent user, got: %v", err)
	}
	// Verify no phantom row was created
	if _, err := users.GetByID(ctx, missingUser.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected non-existent user to not exist after update, got: %v", err)
	}
	// Update duplicate email must return ErrEmailAlreadyExists
	uDuplicate := &db.User{Email: "user_dup@example.com"}
	if err := users.Create(ctx, uDuplicate); err != nil {
		t.Fatalf("failed to create duplicate test user: %v", err)
	}
	uDuplicate.Email = "user1_updated@example.com"
	if err := users.Update(ctx, uDuplicate); !errors.Is(err, autherr.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists on email collision, got: %v", err)
	}

	// 7. UpdatePassword
	if err := users.UpdatePassword(ctx, u1.ID, "new_secret_hash"); err != nil {
		t.Fatalf("UpdatePassword failed: %v", err)
	}
	gotPass, err := users.GetByID(ctx, u1.ID)
	if err != nil || gotPass.PasswordHash != "new_secret_hash" {
		t.Fatalf("UpdatePassword not reflected: %v", gotPass)
	}

	// 8. IncrementCredentialVersion
	newVer, err := users.IncrementCredentialVersion(ctx, u1.ID)
	if err != nil || newVer != 2 {
		t.Fatalf("IncrementCredentialVersion: got ver=%d, err=%v, want ver=2", newVer, err)
	}
	// Non-existent user
	missingVer, err := users.IncrementCredentialVersion(ctx, uuid.New())
	if err != nil || missingVer != 0 {
		t.Fatalf("IncrementCredentialVersion missing user: got ver=%d, err=%v", missingVer, err)
	}

	// 9. SetEmailVerified
	if err := users.SetEmailVerified(ctx, u1.ID, true); err != nil {
		t.Fatalf("SetEmailVerified true failed: %v", err)
	}
	gotVerif, _ := users.GetByID(ctx, u1.ID)
	if !gotVerif.EmailVerified {
		t.Fatal("expected EmailVerified to be true")
	}

	if err := users.SetEmailVerified(ctx, u1.ID, false); err != nil {
		t.Fatalf("SetEmailVerified false failed: %v", err)
	}
	gotVerif2, _ := users.GetByID(ctx, u1.ID)
	if gotVerif2.EmailVerified {
		t.Fatal("expected EmailVerified to be false")
	}

	// 10. Delete
	if err := users.Delete(ctx, u1.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := users.GetByID(ctx, u1.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected user to be deleted, got %v", err)
	}
}

func TestUserStoreListPagination(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := store.Users()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const seeded = 105
	ids := make([]uuid.UUID, 0, seeded)
	for i := range seeded {
		u := &db.User{
			ID:        uuid.New(),
			Email:     fmt.Sprintf("page-%d@example.com", i),
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i) * time.Minute),
		}
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user %d: %v", i, err)
		}
		ids = append(ids, u.ID)
	}

	checkLimit := func(limit, want int) {
		t.Helper()
		got, err := users.List(ctx, limit, 0)
		if err != nil {
			t.Fatalf("list limit=%d: %v", limit, err)
		}
		if len(got) != want {
			t.Fatalf("limit=%d got %d rows, want %d", limit, len(got), want)
		}
	}
	checkLimit(0, db.DefaultPaginationLimit)
	checkLimit(-5, db.DefaultPaginationLimit)
	checkLimit(1, 1)
	checkLimit(db.MaxPaginationLimit, db.MaxPaginationLimit)
	checkLimit(db.MaxPaginationLimit+1, db.MaxPaginationLimit)
	checkLimit(1<<20, db.MaxPaginationLimit)

	gotDefault, err := users.List(ctx, 0, 0)
	if err != nil {
		t.Fatalf("list default: %v", err)
	}
	if !gotDefault[0].CreatedAt.After(gotDefault[1].CreatedAt) {
		t.Fatalf("expected descending created_at order")
	}

	negativeOffset, err := users.List(ctx, 10, -1)
	if err != nil {
		t.Fatalf("list negative offset: %v", err)
	}
	zeroOffset, err := users.List(ctx, 10, 0)
	if err != nil {
		t.Fatalf("list zero offset: %v", err)
	}
	if len(negativeOffset) != len(zeroOffset) {
		t.Fatalf("negative offset got %d rows, want %d", len(negativeOffset), len(zeroOffset))
	}
	for i := range zeroOffset {
		if negativeOffset[i].ID != zeroOffset[i].ID {
			t.Fatalf("negative offset row %d = %s, want %s", i, negativeOffset[i].ID, zeroOffset[i].ID)
		}
	}

	pastEnd, err := users.List(ctx, 10, seeded+50)
	if err != nil {
		t.Fatalf("list past end: %v", err)
	}
	if pastEnd == nil || len(pastEnd) != 0 {
		t.Fatalf("want empty non-nil page past end, got %v", pastEnd)
	}

	var union []uuid.UUID
	for offset := 0; offset < seeded; offset += 40 {
		page, err := users.List(ctx, 40, offset)
		if err != nil {
			t.Fatalf("list page offset %d: %v", offset, err)
		}
		for _, u := range page {
			union = append(union, u.ID)
		}
	}
	if len(union) != seeded {
		t.Fatalf("page union got %d rows, want %d", len(union), seeded)
	}
	for i := range union {
		if want := ids[seeded-1-i]; union[i] != want {
			t.Fatalf("page union row %d = %s, want %s", i, union[i], want)
		}
	}

	// Same-instant rows tie-break by id descending.
	tieTime := base.Add(1000 * time.Minute)
	low := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	high := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	for _, id := range []uuid.UUID{low, high} {
		u := &db.User{ID: id, Email: id.String() + "@example.com", CreatedAt: tieTime, UpdatedAt: tieTime}
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create tie user %s: %v", id, err)
		}
	}
	tied, err := users.List(ctx, 2, 0)
	if err != nil {
		t.Fatalf("list tie-break: %v", err)
	}
	if len(tied) != 2 || tied[0].ID != high || tied[1].ID != low {
		t.Fatalf("want id-descending tie-break, got %v", tied)
	}

	_, emptyStore := setupTestDB(t)
	empty, err := emptyStore.Users().List(ctx, 10, 0)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty store list = %v, %v; want empty non-nil", empty, err)
	}
}

func TestUserStore_Update_ZeroValuesAndErrors(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := store.Users()

	// 1. Create a user with EmailVerified true
	u := &db.User{
		Email:         "verified_user@example.com",
		PasswordHash:  "initial_hash",
		EmailVerified: true,
	}
	if err := users.Create(ctx, u); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// 2. Update EmailVerified to false (zero value)
	u.EmailVerified = false
	if err := users.Update(ctx, u); err != nil {
		t.Fatalf("Update with zero-value EmailVerified failed: %v", err)
	}
	fetched, err := users.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if fetched.EmailVerified != false {
		t.Fatal("expected EmailVerified false to persist across Update")
	}

	// 3. Update non-existent user returns ErrUserNotFound and ErrRecordNotFound
	missing := &db.User{ID: uuid.New(), Email: "ghost@example.com"}
	err = users.Update(ctx, missing)
	if !errors.Is(err, autherr.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for missing user update, got: %v", err)
	}
	if !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for missing user update, got: %v", err)
	}

	// 4. Duplicate email returns ErrEmailAlreadyExists
	other := &db.User{Email: "other@example.com"}
	if err := users.Create(ctx, other); err != nil {
		t.Fatalf("Create other user failed: %v", err)
	}
	other.Email = "verified_user@example.com"
	if err := users.Update(ctx, other); !errors.Is(err, autherr.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists on duplicate email, got: %v", err)
	}
}

func TestUserStore_IncrementCredentialVersion_Concurrent(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := store.Users()

	u := &db.User{Email: "concurrent_cred@example.com", CredentialVersion: 1}
	if err := users.Create(ctx, u); err != nil {
		t.Fatalf("Create user failed: %v", err)
	}

	const goroutines = 10
	var wg sync.WaitGroup
	wg.Add(goroutines)
	versions := make(chan uint32, goroutines)
	errCh := make(chan error, goroutines)

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			ver, err := users.IncrementCredentialVersion(ctx, u.ID)
			if err != nil {
				errCh <- err
				return
			}
			versions <- ver
		}()
	}

	wg.Wait()
	close(versions)
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent IncrementCredentialVersion failed: %v", err)
	}

	seen := make(map[uint32]bool)
	for ver := range versions {
		if seen[ver] {
			t.Fatalf("duplicate credential version observed: %d", ver)
		}
		seen[ver] = true
	}

	if len(seen) != goroutines {
		t.Fatalf("expected %d distinct versions, got %d", goroutines, len(seen))
	}

	for v := uint32(2); v <= uint32(1+goroutines); v++ {
		if !seen[v] {
			t.Errorf("missing expected version %d in sequential progression", v)
		}
	}

	finalUser, err := users.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if uint32(finalUser.CredentialVersion) != uint32(1+goroutines) {
		t.Fatalf("final CredentialVersion = %d, want %d", finalUser.CredentialVersion, 1+goroutines)
	}
}

func TestUserStore_IncrementCredentialVersion_OutOfRange(t *testing.T) {
	gdb, store := setupTestDB(t)
	ctx := context.Background()
	users := store.Users()

	tests := []struct {
		name    string
		version int64
	}{
		{name: "negative", version: -1},
		{name: "max_int32", version: math.MaxInt32},
		{name: "max_uint32", version: math.MaxUint32},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := &db.User{Email: fmt.Sprintf("%s@example.com", tc.name), CredentialVersion: 1}
			if err := users.Create(ctx, u); err != nil {
				t.Fatalf("Create user failed: %v", err)
			}
			if err := gdb.Model(&db.User{}).Where("id = ?", u.ID).Update("credential_version", tc.version).Error; err != nil {
				t.Fatalf("seed credential_version failed: %v", err)
			}
			ver, err := users.IncrementCredentialVersion(ctx, u.ID)
			var appErr *autherr.Error
			if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
				t.Fatalf("IncrementCredentialVersion(%d): got ver=%d, err=%v; want CodeDatabaseError", tc.version, ver, err)
			}
		})
	}
}

func TestSessionStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	sessions := store.Sessions()

	userID := uuid.New()
	now := time.Now().UTC().Truncate(time.Millisecond)

	s1 := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_1",
		SessionType:       db.SessionTypeBearer,
		IPAddress:         "127.0.0.1",
		UserAgent:         "test-agent",
		CredentialVersion: 1,
		LastActiveAt:      now,
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:         now,
	}

	// 1. Create
	if err := sessions.Create(ctx, s1); err != nil {
		t.Fatalf("Create session failed: %v", err)
	}
	if s1.ID == uuid.Nil {
		t.Fatal("expected session ID to be set")
	}

	// 2. GetByID
	got, err := sessions.GetByID(ctx, s1.ID)
	if err != nil || got.IDHash != s1.IDHash {
		t.Fatalf("GetByID mismatch: %v, %v", got, err)
	}
	if _, err := sessions.GetByID(ctx, uuid.New()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for missing session ID, got %v", err)
	}

	// 3. GetByIDHash
	gotHash, err := sessions.GetByIDHash(ctx, "id_hash_1")
	if err != nil || gotHash.ID != s1.ID {
		t.Fatalf("GetByIDHash mismatch: %v, %v", gotHash, err)
	}
	if _, err := sessions.GetByIDHash(ctx, "missing_hash"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for missing session id_hash, got %v", err)
	}

	// 4. ListByUserID
	s2 := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_2",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      now.Add(1 * time.Hour),
		AbsoluteExpiresAt: now.Add(48 * time.Hour),
		CreatedAt:         now,
	}
	if err := sessions.Create(ctx, s2); err != nil {
		t.Fatalf("Create s2 failed: %v", err)
	}

	list, err := sessions.ListByUserID(ctx, userID)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListByUserID got %d items, err=%v", len(list), err)
	}
	if list[0].ID != s2.ID {
		t.Fatalf("expected s2 first due to order by last_active_at DESC, got %v", list[0].ID)
	}

	// 5. UpdateLastActive
	newActive := now.Add(2 * time.Hour)
	if err := sessions.UpdateLastActive(ctx, s1.ID, newActive); err != nil {
		t.Fatalf("UpdateLastActive failed: %v", err)
	}
	gotActive, _ := sessions.GetByID(ctx, s1.ID)
	if !gotActive.LastActiveAt.Equal(newActive) {
		t.Fatalf("UpdateLastActive not reflected: got %v, want %v", gotActive.LastActiveAt, newActive)
	}

	// 6. DeleteByIDHash
	affected, err := sessions.DeleteByIDHash(ctx, "id_hash_2")
	if err != nil || affected != 1 {
		t.Fatalf("DeleteByIDHash: affected=%d, err=%v", affected, err)
	}

	// 7. DeleteIfStale
	s3 := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_3",
		LastActiveAt:      now.Add(-10 * time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
	}
	_ = sessions.Create(ctx, s3)
	delStale, err := sessions.DeleteIfStale(ctx, s3.ID, now)
	if err != nil || delStale != 1 {
		t.Fatalf("DeleteIfStale: got %d, err=%v", delStale, err)
	}

	// 8. DeleteIfStaleByIDHash
	s4 := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_4",
		LastActiveAt:      now.Add(-10 * time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
	}
	_ = sessions.Create(ctx, s4)
	delStaleHash, err := sessions.DeleteIfStaleByIDHash(ctx, "id_hash_4", now)
	if err != nil || delStaleHash != 1 {
		t.Fatalf("DeleteIfStaleByIDHash: got %d, err=%v", delStaleHash, err)
	}

	// 9. DeleteExpired
	sExpired := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_expired",
		LastActiveAt:      now.Add(-2 * time.Hour),
		AbsoluteExpiresAt: now.Add(-1 * time.Hour),
	}
	_ = sessions.Create(ctx, sExpired)
	delExp, err := sessions.DeleteExpired(ctx, now, now.Add(-3*time.Hour))
	if err != nil || delExp < 1 {
		t.Fatalf("DeleteExpired: got %d, err=%v", delExp, err)
	}

	// 10. DeleteExpiredByUserID
	sExpiredUser := &db.Session{
		UserID:            userID,
		IDHash:            "id_hash_exp_user",
		LastActiveAt:      now.Add(-2 * time.Hour),
		AbsoluteExpiresAt: now.Add(-1 * time.Hour),
	}
	_ = sessions.Create(ctx, sExpiredUser)
	expDel, err := sessions.DeleteExpiredByUserID(ctx, userID, now, now.Add(-3*time.Hour))
	if err != nil || expDel != 1 {
		t.Fatalf("DeleteExpiredByUserID: count=%d, err=%v", expDel, err)
	}
	expDel, err = sessions.DeleteExpiredByUserID(ctx, userID, now, now.Add(-3*time.Hour))
	if err != nil || expDel != 0 {
		t.Fatalf("DeleteExpiredByUserID no match: count=%d, err=%v", expDel, err)
	}

	// 11. Delete
	delCount, err := sessions.Delete(ctx, s1.ID)
	if err != nil || delCount != 1 {
		t.Fatalf("Delete session: count=%d, err=%v", delCount, err)
	}
	delCount, err = sessions.Delete(ctx, s1.ID)
	if err != nil || delCount != 0 {
		t.Fatalf("Delete missing session: count=%d, err=%v", delCount, err)
	}

	// 12. DeleteByUserID
	s5 := &db.Session{UserID: userID, IDHash: "id_hash_5"}
	_ = sessions.Create(ctx, s5)
	userDel, err := sessions.DeleteByUserID(ctx, userID)
	if err != nil || userDel != 1 {
		t.Fatalf("DeleteByUserID: count=%d, err=%v", userDel, err)
	}
	userDel, err = sessions.DeleteByUserID(ctx, userID)
	if err != nil || userDel != 0 {
		t.Fatalf("DeleteByUserID no match: count=%d, err=%v", userDel, err)
	}
	rem, _ := sessions.ListByUserID(ctx, userID)
	if len(rem) != 0 {
		t.Fatalf("expected 0 sessions after DeleteByUserID, got %d", len(rem))
	}
}

func TestVerificationTokenStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	tokens := store.VerificationTokens()

	userID := uuid.New()
	tokenHash := []byte("vtok_secret_hash_12345")
	expiresAt := time.Now().UTC().Add(time.Hour)

	tok := &db.VerificationToken{
		TokenHash: tokenHash,
		UserID:    userID,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}

	// 1. Create
	if err := tokens.Create(ctx, tok); err != nil {
		t.Fatalf("Create token failed: %v", err)
	}

	// 2. GetByTokenHash
	got, err := tokens.GetByTokenHash(ctx, tokenHash)
	if err != nil || got.UserID != userID {
		t.Fatalf("GetByTokenHash mismatch: %v, %v", got, err)
	}
	if _, err := tokens.GetByTokenHash(ctx, []byte("missing")); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound, got %v", err)
	}

	// 3. Delete
	count, err := tokens.Delete(ctx, tokenHash)
	if err != nil || count != 1 {
		t.Fatalf("Delete token failed: count=%d, err=%v", count, err)
	}
	count2, err := tokens.Delete(ctx, tokenHash)
	if err != nil || count2 != 0 {
		t.Fatalf("Delete token second time failed: count=%d, err=%v", count2, err)
	}
	if _, err := tokens.GetByTokenHash(ctx, tokenHash); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected deleted token, got %v", err)
	}

	// 4. DeleteByUserID
	tok2 := &db.VerificationToken{
		TokenHash: []byte("vtok_2"),
		UserID:    userID,
		ExpiresAt: expiresAt,
	}
	_ = tokens.Create(ctx, tok2)
	tokDel, err := tokens.DeleteByUserID(ctx, userID)
	if err != nil || tokDel != 1 {
		t.Fatalf("DeleteByUserID token: count=%d, err=%v", tokDel, err)
	}
	tokDel, err = tokens.DeleteByUserID(ctx, userID)
	if err != nil || tokDel != 0 {
		t.Fatalf("DeleteByUserID token no match: count=%d, err=%v", tokDel, err)
	}
	if _, err := tokens.GetByTokenHash(ctx, []byte("vtok_2")); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected token to be deleted by user ID, got %v", err)
	}
}

func TestPasswordResetTokenStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	resets := store.PasswordResetTokens()

	userID := uuid.New()
	tokenHash := []byte("reset_token_hash_98765")
	now := time.Now().UTC()

	tok := &db.PasswordResetToken{
		TokenHash: tokenHash,
		UserID:    userID,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}

	// 1. Create
	if err := resets.Create(ctx, tok); err != nil {
		t.Fatalf("Create reset token failed: %v", err)
	}

	// 2. GetByTokenHash
	got, err := resets.GetByTokenHash(ctx, tokenHash)
	if err != nil || got.UserID != userID {
		t.Fatalf("GetByTokenHash mismatch: %v, %v", got, err)
	}
	if _, err := resets.GetByTokenHash(ctx, []byte("missing")); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound, got %v", err)
	}

	// 3. ConsumeToken - valid
	consumed, err := resets.ConsumeToken(ctx, tokenHash, now)
	if err != nil || !consumed {
		t.Fatalf("ConsumeToken valid: got %v, err=%v", consumed, err)
	}

	// Second consume should return false (already deleted)
	consumedAgain, err := resets.ConsumeToken(ctx, tokenHash, now)
	if err != nil || consumedAgain {
		t.Fatalf("ConsumeToken replay: got %v, err=%v", consumedAgain, err)
	}

	// Consume expired token returns false
	expiredHash := []byte("expired_token_hash")
	_ = resets.Create(ctx, &db.PasswordResetToken{
		TokenHash: expiredHash,
		UserID:    userID,
		ExpiresAt: now.Add(-10 * time.Minute),
	})
	consumedExpired, err := resets.ConsumeToken(ctx, expiredHash, now)
	if err != nil || consumedExpired {
		t.Fatalf("ConsumeToken expired: got %v, err=%v", consumedExpired, err)
	}

	// 4. Delete
	tokDelete := &db.PasswordResetToken{
		TokenHash: []byte("tok_to_delete"),
		UserID:    userID,
		ExpiresAt: now.Add(time.Hour),
	}
	_ = resets.Create(ctx, tokDelete)
	delCount, err := resets.Delete(ctx, []byte("tok_to_delete"))
	if err != nil || delCount != 1 {
		t.Fatalf("Delete failed: count=%d, err=%v", delCount, err)
	}

	// 5. DeleteByUserID
	tokUser := &db.PasswordResetToken{
		TokenHash: []byte("tok_by_user"),
		UserID:    userID,
		ExpiresAt: now.Add(time.Hour),
	}
	_ = resets.Create(ctx, tokUser)
	// two rows still belong to userID: tokUser plus the expired token
	// that ConsumeToken refused to delete.
	resetDel, err := resets.DeleteByUserID(ctx, userID)
	if err != nil || resetDel != 2 {
		t.Fatalf("DeleteByUserID reset: count=%d, err=%v", resetDel, err)
	}
	resetDel, err = resets.DeleteByUserID(ctx, userID)
	if err != nil || resetDel != 0 {
		t.Fatalf("DeleteByUserID reset no match: count=%d, err=%v", resetDel, err)
	}
}

func TestOAuthAccountStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	oauth := store.OAuthAccounts()

	userID := uuid.New()
	acc := &db.OAuthAccount{
		UserID:         userID,
		ProviderID:     "github",
		ProviderUserID: "gh_user_42",
		Email:          "oauth@example.com",
	}

	// 1. Create
	if err := oauth.Create(ctx, acc); err != nil {
		t.Fatalf("Create oauth account failed: %v", err)
	}
	if acc.ID == uuid.Nil {
		t.Fatal("expected UUID to be assigned")
	}

	// 2. GetByProvider
	got, err := oauth.GetByProvider(ctx, "github", "", "gh_user_42")
	if err != nil || got.ID != acc.ID {
		t.Fatalf("GetByProvider mismatch: %v, %v", got, err)
	}
	if _, err := oauth.GetByProvider(ctx, "github", "", "missing"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound, got %v", err)
	}
	// A tenant-qualified probe must not resolve a link stored without a tenant.
	if _, err := oauth.GetByProvider(ctx, "github", "tenant-a", "gh_user_42"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for a tenant-qualified probe, got %v", err)
	}

	// 3. GetByUserID
	list, err := oauth.GetByUserID(ctx, userID)
	if err != nil || len(list) != 1 {
		t.Fatalf("GetByUserID got %d items, err=%v", len(list), err)
	}

	// 4. UpdateProviderUserID
	if err := oauth.UpdateProviderUserID(ctx, acc.ID, "gh_456_updated"); err != nil {
		t.Fatalf("UpdateProviderUserID failed: %v", err)
	}
	gotUpdated, err := oauth.GetByProvider(ctx, "github", "", "gh_456_updated")
	if err != nil || gotUpdated == nil || gotUpdated.ProviderUserID != "gh_456_updated" || gotUpdated.ID != acc.ID {
		t.Fatalf("expected updated provider_user_id, got %v, err=%v", gotUpdated, err)
	}
	if _, err := oauth.GetByProvider(ctx, "github", "", "gh_user_42"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected old provider_user_id to not exist, got err=%v", err)
	}
	if err := oauth.UpdateProviderUserID(ctx, uuid.New(), "non_existent"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected autherr.ErrNotFound for non-existent link, got %v", err)
	}

	// 5. Delete
	if err := oauth.Delete(ctx, acc.ID); err != nil {
		t.Fatalf("Delete oauth account failed: %v", err)
	}

	// 6. DeleteByUserID
	acc2 := &db.OAuthAccount{
		UserID:         userID,
		ProviderID:     "google",
		ProviderUserID: "goog_99",
		Email:          "goog@example.com",
	}
	_ = oauth.Create(ctx, acc2)
	if err := oauth.DeleteByUserID(ctx, userID); err != nil {
		t.Fatalf("DeleteByUserID failed: %v", err)
	}
	listAfter, _ := oauth.GetByUserID(ctx, userID)
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 accounts after DeleteByUserID, got %d", len(listAfter))
	}

	// 7. SaveOAuthTokens / SaveOAuthTokensCAS
	acc3 := &db.OAuthAccount{
		UserID:         userID,
		ProviderID:     "gitlab",
		ProviderUserID: "gl_7",
		Email:          "gl@example.com",
	}
	if err := oauth.Create(ctx, acc3); err != nil {
		t.Fatalf("Create oauth account for token writes failed: %v", err)
	}
	reload := func() *db.OAuthAccount {
		t.Helper()
		got, err := oauth.GetByProvider(ctx, "gitlab", "", "gl_7")
		if err != nil {
			t.Fatalf("reload oauth account failed: %v", err)
		}
		return got
	}
	assertTokens := func(acc *db.OAuthAccount, access, refresh, fingerprint, scope string) {
		t.Helper()
		if acc.AccessTokenCiphertext != access ||
			acc.RefreshTokenCiphertext != refresh ||
			acc.RefreshTokenFingerprint != fingerprint ||
			acc.TokenScope != scope {
			t.Fatalf("token fields = %+v; want access %q refresh %q fingerprint %q scope %q",
				acc, access, refresh, fingerprint, scope)
		}
	}

	// A nil expiry must stay nil, both after a write and after clearing.
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("a", 64),
		TokenScope:              "read:user offline_access",
	}); err != nil {
		t.Fatalf("SaveOAuthTokens without expiry failed: %v", err)
	}
	stored := reload()
	assertTokens(stored, "sealed-access", "sealed-refresh", strings.Repeat("a", 64), "read:user offline_access")
	if stored.TokenExpiresAt != nil {
		t.Fatalf("nil expiry stored as %v; want nil", stored.TokenExpiresAt)
	}

	// An all-empty record clears every token column.
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{}); err != nil {
		t.Fatalf("SaveOAuthTokens clear failed: %v", err)
	}
	cleared := reload()
	assertTokens(cleared, "", "", "", "")
	if cleared.TokenExpiresAt != nil {
		t.Fatalf("cleared expiry = %v; want nil", cleared.TokenExpiresAt)
	}

	// An expiry round-trips, and an identical re-save stays a success.
	expiresAt := time.Now().UTC().Truncate(time.Millisecond)
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("b", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	}); err != nil {
		t.Fatalf("SaveOAuthTokens with expiry failed: %v", err)
	}
	stored = reload()
	assertTokens(stored, "sealed-access", "sealed-refresh", strings.Repeat("b", 64), "offline_access")
	if stored.TokenExpiresAt == nil || !stored.TokenExpiresAt.Equal(expiresAt) {
		t.Fatalf("expiry roundtrip = %v; want %v", stored.TokenExpiresAt, expiresAt)
	}
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("b", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	}); err != nil {
		t.Fatalf("identical re-save failed: %v", err)
	}

	// Re-seed a fingerprint so the CAS cases have a current value to compare.
	winner := strings.Repeat("c", 64)
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("b", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	}); err != nil {
		t.Fatalf("re-seed tokens failed: %v", err)
	}

	// An empty expectation never matches, even though the column is non-empty.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, acc3.ID, "", db.OAuthTokenRecord{
		RefreshTokenCiphertext:  "attacker-refresh",
		RefreshTokenFingerprint: winner,
	}); err != nil || won {
		t.Fatalf("empty expectation CAS = (%v, %v); want (false, nil)", won, err)
	}
	assertTokens(reload(), "sealed-access", "sealed-refresh", strings.Repeat("b", 64), "offline_access")

	// A stale expectation is a miss, not an error, and must not mutate the row.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, acc3.ID, strings.Repeat("a", 64), db.OAuthTokenRecord{
		RefreshTokenCiphertext:  "stale-refresh",
		RefreshTokenFingerprint: winner,
	}); err != nil || won {
		t.Fatalf("stale expectation CAS = (%v, %v); want (false, nil)", won, err)
	}
	assertTokens(reload(), "sealed-access", "sealed-refresh", strings.Repeat("b", 64), "offline_access")

	// A matching expectation wins and overwrites all five fields.
	newExpiry := expiresAt.Add(time.Hour)
	if won, err := oauth.SaveOAuthTokensCAS(ctx, acc3.ID, strings.Repeat("b", 64), db.OAuthTokenRecord{
		AccessTokenCiphertext:   "rotated-access",
		RefreshTokenCiphertext:  "rotated-refresh",
		RefreshTokenFingerprint: winner,
		TokenScope:              "offline_access",
		TokenExpiresAt:          &newExpiry,
	}); err != nil || !won {
		t.Fatalf("matching expectation CAS = (%v, %v); want (true, nil)", won, err)
	}
	rotated := reload()
	assertTokens(rotated, "rotated-access", "rotated-refresh", winner, "offline_access")
	if rotated.TokenExpiresAt == nil || !rotated.TokenExpiresAt.Equal(newExpiry) {
		t.Fatalf("rotated expiry = %v; want %v", rotated.TokenExpiresAt, newExpiry)
	}

	// The losing fingerprint is now stale: replaying it must miss.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, acc3.ID, strings.Repeat("b", 64), db.OAuthTokenRecord{
		RefreshTokenFingerprint: "loser",
	}); err != nil || won {
		t.Fatalf("replayed expectation CAS = (%v, %v); want (false, nil)", won, err)
	}
	assertTokens(reload(), "rotated-access", "rotated-refresh", winner, "offline_access")

	// After a clear, an empty expectation still cannot match the empty column.
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{}); err != nil {
		t.Fatalf("clear before empty-expectation CAS failed: %v", err)
	}
	if won, err := oauth.SaveOAuthTokensCAS(ctx, acc3.ID, "", db.OAuthTokenRecord{
		AccessTokenCiphertext: "unproven",
	}); err != nil || won {
		t.Fatalf("empty expectation against empty column CAS = (%v, %v); want (false, nil)", won, err)
	}
	assertTokens(reload(), "", "", "", "")

	// CAS against a missing account is a miss, not an error.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, uuid.New(), winner, db.OAuthTokenRecord{
		AccessTokenCiphertext: "ghost",
	}); err != nil || won {
		t.Fatalf("missing-account CAS = (%v, %v); want (false, nil)", won, err)
	}

	// The first-grant write wins only while no refresh token is stored.
	if err := oauth.SaveOAuthTokens(ctx, acc3.ID, db.OAuthTokenRecord{}); err != nil {
		t.Fatalf("clear before IfUnset failed: %v", err)
	}
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "first-access",
		RefreshTokenCiphertext:  "first-refresh",
		RefreshTokenFingerprint: strings.Repeat("d", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &newExpiry,
	}); err != nil || !won {
		t.Fatalf("IfUnset on a tokenless row = (%v, %v); want (true, nil)", won, err)
	}
	assertTokens(reload(), "first-access", "first-refresh", strings.Repeat("d", 64), "offline_access")

	// A stored grant keeps its place: the guarded write loses and mutates nothing.
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "late-access",
		RefreshTokenCiphertext:  "late-refresh",
		RefreshTokenFingerprint: strings.Repeat("e", 64),
	}); err != nil || won {
		t.Fatalf("IfUnset over a stored grant = (%v, %v); want (false, nil)", won, err)
	}
	assertTokens(reload(), "first-access", "first-refresh", strings.Repeat("d", 64), "offline_access")

	// IfUnset against a missing account is a miss, not an error.
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, uuid.New(), db.OAuthTokenRecord{
		AccessTokenCiphertext: "ghost",
	}); err != nil || won {
		t.Fatalf("missing-account IfUnset = (%v, %v); want (false, nil)", won, err)
	}

	// The access-only write leaves the refresh columns exactly as stored.
	accessExpiry := newExpiry.Add(time.Hour)
	if err := oauth.SaveOAuthAccess(ctx, acc3.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext: "access-only",
		TokenScope:            "read:user",
		TokenExpiresAt:        &accessExpiry,
	}); err != nil {
		t.Fatalf("SaveOAuthAccess failed: %v", err)
	}
	accessOnly := reload()
	assertTokens(accessOnly, "access-only", "first-refresh", strings.Repeat("d", 64), "read:user")
	if accessOnly.TokenExpiresAt == nil || !accessOnly.TokenExpiresAt.Equal(accessExpiry) {
		t.Fatalf("access-only expiry = %v; want %v", accessOnly.TokenExpiresAt, accessExpiry)
	}
	// A nil expiry on the access-only path clears the expiry, not the refresh.
	if err := oauth.SaveOAuthAccess(ctx, acc3.ID, db.OAuthTokenRecord{AccessTokenCiphertext: "access-only"}); err != nil {
		t.Fatalf("SaveOAuthAccess without expiry failed: %v", err)
	}
	accessOnly = reload()
	assertTokens(accessOnly, "access-only", "first-refresh", strings.Repeat("d", 64), "")
	if accessOnly.TokenExpiresAt != nil {
		t.Fatalf("access-only nil expiry stored as %v; want nil", accessOnly.TokenExpiresAt)
	}
	// The access-only path reports the backend not-found error.
	if err := oauth.SaveOAuthAccess(ctx, uuid.New(), db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("missing-account SaveOAuthAccess = %v; want ErrRecordNotFound", err)
	}

	// The unconditional path reports the backend not-found error.
	if err := oauth.SaveOAuthTokens(ctx, uuid.New(), db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("missing-account SaveOAuthTokens = %v; want ErrRecordNotFound", err)
	}
}

// TestOAuthAccountStore_TenantScopedKey pins #72 at the storage boundary: one
// pairwise subject in two tenants is two identities, and a lookup only resolves
// the tenant it names.
// TestOAuthTokenUpdates_NilExpiryVsZero pins the write payload: a nil expiry is
// written as SQL NULL, while a supplied zero time must not be coerced to NULL.
func TestOAuthTokenUpdates_NilExpiryVsZero(t *testing.T) {
	updates := oauthTokenUpdates(db.OAuthTokenRecord{})
	if got, ok := updates["token_expires_at"]; !ok || got != (*time.Time)(nil) {
		t.Fatalf("nil expiry payload = %v (present=%v); want a nil *time.Time", got, ok)
	}
	if _, ok := updates["updated_at"].(time.Time); !ok {
		t.Fatalf("updated_at payload = %T; want time.Time", updates["updated_at"])
	}

	zero := time.Time{}
	got, ok := oauthTokenUpdates(db.OAuthTokenRecord{TokenExpiresAt: &zero})["token_expires_at"].(*time.Time)
	if !ok || got == nil || !got.IsZero() {
		t.Fatalf("zero expiry payload = %v; want a non-nil zero *time.Time", got)
	}
}

// TestOAuthAccountStore_PartialColumnWrites pins the guarded writes that own a
// single column group: each guard compares the field it writes, and the columns
// another writer owns are never touched on a win or a miss.
func TestOAuthAccountStore_PartialColumnWrites(t *testing.T) {
	ctx := context.Background()
	_, store := setupTestDB(t)
	oauth := store.OAuthAccounts()
	userID := uuid.New()
	expiresAt := time.Now().UTC().Truncate(time.Millisecond)

	accessOnly := db.OAuthTokenRecord{
		AccessTokenCiphertext: "winner-access",
		TokenScope:            "read:user",
		TokenExpiresAt:        &expiresAt,
	}
	full := db.OAuthTokenRecord{
		AccessTokenCiphertext:   "stored-access",
		RefreshTokenCiphertext:  "stored-refresh",
		RefreshTokenFingerprint: strings.Repeat("a", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	}

	// newLink seeds one account and returns it with the row reloaded.
	reload := func(t *testing.T, sub string) *db.OAuthAccount {
		t.Helper()
		got, err := oauth.GetByProvider(ctx, "github", "", sub)
		if err != nil {
			t.Fatalf("reload link %s: %v", sub, err)
		}
		return got
	}
	newLink := func(t *testing.T, sub string, rec db.OAuthTokenRecord) *db.OAuthAccount {
		t.Helper()
		acc := &db.OAuthAccount{
			UserID:         userID,
			ProviderID:     "github",
			ProviderUserID: sub,
			Email:          sub + "@example.com",
		}
		if err := oauth.Create(ctx, acc); err != nil {
			t.Fatalf("create link %s: %v", sub, err)
		}
		if rec != (db.OAuthTokenRecord{}) {
			if err := oauth.SaveOAuthTokens(ctx, acc.ID, rec); err != nil {
				t.Fatalf("seed tokens for %s: %v", sub, err)
			}
		}
		return reload(t, sub)
	}

	t.Run("refresh clear is guarded on the fingerprint", func(t *testing.T) {
		acc := newLink(t, "clear", full)

		if won, err := oauth.ClearOAuthRefresh(ctx, acc.ID, ""); err != nil || won {
			t.Fatalf("empty expectation clear = (%v, %v); want (false, nil)", won, err)
		}
		if won, err := oauth.ClearOAuthRefresh(ctx, acc.ID, strings.Repeat("b", 64)); err != nil || won {
			t.Fatalf("stale expectation clear = (%v, %v); want (false, nil)", won, err)
		}
		unchanged := reload(t, "clear")
		if unchanged.AccessTokenCiphertext != "stored-access" || unchanged.RefreshTokenCiphertext != "stored-refresh" {
			t.Fatalf("a missed clear mutated the row: %+v", unchanged)
		}

		if won, err := oauth.ClearOAuthRefresh(ctx, acc.ID, strings.Repeat("a", 64)); err != nil || !won {
			t.Fatalf("matching clear = (%v, %v); want (true, nil)", won, err)
		}
		cleared := reload(t, "clear")
		if cleared.RefreshTokenCiphertext != "" || cleared.RefreshTokenFingerprint != "" {
			t.Fatalf("refresh columns = (%q, %q); want cleared", cleared.RefreshTokenCiphertext, cleared.RefreshTokenFingerprint)
		}
		if cleared.AccessTokenCiphertext != "stored-access" || cleared.TokenScope != "offline_access" ||
			cleared.TokenExpiresAt == nil || !cleared.TokenExpiresAt.Equal(expiresAt) {
			t.Fatalf("access columns = %+v; want them untouched", cleared)
		}

		if won, err := oauth.ClearOAuthRefresh(ctx, uuid.New(), strings.Repeat("a", 64)); err != nil || won {
			t.Fatalf("missing-account clear = (%v, %v); want (false, nil)", won, err)
		}
	})

	t.Run("refresh-if-unset keeps a concurrent access-only winner", func(t *testing.T) {
		acc := newLink(t, "recover-access-only", accessOnly)
		rotated := db.OAuthTokenRecord{
			AccessTokenCiphertext:   "rotated-access",
			RefreshTokenCiphertext:  "rotated-refresh",
			RefreshTokenFingerprint: strings.Repeat("c", 64),
			TokenScope:              "offline_access",
			TokenExpiresAt:          &expiresAt,
		}

		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, acc.ID, rotated); err != nil || !won {
			t.Fatalf("refresh-if-unset over an access-only row = (%v, %v); want (true, nil)", won, err)
		}
		stored := reload(t, "recover-access-only")
		if stored.RefreshTokenCiphertext != "rotated-refresh" || stored.RefreshTokenFingerprint != strings.Repeat("c", 64) {
			t.Fatalf("refresh columns = (%q, %q); want the rotated pair",
				stored.RefreshTokenCiphertext, stored.RefreshTokenFingerprint)
		}
		if stored.AccessTokenCiphertext != "winner-access" || stored.TokenScope != "read:user" {
			t.Fatalf("access columns = (%+v); want the winner's untouched", stored)
		}
	})

	t.Run("refresh-if-unset fills a tokenless row", func(t *testing.T) {
		acc := newLink(t, "recover-empty", db.OAuthTokenRecord{})
		rotated := db.OAuthTokenRecord{
			AccessTokenCiphertext:   "rotated-access",
			RefreshTokenCiphertext:  "rotated-refresh",
			RefreshTokenFingerprint: strings.Repeat("d", 64),
			TokenScope:              "offline_access",
			TokenExpiresAt:          &expiresAt,
		}

		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, acc.ID, rotated); err != nil || !won {
			t.Fatalf("refresh-if-unset over a tokenless row = (%v, %v); want (true, nil)", won, err)
		}
		stored := reload(t, "recover-empty")
		if stored.AccessTokenCiphertext != "rotated-access" || stored.RefreshTokenCiphertext != "rotated-refresh" ||
			stored.RefreshTokenFingerprint != strings.Repeat("d", 64) {
			t.Fatalf("token columns = %+v; want the whole rotated pair", stored)
		}
		if stored.TokenScope != "offline_access" || stored.TokenExpiresAt == nil || !stored.TokenExpiresAt.Equal(expiresAt) {
			t.Fatalf("access metadata = %+v; want the record's", stored)
		}
	})

	t.Run("refresh-if-unset loses to a stored refresh grant", func(t *testing.T) {
		acc := newLink(t, "recover-late", full)

		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, acc.ID, db.OAuthTokenRecord{
			RefreshTokenCiphertext:  "late-refresh",
			RefreshTokenFingerprint: strings.Repeat("e", 64),
			AccessTokenCiphertext:   "late-access",
		}); err != nil || won {
			t.Fatalf("refresh-if-unset over a stored grant = (%v, %v); want (false, nil)", won, err)
		}
		stored := reload(t, "recover-late")
		if stored.AccessTokenCiphertext != "stored-access" || stored.RefreshTokenCiphertext != "stored-refresh" ||
			stored.RefreshTokenFingerprint != strings.Repeat("a", 64) {
			t.Fatalf("token columns = %+v; want the stored grant untouched", stored)
		}
		// A record without a fingerprint cannot prove anything and is refused.
		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, uuid.New(), db.OAuthTokenRecord{
			RefreshTokenCiphertext: "anonymous",
		}); err != nil || won {
			t.Fatalf("fingerprint-less record = (%v, %v); want (false, nil)", won, err)
		}
	})

	t.Run("access CAS is guarded on the stored envelope", func(t *testing.T) {
		acc := newLink(t, "access-cas", full)

		if won, err := oauth.SaveOAuthAccessCAS(ctx, acc.ID, "stale-access", accessOnly); err != nil || won {
			t.Fatalf("stale expectation = (%v, %v); want (false, nil)", won, err)
		}
		if won, err := oauth.SaveOAuthAccessCAS(ctx, acc.ID, "", accessOnly); err != nil || won {
			t.Fatalf("empty expectation over a stored envelope = (%v, %v); want (false, nil)", won, err)
		}
		unchanged := reload(t, "access-cas")
		if unchanged.AccessTokenCiphertext != "stored-access" {
			t.Fatalf("a missed CAS wrote %q; want stored-access", unchanged.AccessTokenCiphertext)
		}

		if won, err := oauth.SaveOAuthAccessCAS(ctx, acc.ID, "stored-access", accessOnly); err != nil || !won {
			t.Fatalf("matching expectation = (%v, %v); want (true, nil)", won, err)
		}
		stored := reload(t, "access-cas")
		if stored.AccessTokenCiphertext != "winner-access" || stored.TokenScope != "read:user" ||
			stored.TokenExpiresAt == nil || !stored.TokenExpiresAt.Equal(expiresAt) {
			t.Fatalf("access columns = %+v; want the record's", stored)
		}
		if stored.RefreshTokenCiphertext != "stored-refresh" || stored.RefreshTokenFingerprint != strings.Repeat("a", 64) {
			t.Fatalf("refresh columns = (%q, %q); want them untouched",
				stored.RefreshTokenCiphertext, stored.RefreshTokenFingerprint)
		}
	})

	t.Run("access CAS treats an empty envelope as a value", func(t *testing.T) {
		acc := newLink(t, "access-cas-empty", db.OAuthTokenRecord{})

		if won, err := oauth.SaveOAuthAccessCAS(ctx, acc.ID, "", accessOnly); err != nil || !won {
			t.Fatalf("empty expectation over an empty envelope = (%v, %v); want (true, nil)", won, err)
		}
		if got := reload(t, "access-cas-empty"); got.AccessTokenCiphertext != "winner-access" {
			t.Fatalf("access ciphertext = %q; want winner-access", got.AccessTokenCiphertext)
		}
		if won, err := oauth.SaveOAuthAccessCAS(ctx, uuid.New(), "", accessOnly); err != nil || won {
			t.Fatalf("missing-account CAS = (%v, %v); want (false, nil)", won, err)
		}
	})
}

// sqlRecorder captures every statement gorm runs so a test can assert its shape.
type sqlRecorder struct {
	mu    sync.Mutex
	stmts []string
}

func (r *sqlRecorder) LogMode(logger.LogLevel) logger.Interface { return r }
func (r *sqlRecorder) Info(context.Context, string, ...any)     {}
func (r *sqlRecorder) Warn(context.Context, string, ...any)     {}
func (r *sqlRecorder) Error(context.Context, string, ...any)    {}

func (r *sqlRecorder) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stmts = append(r.stmts, sql)
}

// reset drops the statements recorded so far.
func (r *sqlRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stmts = nil
}

// updates returns the UPDATE statements recorded so far.
func (r *sqlRecorder) updates() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, stmt := range r.stmts {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(stmt)), "UPDATE") {
			out = append(out, stmt)
		}
	}
	return out
}

// splitUpdate returns the SET assignment list and the WHERE clause of an UPDATE.
func splitUpdate(t *testing.T, stmt string) (set, where string) {
	t.Helper()
	upper := strings.ToUpper(stmt)
	i := strings.Index(upper, " SET ")
	j := strings.Index(upper, " WHERE ")
	if i < 0 || j < i {
		t.Fatalf("unexpected UPDATE shape: %s", stmt)
	}
	return stmt[i+len(" SET ") : j], stmt[j+len(" WHERE "):]
}

// TestOAuthAccountStore_RefreshIfUnsetGuardsInWhere pins the guard placement:
// MySQL applies single-table SET assignments left to right against the row it is
// updating, so an assignment that reads a column the same statement writes takes
// the already-updated value. A CASE map over access_token_ciphertext therefore
// leaves token_scope and token_expires_at stale or NULL, and tokenFresh treats a
// nil expiry as fresh. The guards must stay in their own WHERE clauses.
func TestOAuthAccountStore_RefreshIfUnsetGuardsInWhere(t *testing.T) {
	ctx := context.Background()
	database, _ := setupTestDB(t)
	recorder := &sqlRecorder{}
	oauth := &oauthAccountStore{db: database.Session(&gormdriver.Session{Logger: recorder})}
	userID := uuid.New()
	expiresAt := time.Now().UTC().Truncate(time.Millisecond)

	newLink := func(t *testing.T, sub string, rec db.OAuthTokenRecord) *db.OAuthAccount {
		t.Helper()
		acc := &db.OAuthAccount{
			UserID:         userID,
			ProviderID:     "github",
			ProviderUserID: sub,
			Email:          sub + "@example.com",
		}
		if err := oauth.Create(ctx, acc); err != nil {
			t.Fatalf("create link %s: %v", sub, err)
		}
		if rec != (db.OAuthTokenRecord{}) {
			if err := oauth.SaveOAuthTokens(ctx, acc.ID, rec); err != nil {
				t.Fatalf("seed tokens for %s: %v", sub, err)
			}
		}
		return acc
	}
	reload := func(t *testing.T, sub string) *db.OAuthAccount {
		t.Helper()
		got, err := oauth.GetByProvider(ctx, "github", "", sub)
		if err != nil {
			t.Fatalf("reload link %s: %v", sub, err)
		}
		return got
	}

	rotated := db.OAuthTokenRecord{
		AccessTokenCiphertext:   "rotated-access",
		RefreshTokenCiphertext:  "rotated-refresh",
		RefreshTokenFingerprint: strings.Repeat("9", 64),
		TokenScope:              "offline_access",
		TokenExpiresAt:          &expiresAt,
	}

	t.Run("assignments never read a column the statement writes", func(t *testing.T) {
		acc := newLink(t, "guard-where", db.OAuthTokenRecord{})
		recorder.reset()

		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, acc.ID, rotated); err != nil || !won {
			t.Fatalf("refresh-if-unset over a tokenless row = (%v, %v); want (true, nil)", won, err)
		}

		stmts := recorder.updates()
		if len(stmts) != 2 {
			t.Fatalf("UPDATE statements = %d (%v); want 2: the refresh pair, then the access fill", len(stmts), stmts)
		}
		refreshSet, refreshWhere := splitUpdate(t, stmts[0])
		accessSet, accessWhere := splitUpdate(t, stmts[1])
		if !strings.Contains(refreshSet, "refresh_token_fingerprint") ||
			!strings.Contains(refreshWhere, "refresh_token_fingerprint") {
			t.Fatalf("first statement = %s; want the refresh pair guarded on its fingerprint in WHERE", stmts[0])
		}
		if !strings.Contains(accessSet, "access_token_ciphertext") ||
			!strings.Contains(accessWhere, "access_token_ciphertext") {
			t.Fatalf("second statement = %s; want the access fill guarded on access_token_ciphertext in WHERE", stmts[1])
		}
		for _, stmt := range stmts {
			set, _ := splitUpdate(t, stmt)
			if strings.Contains(strings.ToUpper(set), "CASE") {
				t.Fatalf("assignment = %s; want no cross-referencing CASE", stmt)
			}
			assigned := make([]string, 0, 4)
			for _, assignment := range strings.Split(set, ",") {
				col, _, ok := strings.Cut(assignment, "=")
				if !ok {
					t.Fatalf("unparsable assignment %q in %s", assignment, stmt)
				}
				assigned = append(assigned, strings.Trim(strings.TrimSpace(col), "`\""))
			}
			for _, assignment := range strings.Split(set, ",") {
				col, expr, _ := strings.Cut(assignment, "=")
				col = strings.Trim(strings.TrimSpace(col), "`\"")
				lowerExpr := strings.ToLower(expr)
				for _, other := range assigned {
					if other == col {
						continue
					}
					if strings.Contains(lowerExpr, other) {
						t.Fatalf("assignment %q reads %q, which the same statement writes: %s", col, other, stmt)
					}
				}
			}
		}

		stored := reload(t, "guard-where")
		if stored.AccessTokenCiphertext != "rotated-access" || stored.TokenScope != "offline_access" {
			t.Fatalf("access columns = %+v; want the record's", stored)
		}
		if stored.TokenExpiresAt == nil || !stored.TokenExpiresAt.Equal(expiresAt) {
			t.Fatalf("expiry = %v; want the record's non-nil expiry", stored.TokenExpiresAt)
		}
	})

	t.Run("an access-filled row keeps a non-nil expiry", func(t *testing.T) {
		winnerExpiry := expiresAt.Add(-time.Minute)
		acc := newLink(t, "guard-winner", db.OAuthTokenRecord{
			AccessTokenCiphertext: "winner-access",
			TokenScope:            "read:user",
			TokenExpiresAt:        &winnerExpiry,
		})

		if won, err := oauth.SaveOAuthRefreshIfUnset(ctx, acc.ID, rotated); err != nil || !won {
			t.Fatalf("refresh-if-unset over an access-only row = (%v, %v); want (true, nil)", won, err)
		}
		stored := reload(t, "guard-winner")
		if stored.AccessTokenCiphertext != "winner-access" || stored.TokenScope != "read:user" {
			t.Fatalf("access columns = %+v; want the winner's untouched", stored)
		}
		if stored.TokenExpiresAt == nil || !stored.TokenExpiresAt.Equal(winnerExpiry) {
			t.Fatalf("expiry = %v; want the winner's non-nil expiry", stored.TokenExpiresAt)
		}
		if stored.RefreshTokenCiphertext != "rotated-refresh" || stored.RefreshTokenFingerprint != strings.Repeat("9", 64) {
			t.Fatalf("refresh columns = (%q, %q); want the rotated pair",
				stored.RefreshTokenCiphertext, stored.RefreshTokenFingerprint)
		}
	})
}

func TestOAuthAccountStore_TenantScopedKey(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()

	oauth := store.OAuthAccounts()
	userID := uuid.New()

	tenants := []string{"tenant-a", "tenant-b"}
	for _, tenant := range tenants {
		err := oauth.Create(ctx, &db.OAuthAccount{
			UserID:           userID,
			ProviderID:       "microsoft",
			ProviderTenantID: tenant,
			ProviderUserID:   "shared-sub",
			Email:            tenant + "@example.com",
		})
		if err != nil {
			t.Fatalf("create link for %s: %v", tenant, err)
		}
	}

	for _, tenant := range tenants {
		got, err := oauth.GetByProvider(ctx, "microsoft", tenant, "shared-sub")
		if err != nil {
			t.Fatalf("GetByProvider(%s) failed: %v", tenant, err)
		}
		if got.ProviderTenantID != tenant {
			t.Fatalf("resolved tenant = %q; want %q", got.ProviderTenantID, tenant)
		}
	}
	if _, err := oauth.GetByProvider(ctx, "microsoft", "tenant-c", "shared-sub"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound for an unlinked tenant, got %v", err)
	}
}

func TestTotpStore_AllMethods(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	totp := store.TOTP()

	userID := uuid.New()
	secret := &db.TOTPSecret{
		UserID:          userID,
		EncryptedSecret: []byte("enc_secret_blob"),
		BackupCodes:     []byte(`["code1","code2"]`),
		Enabled:         false,
	}

	// 1. CreateSecret
	if err := totp.CreateSecret(ctx, secret); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	if secret.ID == uuid.Nil {
		t.Fatal("expected secret ID to be generated")
	}

	// 2. GetSecretByUserID
	gotSec, err := totp.GetSecretByUserID(ctx, userID)
	if err != nil || gotSec.ID != secret.ID {
		t.Fatalf("GetSecretByUserID mismatch: %v, %v", gotSec, err)
	}
	if _, err := totp.GetSecretByUserID(ctx, uuid.New()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound, got %v", err)
	}

	// 3. IsTOTPEnabled (currently false)
	enabled, err := totp.IsTOTPEnabled(ctx, userID)
	if err != nil || enabled {
		t.Fatalf("expected IsTOTPEnabled false, got %v, err=%v", enabled, err)
	}

	// 4. EnableSecret
	newCodes := []byte(`["code3","code4"]`)
	if err := totp.EnableSecret(ctx, secret.ID, newCodes); err != nil {
		t.Fatalf("EnableSecret failed: %v", err)
	}

	// Calling EnableSecret again returns ErrTOTPAlreadyEnabled
	if err := totp.EnableSecret(ctx, secret.ID, newCodes); !errors.Is(err, autherr.ErrTOTPAlreadyEnabled) {
		t.Fatalf("expected ErrTOTPAlreadyEnabled, got %v", err)
	}

	// 5. IsTOTPEnabled (now true)
	enabledAfter, err := totp.IsTOTPEnabled(ctx, userID)
	if err != nil || !enabledAfter {
		t.Fatalf("expected IsTOTPEnabled true, got %v, err=%v", enabledAfter, err)
	}

	// 6. GetSecretByUserIDExclusive
	secUp, err := totp.GetSecretByUserIDExclusive(ctx, userID)
	if err != nil || secUp.ID != secret.ID {
		t.Fatalf("GetSecretByUserIDExclusive failed: %v", err)
	}

	// 7. UpdateBackupCodesCAS
	casSuccess, err := totp.UpdateBackupCodesCAS(ctx, userID, []string{"code3", "code4"}, []string{"raw2"})
	if err != nil || !casSuccess {
		t.Fatalf("UpdateBackupCodesCAS expected success, got %v, err=%v", casSuccess, err)
	}
	casFail, err := totp.UpdateBackupCodesCAS(ctx, userID, []string{"wrong_stale"}, []string{"raw3"})
	if err != nil || casFail {
		t.Fatalf("UpdateBackupCodesCAS expected false on mismatch, got %v, err=%v", casFail, err)
	}

	// 9. DeleteUnconfirmedSecret (should not delete enabled secret)
	if err := totp.DeleteUnconfirmedSecret(ctx, userID); err != nil {
		t.Fatalf("DeleteUnconfirmedSecret failed: %v", err)
	}
	if stillGot, _ := totp.GetSecretByUserID(ctx, userID); stillGot == nil {
		t.Fatal("enabled secret should not have been deleted")
	}

	// Test DeleteUnconfirmedSecret with unconfirmed secret
	unconfirmedUID := uuid.New()
	_ = totp.CreateSecret(ctx, &db.TOTPSecret{
		UserID:  unconfirmedUID,
		Enabled: false,
	})
	if err := totp.DeleteUnconfirmedSecret(ctx, unconfirmedUID); err != nil {
		t.Fatalf("DeleteUnconfirmedSecret for unconfirmed secret failed: %v", err)
	}
	if _, err := totp.GetSecretByUserID(ctx, unconfirmedUID); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatal("expected unconfirmed secret to be deleted")
	}

	// 10. DeleteSecret
	if err := totp.DeleteSecret(ctx, userID); err != nil {
		t.Fatalf("DeleteSecret failed: %v", err)
	}

	// 11. UsedCodes: RecordUsedCode, HasUsedCode, PruneUsedCodes
	usedNow := time.Now().UTC()
	codeHash := []byte("used_code_hash_1")
	usedCode := &db.TOTPUsedCode{
		UserID:   userID,
		CodeHash: codeHash,
		UsedAt:   usedNow,
	}
	if err := totp.RecordUsedCode(ctx, usedCode); err != nil {
		t.Fatalf("RecordUsedCode failed: %v", err)
	}
	if usedCode.ID == uuid.Nil {
		t.Fatal("expected usedCode ID to be generated")
	}

	hasUsed, err := totp.HasUsedCode(ctx, userID, codeHash, usedNow.Add(-10*time.Minute))
	if err != nil || !hasUsed {
		t.Fatalf("HasUsedCode expected true, got %v, err=%v", hasUsed, err)
	}
	hasUsedOlder, err := totp.HasUsedCode(ctx, userID, codeHash, usedNow.Add(10*time.Minute))
	if err != nil || hasUsedOlder {
		t.Fatalf("HasUsedCode expected false, got %v, err=%v", hasUsedOlder, err)
	}

	if err := totp.PruneUsedCodes(ctx, userID, usedNow.Add(time.Hour)); err != nil {
		t.Fatalf("PruneUsedCodes failed: %v", err)
	}
	hasAfterPrune, _ := totp.HasUsedCode(ctx, userID, codeHash, usedNow.Add(-time.Hour))
	if hasAfterPrune {
		t.Fatal("expected code to be pruned")
	}

	// 12. TwoFactorToken operations
	tokHash := []byte("2fa_tok_hash_123")
	twoFaTok := &db.TwoFactorToken{
		UserID:    userID,
		TokenHash: tokHash,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		Attempts:  0,
	}
	if err := totp.CreateTwoFactorToken(ctx, twoFaTok); err != nil {
		t.Fatalf("CreateTwoFactorToken failed: %v", err)
	}
	if twoFaTok.ID == uuid.Nil {
		t.Fatal("expected token ID to be generated")
	}

	got2FA, err := totp.GetTwoFactorToken(ctx, tokHash)
	if err != nil || got2FA.ID != twoFaTok.ID {
		t.Fatalf("GetTwoFactorToken mismatch: %v, %v", got2FA, err)
	}
	if _, err := totp.GetTwoFactorToken(ctx, []byte("missing")); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrRecordNotFound, got %v", err)
	}

	// IncrementTwoFactorAttempts - normal
	attempts, err := totp.IncrementTwoFactorAttempts(ctx, tokHash, 5, time.Now().UTC())
	if err != nil || attempts != 1 {
		t.Fatalf("IncrementTwoFactorAttempts normal: attempts=%d, err=%v", attempts, err)
	}

	// IncrementTwoFactorAttempts - default maxAttempts (<= 0)
	attempts2, err := totp.IncrementTwoFactorAttempts(ctx, tokHash, 0, time.Now().UTC())
	if err != nil || attempts2 != 2 {
		t.Fatalf("IncrementTwoFactorAttempts default max: attempts=%d, err=%v", attempts2, err)
	}

	// IncrementTwoFactorAttempts - non-existent
	if _, err := totp.IncrementTwoFactorAttempts(ctx, []byte("missing"), 5, time.Now().UTC()); !errors.Is(err, autherr.ErrTwoFactorTokenInvalid) {
		t.Fatalf("expected ErrTwoFactorTokenInvalid, got %v", err)
	}

	// IncrementTwoFactorAttempts - expired
	expired2FA := &db.TwoFactorToken{
		UserID:    userID,
		TokenHash: []byte("expired_2fa_hash"),
		ExpiresAt: time.Now().UTC().Add(-time.Hour),
	}
	_ = totp.CreateTwoFactorToken(ctx, expired2FA)
	if _, err := totp.IncrementTwoFactorAttempts(ctx, []byte("expired_2fa_hash"), 5, time.Now().UTC()); !errors.Is(err, autherr.ErrTwoFactorTokenExpired) {
		t.Fatalf("expected ErrTwoFactorTokenExpired, got %v", err)
	}

	// IncrementTwoFactorAttempts - max attempts exceeded
	capped2FA := &db.TwoFactorToken{
		UserID:    userID,
		TokenHash: []byte("capped_2fa_hash"),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		Attempts:  2,
	}
	_ = totp.CreateTwoFactorToken(ctx, capped2FA)
	attCapped, err := totp.IncrementTwoFactorAttempts(ctx, []byte("capped_2fa_hash"), 3, time.Now().UTC())
	if !errors.Is(err, autherr.ErrTwoFactorMaxAttemptsExceeded) || attCapped != 3 {
		t.Fatalf("expected ErrTwoFactorMaxAttemptsExceeded with 3 attempts, got %d, %v", attCapped, err)
	}

	// ConsumeTwoFactorToken - valid
	consumeValidTok := &db.TwoFactorToken{
		UserID:    userID,
		TokenHash: []byte("consume_tok_hash"),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		Attempts:  0,
	}
	_ = totp.CreateTwoFactorToken(ctx, consumeValidTok)
	consumed, err := totp.ConsumeTwoFactorToken(ctx, []byte("consume_tok_hash"), 5, time.Now().UTC())
	if err != nil || !consumed {
		t.Fatalf("ConsumeTwoFactorToken expected true, got %v, err=%v", consumed, err)
	}
	// Already consumed -> false
	consumedAgain, err := totp.ConsumeTwoFactorToken(ctx, []byte("consume_tok_hash"), 5, time.Now().UTC())
	if err != nil || consumedAgain {
		t.Fatalf("ConsumeTwoFactorToken expected false on second attempt, got %v, err=%v", consumedAgain, err)
	}

	// DeleteTwoFactorToken
	delCount, err := totp.DeleteTwoFactorToken(ctx, twoFaTok.ID)
	if err != nil || delCount != 1 {
		t.Fatalf("DeleteTwoFactorToken: count=%d, err=%v", delCount, err)
	}

	// DeleteTwoFactorTokensByUserID
	tokByUID := &db.TwoFactorToken{
		UserID:    userID,
		TokenHash: []byte("2fa_by_uid"),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	_ = totp.CreateTwoFactorToken(ctx, tokByUID)
	if err := totp.DeleteTwoFactorTokensByUserID(ctx, userID); err != nil {
		t.Fatalf("DeleteTwoFactorTokensByUserID failed: %v", err)
	}
}

func TestNormalizeMySQLError_StoreIntegration(t *testing.T) {
	if got := NormalizeMySQLError(nil); got != nil {
		t.Fatalf("NormalizeMySQLError(nil) = %v; want nil", got)
	}

	generic := errors.New("table does not exist")
	if got := NormalizeMySQLError(generic); !errors.Is(got, generic) {
		t.Fatalf("expected generic error to pass through, got %v", got)
	}

	// Test error containing 1062 duplicate entry
	dupEmail := errors.New("Error 1062 (23000): Duplicate entry 'a@b.com' for key 'users.idx_users_email'")
	if got := NormalizeMySQLError(dupEmail); !errors.Is(got, autherr.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", got)
	}

	dupTotp := errors.New("Error 1062: Duplicate entry for key 'uq_totp_used_codes'")
	if got := NormalizeMySQLError(dupTotp); !errors.Is(got, autherr.ErrTOTPCodeReplayed) {
		t.Fatalf("expected ErrTOTPCodeReplayed, got %v", got)
	}

	dupTotpSec := errors.New("Error 1062: Duplicate entry for key 'totp_secrets'")
	if got := NormalizeMySQLError(dupTotpSec); !errors.Is(got, autherr.ErrTOTPAlreadyEnabled) {
		t.Fatalf("expected ErrTOTPAlreadyEnabled, got %v", got)
	}

	dupOAuth := errors.New("Error 1062: Duplicate entry for key 'uq_oauth_accounts'")
	if got := NormalizeMySQLError(dupOAuth); !errors.Is(got, autherr.ErrOAuthAccountAlreadyLinked) {
		t.Fatalf("expected ErrOAuthAccountAlreadyLinked, got %v", got)
	}

	dupUnknown := errors.New("Error 1062: Duplicate entry for key 'unknown_key'")
	if got := NormalizeMySQLError(dupUnknown); !errors.Is(got, autherr.ErrDuplicateKey) {
		t.Fatalf("expected unknown 1062 error to map to ErrDuplicateKey, got %v", got)
	}

	fkErr := errors.New("ERROR: insert or update on table \"oauth_accounts\" violates foreign key constraint \"fk_oauth_accounts_user_id\" (SQLSTATE 23503)")
	if got := NormalizeMySQLError(fkErr); !errors.Is(got, autherr.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for postgres fk error, got %v", got)
	}

	if got := NormalizeMySQLError(gormdriver.ErrForeignKeyViolated); !errors.Is(got, autherr.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for gorm ErrForeignKeyViolated, got %v", got)
	}
}

type dummyDialector struct {
	gormdriver.Dialector
}

func (d dummyDialector) Name() string { return "postgres" }

func TestLockForUpdate_NonSQLite(t *testing.T) {
	database, _ := setupTestDB(t)
	tx := database.Session(&gormdriver.Session{})
	tx.Dialector = dummyDialector{}
	res := lockForUpdate(tx)
	if res == nil {
		t.Fatal("expected non-nil db from lockForUpdate")
	}
}

func TestStore_ContextCanceledErrors(t *testing.T) {
	_, store := setupTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	uid := uuid.New()
	if err := store.Users().Create(ctx, &db.User{Email: "err@example.com"}); err == nil {
		t.Fatal("expected error on Create user with canceled ctx")
	}
	if err := store.Sessions().Create(ctx, &db.Session{IDHash: "err_hash"}); err == nil {
		t.Fatal("expected error on Create session with canceled ctx")
	}
	if err := store.OAuthAccounts().Create(ctx, &db.OAuthAccount{ProviderID: "gh"}); err == nil {
		t.Fatal("expected error on Create oauth with canceled ctx")
	}
	if err := store.TOTP().CreateSecret(ctx, &db.TOTPSecret{UserID: uid}); err == nil {
		t.Fatal("expected error on CreateSecret with canceled ctx")
	}
	if err := store.TOTP().RecordUsedCode(ctx, &db.TOTPUsedCode{UserID: uid}); err == nil {
		t.Fatal("expected error on RecordUsedCode with canceled ctx")
	}
}

// TestTotpStore_RewrapPair covers the keyset read and the CAS write the sweep is
// built on: pages ordered by id, pending and enabled rows alike, one statement
// writing ciphertext and hint, and a stale expectation reported as a miss.
func TestTotpStore_RewrapPair(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	totpStore := store.TOTP()

	rows, err := totpStore.ListSecretsForRewrap(ctx, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("empty ListSecretsForRewrap: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty table returned %d rows", len(rows))
	}

	blobs := make(map[uuid.UUID][]byte)
	ids := make([]uuid.UUID, 0, 3)
	for i := 0; i < 3; i++ {
		secret := &db.TOTPSecret{
			UserID:          uuid.New(),
			EncryptedSecret: []byte(fmt.Sprintf("blob-%d", i)),
			BackupCodes:     []byte("[]"),
			Enabled:         i%2 == 0,
		}
		if err := totpStore.CreateSecret(ctx, secret); err != nil {
			t.Fatalf("CreateSecret: %v", err)
		}
		ids = append(ids, secret.ID)
		blobs[secret.ID] = secret.EncryptedSecret
	}

	var paged []db.TOTPSecretRewrap
	cursor := uuid.Nil
	for {
		page, err := totpStore.ListSecretsForRewrap(ctx, cursor, 2)
		if err != nil {
			t.Fatalf("ListSecretsForRewrap: %v", err)
		}
		paged = append(paged, page...)
		if len(page) < 2 {
			break
		}
		cursor = page[len(page)-1].ID
	}
	if len(paged) != len(ids) {
		t.Fatalf("paged %d rows, want %d", len(paged), len(ids))
	}
	for i, row := range paged {
		if i > 0 && paged[i-1].ID.String() >= row.ID.String() {
			t.Fatalf("rows are not ordered by id at %d", i)
		}
		if row.UserID == uuid.Nil {
			t.Errorf("row %s lost its user id", row.ID)
		}
		if !equalsBytes(row.EncryptedSecret, blobs[row.ID]) {
			t.Errorf("row %s ciphertext mismatch", row.ID)
		}
		if row.SecretKid != "" {
			t.Errorf("row %s hint = %q, want empty for a fresh enrolment", row.ID, row.SecretKid)
		}
	}

	if page, err := totpStore.ListSecretsForRewrap(ctx, uuid.Nil, 0); err != nil || len(page) != 0 {
		t.Fatalf("limit 0 returned (%d rows, %v)", len(page), err)
	}

	target := ids[0]
	updated, err := totpStore.UpdateSecretForRewrap(ctx, target, blobs[target], []byte("new-blob"), "k2")
	if err != nil {
		t.Fatalf("UpdateSecretForRewrap: %v", err)
	}
	if !updated {
		t.Fatal("CAS update with the current ciphertext reported a miss")
	}

	var hint string
	if err := database.Raw("SELECT secret_kid FROM totp_secrets WHERE id = ?", target.String()).Scan(&hint).Error; err != nil {
		t.Fatalf("read hint: %v", err)
	}
	if hint != "k2" {
		t.Fatalf("hint = %q, want k2", hint)
	}

	stale, err := totpStore.UpdateSecretForRewrap(ctx, target, blobs[target], []byte("stale-blob"), "k1")
	if err != nil {
		t.Fatalf("stale UpdateSecretForRewrap: %v", err)
	}
	if stale {
		t.Fatal("CAS update with a stale ciphertext reported a hit")
	}

	var ciphertext []byte
	var hintAfterStale string
	if err := database.Raw("SELECT encrypted_secret, secret_kid FROM totp_secrets WHERE id = ?", target.String()).Row().Scan(&ciphertext, &hintAfterStale); err != nil {
		t.Fatalf("read row after stale CAS: %v", err)
	}
	if !equalsBytes(ciphertext, []byte("new-blob")) {
		t.Fatalf("ciphertext = %q, want new-blob", ciphertext)
	}
	if hintAfterStale != "k2" {
		t.Fatalf("hint after a missed CAS = %q, want k2", hintAfterStale)
	}
}

func equalsBytes(a, b []byte) bool {
	return bytes.Equal(a, b)
}

// seedClaimUsers creates one account per address and returns the stored users.
func seedClaimUsers(t *testing.T, store db.Store, emails ...string) []db.User {
	t.Helper()
	users := make([]db.User, 0, len(emails))
	for _, email := range emails {
		u := db.User{ID: uuid.New(), Email: email, PasswordHash: "hash"}
		if err := store.Users().Create(context.Background(), &u); err != nil {
			t.Fatalf("seed user %s: %v", email, err)
		}
		users = append(users, u)
	}
	return users
}

func TestClaimedEmailStore_ClaimIsOwnedOnceAndNormalised(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := seedClaimUsers(t, store, "owner@example.com", "other@example.com")
	owner, other := users[0], users[1]

	if err := store.ClaimedEmails().Claim(ctx, "  Owner@Example.COM ", owner.ID, false); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// Same holder, different casing and padding: the write is idempotent.
	if err := store.ClaimedEmails().Claim(ctx, "owner@example.com", owner.ID, false); err != nil {
		t.Fatalf("same-owner re-claim: %v", err)
	}
	claim, err := store.ClaimedEmails().Get(ctx, "OWNER@EXAMPLE.COM")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if claim.OwnerUserID != owner.ID {
		t.Fatalf("owner = %v, want %v", claim.OwnerUserID, owner.ID)
	}
	if claim.Verified {
		t.Fatal("an unverified write must not produce a verified claim")
	}

	// A verified write by the holder promotes the claim in place.
	if err := store.ClaimedEmails().Claim(ctx, "owner@example.com", owner.ID, true); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if claim, err = store.ClaimedEmails().Get(ctx, "owner@example.com"); err != nil || !claim.Verified {
		t.Fatalf("claim after promote = %+v, %v; want verified", claim, err)
	}

	// Another account is refused, and the holder is untouched.
	if err := store.ClaimedEmails().Claim(ctx, "owner@example.com", other.ID, true); !errors.Is(err, autherr.ErrEmailClaimed) {
		t.Fatalf("foreign claim = %v, want ErrEmailClaimed", err)
	}
	if claim, err = store.ClaimedEmails().Get(ctx, "owner@example.com"); err != nil || claim.OwnerUserID != owner.ID {
		t.Fatalf("claim after refused takeover = %+v, %v; want %v", claim, err, owner.ID)
	}
}

func TestClaimedEmailStore_EmptyAddressClaimsNothing(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	owner := seedClaimUsers(t, store, "empty-probe@example.com")[0]

	for _, email := range []string{"", "   ", "\t\n"} {
		if err := store.ClaimedEmails().Claim(ctx, email, owner.ID, true); err != nil {
			t.Fatalf("claim %q: %v", email, err)
		}
		if err := store.ClaimedEmails().Release(ctx, email, owner.ID); err != nil {
			t.Fatalf("release %q: %v", email, err)
		}
	}
	if _, err := store.ClaimedEmails().Get(ctx, ""); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("empty address resolved to a claim, err = %v", err)
	}
	var rows int64
	if err := database.Model(&db.ClaimedEmail{}).Count(&rows).Error; err != nil {
		t.Fatalf("count claims: %v", err)
	}
	if rows != 0 {
		t.Fatalf("claims = %d, want none for empty addresses", rows)
	}
}

func TestClaimedEmailStore_ReleaseOnlyRemovesTheHoldersClaim(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := seedClaimUsers(t, store, "holder@example.com", "rival@example.com")
	holder, rival := users[0], users[1]

	if err := store.ClaimedEmails().Claim(ctx, "holder@example.com", holder.ID, true); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// A non-holder cannot delete the row.
	if err := store.ClaimedEmails().Release(ctx, "holder@example.com", rival.ID); err != nil {
		t.Fatalf("foreign release: %v", err)
	}
	if _, err := store.ClaimedEmails().Get(ctx, "holder@example.com"); err != nil {
		t.Fatalf("claim disappeared after a foreign release: %v", err)
	}
	// The holder can, and the address becomes claimable again.
	if err := store.ClaimedEmails().Release(ctx, "holder@example.com", holder.ID); err != nil {
		t.Fatalf("release: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, "holder@example.com", rival.ID, false); err != nil {
		t.Fatalf("re-claim after release: %v", err)
	}
	// Releasing an absent claim is a no-op.
	if err := store.ClaimedEmails().Release(ctx, "absent@example.com", holder.ID); err != nil {
		t.Fatalf("absent release: %v", err)
	}
}

func TestUserStore_DeleteReleasesEveryClaim(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	users := seedClaimUsers(t, store, "gone@example.com", "kept@example.com")
	gone, kept := users[0], users[1]
	if err := store.ClaimedEmails().Claim(ctx, "gone@example.com", gone.ID, true); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, "kept@example.com", kept.ID, true); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// A link-only claim (its address is not users.email) is released too.
	if err := store.ClaimedEmails().Claim(ctx, "provider-only@example.com", gone.ID, true); err != nil {
		t.Fatalf("link claim: %v", err)
	}

	if err := store.Users().Delete(ctx, gone.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	for _, email := range []string{"gone@example.com", "provider-only@example.com"} {
		if _, err := store.ClaimedEmails().Get(ctx, email); !errors.Is(err, autherr.ErrNotFound) {
			t.Errorf("claim for %s survived its owner's deletion (err = %v)", email, err)
		}
	}
	if _, err := store.ClaimedEmails().Get(ctx, "kept@example.com"); err != nil {
		t.Errorf("claim for a surviving account was released: %v", err)
	}
}

// seedUserChildren inserts one row in every user-owned child table.
func seedUserChildren(t *testing.T, database *gormdriver.DB, userID uuid.UUID) {
	t.Helper()
	now := time.Now().UTC()
	uid := userID.String()
	rows := []any{
		&Session{
			ID: uuid.New(), UserID: userID,
			IDHash: "hash-" + uid, UserAgent: "ua",
			LastActiveAt: now, AbsoluteExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		},
		&VerificationToken{
			TokenHash: []byte("vtok-" + uid), UserID: userID,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		},
		&PasswordResetToken{
			TokenHash: []byte("rtok-" + uid), UserID: userID,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		},
		&OAuthAccount{
			ID: uuid.New(), UserID: userID,
			ProviderID: "google", ProviderUserID: "p-" + uid,
			CreatedAt: now, UpdatedAt: now,
		},
		&TOTPSecret{
			ID: uuid.New(), UserID: userID,
			EncryptedSecret: []byte("secret"), CreatedAt: now,
			UpdatedAt: now,
		},
		&TOTPUsedCode{
			ID: uuid.New(), UserID: userID,
			CodeHash: []byte("code-" + uid), UsedAt: now,
		},
		&TwoFactorToken{
			ID: uuid.New(), UserID: userID,
			TokenHash: []byte("2fa-" + uid),
			ExpiresAt: now.Add(time.Hour),
		},
		&MagicLinkToken{
			ID: uuid.New(), UserID: userID,
			TokenHash: []byte("ml-" + uid),
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		},
		&WebAuthnCredential{
			ID: uuid.New(), UserID: userID,
			CredentialID: []byte("cred-" + uid),
			PublicKey:    []byte("pk"), Transports: "usb",
			CreatedAt: now, UpdatedAt: now,
		},
		&WebAuthnChallenge{
			ID: uuid.New(), UserID: &userID,
			Challenge: "chal-" + uid, Ceremony: "create",
			SessionData: []byte("sd"),
			ExpiresAt:   now.Add(time.Hour), CreatedAt: now,
		},
		&AuditLog{
			ID: uuid.New(), UserID: userID,
			EventType: "audit.user_deleted", Metadata: "{}",
			CreatedAt: now,
		},
	}
	for _, row := range rows {
		if err := database.Create(row).Error; err != nil {
			t.Fatalf("seed child %T: %v", row, err)
		}
	}
}

func countUserRows(
	t *testing.T,
	database *gormdriver.DB,
	dest any,
	column string,
	userID uuid.UUID,
) int64 {
	t.Helper()
	var n int64
	err := database.Model(dest).
		Where(column+" = ?", userID).
		Count(&n).Error
	if err != nil {
		t.Fatalf("count %T: %v", dest, err)
	}
	return n
}

func TestUserStore_DeleteSweepsEveryChild(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	users := seedClaimUsers(
		t, store, "gone@example.com", "kept@example.com",
	)
	gone, kept := users[0], users[1]
	seedUserChildren(t, database, gone.ID)
	seedUserChildren(t, database, kept.ID)
	if err := store.ClaimedEmails().Claim(
		ctx, "gone@example.com", gone.ID, true,
	); err != nil {
		t.Fatalf("claim: %v", err)
	}

	if err := store.Users().Delete(ctx, gone.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	children := []struct {
		name   string
		dest   any
		column string
	}{
		{"sessions", &Session{}, "user_id"},
		{"verification_tokens", &VerificationToken{}, "user_id"},
		{"password_reset_tokens", &PasswordResetToken{}, "user_id"},
		{"oauth_accounts", &OAuthAccount{}, "user_id"},
		{"totp_secrets", &TOTPSecret{}, "user_id"},
		{"totp_used_codes", &TOTPUsedCode{}, "user_id"},
		{"two_factor_tokens", &TwoFactorToken{}, "user_id"},
		{"magic_link_tokens", &MagicLinkToken{}, "user_id"},
		{"webauthn_credentials", &WebAuthnCredential{}, "user_id"},
		{"webauthn_challenges", &WebAuthnChallenge{}, "user_id"},
		{"audit_logs", &AuditLog{}, "user_id"},
	}
	for _, c := range children {
		// Audit rows survive deletion on every adapter.
		wantGone := int64(1)
		if c.name != "audit_logs" {
			wantGone = 0
		}
		if n := countUserRows(
			t, database, c.dest, c.column, gone.ID,
		); n != wantGone {
			t.Errorf("%s for deleted user = %d, want %d",
				c.name, n, wantGone)
		}
		if n := countUserRows(
			t, database, c.dest, c.column, kept.ID,
		); n != 1 {
			t.Errorf("%s for surviving user = %d, want 1",
				c.name, n)
		}
	}
	if _, err := store.Users().GetByID(ctx, gone.ID); !errors.Is(err, autherr.ErrNotFound) {
		t.Errorf("deleted user lookup err = %v, want ErrNotFound", err)
	}
}

func TestUserStore_DeleteCancelledContextDeletesNothing(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	user := seedClaimUsers(t, store, "held@example.com")[0]
	seedUserChildren(t, database, user.ID)
	if err := store.ClaimedEmails().Claim(
		ctx, "held@example.com", user.ID, true,
	); err != nil {
		t.Fatalf("claim: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Users().Delete(cancelled, user.ID); err == nil {
		t.Fatal("delete with cancelled context succeeded")
	}
	if _, err := store.Users().GetByID(ctx, user.ID); err != nil {
		t.Errorf("user lost after cancelled delete: %v", err)
	}
	if n := countUserRows(
		t, database, &Session{}, "user_id", user.ID,
	); n != 1 {
		t.Errorf("sessions after cancelled delete = %d, want 1", n)
	}
	if _, err := store.ClaimedEmails().Get(
		ctx, "held@example.com",
	); err != nil {
		t.Errorf("claim lost after cancelled delete: %v", err)
	}
}

// Delete joins an outer transaction as a savepoint: rolling the outer
// transaction back must restore the user and every swept child.
func TestUserStore_DeleteJoinsOuterTransactionRollback(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	user := seedClaimUsers(t, store, "outer@example.com")[0]
	seedUserChildren(t, database, user.ID)
	boom := errors.New("boom")

	err := store.Transaction(ctx, func(tx db.Store) error {
		if err := tx.Users().Delete(ctx, user.ID); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("outer transaction err = %v, want boom", err)
	}
	if _, err := store.Users().GetByID(ctx, user.ID); err != nil {
		t.Errorf("user lost after outer rollback: %v", err)
	}
	if n := countUserRows(
		t, database, &TOTPSecret{}, "user_id", user.ID,
	); n != 1 {
		t.Errorf("totp_secrets after outer rollback = %d, want 1", n)
	}
}

// lockingUserStore records whether the owner row was read with the row lock.
type lockingUserStore struct {
	inner  db.UserStore
	locked *bool
}

var _ db.UserStore = (*lockingUserStore)(nil)

func (s *lockingUserStore) Create(ctx context.Context, user *db.User) error {
	return s.inner.Create(ctx, user)
}

func (s *lockingUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.inner.GetByID(ctx, id)
}

func (s *lockingUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	*s.locked = true
	return s.inner.GetByIDExclusive(ctx, id)
}

func (s *lockingUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return s.inner.GetByEmail(ctx, email)
}

func (s *lockingUserStore) Update(ctx context.Context, user *db.User) error {
	return s.inner.Update(ctx, user)
}

func (s *lockingUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	return s.inner.UpdatePassword(ctx, id, passwordHash)
}

func (s *lockingUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return s.inner.IncrementCredentialVersion(ctx, userID)
}

func (s *lockingUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return s.inner.SetEmailVerified(ctx, id, verified)
}

func (s *lockingUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return s.inner.Delete(ctx, id)
}

func (s *lockingUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return s.inner.List(ctx, limit, offset)
}

// lockingStore propagates the recorder through Transaction, so a release that runs
// inside a transaction still reports which read it used.
type lockingStore struct {
	inner  db.Store
	locked *bool
}

var _ db.Store = (*lockingStore)(nil)

func (s *lockingStore) Users() db.UserStore {
	return &lockingUserStore{inner: s.inner.Users(), locked: s.locked}
}

func (s *lockingStore) Sessions() db.SessionStore { return s.inner.Sessions() }
func (s *lockingStore) VerificationTokens() db.VerificationTokenStore {
	return s.inner.VerificationTokens()
}
func (s *lockingStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.inner.PasswordResetTokens()
}
func (s *lockingStore) OAuthAccounts() db.OAuthAccountStore     { return s.inner.OAuthAccounts() }
func (s *lockingStore) TOTP() db.TOTPStore                      { return s.inner.TOTP() }
func (s *lockingStore) ClaimedEmails() db.ClaimedEmailStore     { return s.inner.ClaimedEmails() }
func (s *lockingStore) AuditLogs() db.AuditLogStore             { return s.inner.AuditLogs() }
func (s *lockingStore) WebAuthn() db.WebAuthnStore              { return s.inner.WebAuthn() }
func (s *lockingStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.inner.MagicLinkTokens() }
func (s *lockingStore) Ping(ctx context.Context) error          { return s.inner.Ping(ctx) }
func (s *lockingStore) Close() error                            { return s.inner.Close() }

func (s *lockingStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.inner.Transaction(ctx, func(tx db.Store) error {
		return fn(&lockingStore{inner: tx, locked: s.locked})
	})
}

// TestReleaseLinkClaimLocksTheOwnerRow pins the serialisation that stops a
// concurrent attachLink from inserting a link between the scan and the release: the
// claim release takes the owner row lock first.
func TestReleaseLinkClaimLocksTheOwnerRow(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	owner := seedClaimUsers(t, store, "lock-owner@example.com")[0]
	link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
		ProviderUserID: "sub-lock-probe", Email: "lock-link@example.com"}
	if err := database.Create(oauthAccountFromDomain(&link)).Error; err != nil {
		t.Fatalf("seed link: %v", err)
	}
	if err := store.ClaimedEmails().Claim(ctx, link.Email, owner.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	locked := false
	wrapped := &lockingStore{inner: store, locked: &locked}
	if err := wrapped.Transaction(ctx, func(tx db.Store) error {
		if derr := tx.OAuthAccounts().Delete(ctx, link.ID); derr != nil {
			return derr
		}
		return db.ReleaseLinkClaim(ctx, tx, link)
	}); err != nil {
		t.Fatalf("release in transaction: %v", err)
	}
	if !locked {
		t.Fatal("ReleaseLinkClaim read the owner without the row lock; a concurrent link insert can be lost")
	}
	if _, err := store.ClaimedEmails().Get(ctx, link.Email); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("claim after its last holder was deleted: %v; want not found", err)
	}
}

// TestClaimedEmailStore_RejectsInvalidAddress pins the claim key space: an
// address the key grammar cannot represent is rejected before it reaches a query,
// and the rejection is a validation error rather than a database failure.
func TestClaimedEmailStore_RejectsInvalidAddress(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()
	owner := seedClaimUsers(t, store, "invalid-probe@example.com")[0]

	for _, addr := range []string{"user@@example.com", "no-at.example.com", "user@example"} {
		if err := store.ClaimedEmails().Claim(ctx, addr, owner.ID, true); !errors.Is(err, autherr.ErrInvalidEmail) {
			t.Errorf("Claim(%q) err = %v; want ErrInvalidEmail", addr, err)
		}
		if _, err := store.ClaimedEmails().Get(ctx, addr); !errors.Is(err, autherr.ErrNotFound) {
			t.Errorf("Get(%q) err = %v; want not found", addr, err)
		}
		if err := store.ClaimedEmails().Release(ctx, addr, owner.ID); err != nil {
			t.Errorf("Release(%q) = %v; want a no-op", addr, err)
		}
	}
	var rows int64
	if err := database.Model(&db.ClaimedEmail{}).Count(&rows).Error; err != nil {
		t.Fatalf("count claims: %v", err)
	}
	if rows != 0 {
		t.Fatalf("claim rows = %d; an invalid address must never be stored", rows)
	}
}

func TestTotpStore_CreateSecretCoercesNilBackupCodes(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	totp := store.TOTP()

	uidNil := uuid.New()
	secNil := &db.TOTPSecret{
		UserID:          uidNil,
		EncryptedSecret: []byte("enc_secret"),
		BackupCodes:     nil,
	}
	if err := totp.CreateSecret(ctx, secNil); err != nil {
		t.Fatalf("CreateSecret(nil BackupCodes) failed: %v", err)
	}
	gotNil, err := totp.GetSecretByUserID(ctx, uidNil)
	if err != nil {
		t.Fatalf("GetSecretByUserID(uidNil) failed: %v", err)
	}
	if string(gotNil.BackupCodes) != "[]" {
		t.Errorf("BackupCodes = %q; want %q", gotNil.BackupCodes, "[]")
	}

	uidCustom := uuid.New()
	customCodes := []byte(`["a1","b2"]`)
	secCustom := &db.TOTPSecret{
		UserID:          uidCustom,
		EncryptedSecret: []byte("enc_secret"),
		BackupCodes:     customCodes,
	}
	if err := totp.CreateSecret(ctx, secCustom); err != nil {
		t.Fatalf("CreateSecret(custom BackupCodes) failed: %v", err)
	}
	gotCustom, err := totp.GetSecretByUserID(ctx, uidCustom)
	if err != nil {
		t.Fatalf("GetSecretByUserID(uidCustom) failed: %v", err)
	}
	if string(gotCustom.BackupCodes) != string(customCodes) {
		t.Errorf("BackupCodes = %q; want %q", gotCustom.BackupCodes, customCodes)
	}
}

func TestUserStore_UpdateParity(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()

	u := &db.User{
		ID:            uuid.New(),
		Email:         "parity@example.com",
		PasswordHash:  "hash-initial",
		EmailVerified: true,
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
		UpdatedAt:     time.Now().UTC().Truncate(time.Second),
	}
	if err := store.Users().Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	u.PasswordHash = ""
	u.EmailVerified = false
	u.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	if err := store.Users().Update(ctx, u); err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, err := store.Users().GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.PasswordHash != "" {
		t.Fatalf("PasswordHash = %q, want empty", got.PasswordHash)
	}
	if got.EmailVerified {
		t.Fatalf("EmailVerified = true, want false")
	}
}

func TestExclusiveRead_ConcurrentSerialization(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()

	u := &db.User{
		ID:        uuid.New(),
		Email:     "serial-gorm@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- store.Transaction(ctx, func(tx db.Store) error {
				cur, err := tx.Users().GetByIDExclusive(ctx, u.ID)
				if err != nil {
					return err
				}
				cur.CredentialVersion++
				return tx.Users().Update(ctx, cur)
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Transaction: %v", err)
		}
	}

	got, err := store.Users().GetByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.CredentialVersion != workers {
		t.Fatalf("CredentialVersion = %d, want %d", got.CredentialVersion, workers)
	}

	t.Run("attaches FOR UPDATE clause on non-sqlite dialector", func(t *testing.T) {
		var capturedSQL string
		dryDB, err := gormdriver.Open(postgres.New(postgres.Config{
			DSN:                  "host=localhost user=test dbname=test",
			PreferSimpleProtocol: true,
		}), &gormdriver.Config{DryRun: true})
		if err == nil {
			_ = dryDB.Callback().Query().After("gorm:query").Register("capture_sql", func(tx *gormdriver.DB) {
				capturedSQL = tx.Statement.SQL.String()
			})
			txStore := &userStore{db: dryDB}
			_, _ = txStore.GetByIDExclusive(ctx, u.ID)
			if !strings.Contains(strings.ToUpper(capturedSQL), "FOR UPDATE") {
				t.Fatalf("expected FOR UPDATE in query, got %q", capturedSQL)
			}
		}
	})
}

func TestTokenStores_DeleteExpired(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("verification_tokens", func(t *testing.T) {
		tests := []struct {
			name        string
			offsets     []time.Duration
			wantDeleted int64
			wantRemain  int
		}{
			{name: "empty table", offsets: nil, wantDeleted: 0, wantRemain: 0},
			{name: "expired and boundary deleted, future preserved", offsets: []time.Duration{-time.Minute, 0, time.Minute}, wantDeleted: 2, wantRemain: 1},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, store := setupTestDB(t)
				userID := uuid.New()
				for i, off := range tc.offsets {
					err := store.VerificationTokens().Create(ctx, &db.VerificationToken{
						TokenHash: []byte(fmt.Sprintf("vtoken-%025d", i)),
						UserID:    userID,
						ExpiresAt: now.Add(off),
						CreatedAt: now.Add(-time.Hour),
					})
					if err != nil {
						t.Fatalf("Create: %v", err)
					}
				}

				deleted, err := store.VerificationTokens().DeleteExpired(ctx, now)
				if err != nil {
					t.Fatalf("DeleteExpired: %v", err)
				}
				if deleted != tc.wantDeleted {
					t.Fatalf("deleted = %d, want %d", deleted, tc.wantDeleted)
				}

				if tc.wantRemain > 0 {
					kept, err := store.VerificationTokens().GetByTokenHash(ctx, []byte(fmt.Sprintf("vtoken-%025d", len(tc.offsets)-1)))
					if err != nil || kept == nil {
						t.Fatalf("expected non-expired token to remain, got (%v, %v)", kept, err)
					}
				}
			})
		}
	})

	t.Run("password_reset_tokens", func(t *testing.T) {
		tests := []struct {
			name        string
			offsets     []time.Duration
			wantDeleted int64
			wantRemain  int
		}{
			{name: "empty table", offsets: nil, wantDeleted: 0, wantRemain: 0},
			{name: "expired and boundary deleted, future preserved", offsets: []time.Duration{-time.Minute, 0, time.Minute}, wantDeleted: 2, wantRemain: 1},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, store := setupTestDB(t)
				userID := uuid.New()
				for i, off := range tc.offsets {
					err := store.PasswordResetTokens().Create(ctx, &db.PasswordResetToken{
						TokenHash: []byte(fmt.Sprintf("rtoken-%025d", i)),
						UserID:    userID,
						ExpiresAt: now.Add(off),
						CreatedAt: now.Add(-time.Hour),
					})
					if err != nil {
						t.Fatalf("Create: %v", err)
					}
				}

				deleted, err := store.PasswordResetTokens().DeleteExpired(ctx, now)
				if err != nil {
					t.Fatalf("DeleteExpired: %v", err)
				}
				if deleted != tc.wantDeleted {
					t.Fatalf("deleted = %d, want %d", deleted, tc.wantDeleted)
				}

				if tc.wantRemain > 0 {
					kept, err := store.PasswordResetTokens().GetByTokenHash(ctx, []byte(fmt.Sprintf("rtoken-%025d", len(tc.offsets)-1)))
					if err != nil || kept == nil {
						t.Fatalf("expected non-expired token to remain, got (%v, %v)", kept, err)
					}
				}
			})
		}
	})

	t.Run("two_factor_tokens", func(t *testing.T) {
		tests := []struct {
			name        string
			offsets     []time.Duration
			wantDeleted int64
			wantRemain  int
		}{
			{name: "empty table", offsets: nil, wantDeleted: 0, wantRemain: 0},
			{name: "expired and boundary deleted, future preserved", offsets: []time.Duration{-time.Minute, 0, time.Minute}, wantDeleted: 2, wantRemain: 1},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, store := setupTestDB(t)
				userID := uuid.New()
				for i, off := range tc.offsets {
					err := store.TOTP().CreateTwoFactorToken(ctx, &db.TwoFactorToken{
						TokenHash: []byte(fmt.Sprintf("ttoken-%025d", i)),
						UserID:    userID,
						ExpiresAt: now.Add(off),
					})
					if err != nil {
						t.Fatalf("CreateTwoFactorToken: %v", err)
					}
				}

				deleted, err := store.TOTP().DeleteExpiredTwoFactorTokens(ctx, now)
				if err != nil {
					t.Fatalf("DeleteExpiredTwoFactorTokens: %v", err)
				}
				if deleted != tc.wantDeleted {
					t.Fatalf("deleted = %d, want %d", deleted, tc.wantDeleted)
				}

				if tc.wantRemain > 0 {
					kept, err := store.TOTP().GetTwoFactorToken(ctx, []byte(fmt.Sprintf("ttoken-%025d", len(tc.offsets)-1)))
					if err != nil || kept == nil {
						t.Fatalf("expected non-expired token to remain, got (%v, %v)", kept, err)
					}
				}
			})
		}
	})
}

func TestAuditLogStoreCreateAndList(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	u1, u2 := uuid.New(), uuid.New()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	presetID := uuid.New()

	entries := []*db.AuditLog{
		{ID: presetID, UserID: u1, EventType: "login_success", IPAddress: "127.0.0.1", UserAgent: "agent-a", Metadata: `{"k":1}`, CreatedAt: base},
		{UserID: u1, EventType: "email_updated", IPAddress: "", UserAgent: "", Metadata: "", CreatedAt: base.Add(time.Minute)},
		{UserID: u2, EventType: "login_success", IPAddress: "10.0.0.1", UserAgent: "agent-b", Metadata: "other", CreatedAt: base.Add(2 * time.Minute)},
	}
	for _, e := range entries {
		if err := store.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create audit log: %v", err)
		}
	}
	if entries[0].ID != presetID || entries[0].CreatedAt != base {
		t.Fatalf("preset id/created_at changed: %+v", entries[0])
	}
	if entries[1].ID == uuid.Nil {
		t.Fatal("zero id not auto-filled on caller entry")
	}
	autoFilled := &db.AuditLog{UserID: u2, EventType: "password_changed"}
	if err := store.AuditLogs().Create(ctx, autoFilled); err != nil {
		t.Fatalf("create auto-fill entry: %v", err)
	}
	if autoFilled.ID == uuid.Nil || autoFilled.CreatedAt.IsZero() {
		t.Fatalf("caller entry not auto-filled: %+v", autoFilled)
	}

	uTie := uuid.New()
	tieLow := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	tieHigh := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	tieTime := base.Add(3 * time.Minute)
	for _, id := range []uuid.UUID{tieLow, tieHigh} {
		e := &db.AuditLog{ID: id, UserID: uTie, EventType: "login_success", IPAddress: "192.0.2.1", UserAgent: "agent-tie", Metadata: "tie", CreatedAt: tieTime}
		if err := store.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create tie-break entry: %v", err)
		}
	}

	byUser, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil {
		t.Fatalf("list by user: %v", err)
	}
	if len(byUser) != 2 || byUser[0].EventType != "email_updated" || byUser[1].ID != presetID {
		t.Fatalf("list by user = %+v", byUser)
	}
	if byUser[1].UserID != u1 || byUser[1].EventType != "login_success" || !byUser[1].CreatedAt.Equal(base) || byUser[1].IPAddress != "127.0.0.1" || byUser[1].UserAgent != "agent-a" || byUser[1].Metadata != `{"k":1}` {
		t.Fatalf("round-trip mismatch: %+v", byUser[1])
	}
	if byUser[0].ID != entries[1].ID || byUser[0].UserID != u1 || byUser[0].EventType != "email_updated" || !byUser[0].CreatedAt.Equal(base.Add(time.Minute)) || byUser[0].IPAddress != "" || byUser[0].UserAgent != "" || byUser[0].Metadata != "" {
		t.Fatalf("empty fields did not round-trip: %+v", byUser[0])
	}

	byU2, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u2})
	if err != nil {
		t.Fatalf("list by second user: %v", err)
	}
	if len(byU2) != 2 {
		t.Fatalf("list by second user = %+v; want 2 rows", byU2)
	}
	// Newest first: the auto-filled entry (now), then entries[2] (base+2m).
	if byU2[0].ID != autoFilled.ID || byU2[0].UserID != u2 || byU2[0].EventType != "password_changed" || !byU2[0].CreatedAt.Equal(autoFilled.CreatedAt) || byU2[0].IPAddress != "" || byU2[0].UserAgent != "" || byU2[0].Metadata != "" {
		t.Fatalf("auto-filled row round-trip mismatch: %+v", byU2[0])
	}
	if byU2[1].ID != entries[2].ID || byU2[1].UserID != u2 || byU2[1].EventType != "login_success" || !byU2[1].CreatedAt.Equal(base.Add(2*time.Minute)) || byU2[1].IPAddress != "10.0.0.1" || byU2[1].UserAgent != "agent-b" || byU2[1].Metadata != "other" {
		t.Fatalf("second user row round-trip mismatch: %+v", byU2[1])
	}

	tied, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: uTie})
	if err != nil {
		t.Fatalf("list tie-break user: %v", err)
	}
	if len(tied) != 2 || tied[0].ID != tieHigh || tied[1].ID != tieLow {
		t.Fatalf("equal-timestamp list = %+v; want id-descending tie-break", tied)
	}
	for _, row := range tied {
		if row.UserID != uTie || row.EventType != "login_success" || !row.CreatedAt.Equal(tieTime) || row.IPAddress != "192.0.2.1" || row.UserAgent != "agent-tie" || row.Metadata != "tie" {
			t.Fatalf("tie-break row round-trip mismatch: %+v", row)
		}
	}

	combined, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, EventType: "login_success"})
	if err != nil || len(combined) != 1 || combined[0].ID != presetID {
		t.Fatalf("combined filter = %+v, %v", combined, err)
	}
	window, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Limit: 1, Offset: 1})
	if err != nil || len(window) != 1 || window[0].ID != presetID {
		t.Fatalf("offset window = %+v, %v", window, err)
	}
	pastEnd, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Offset: 100})
	if err != nil || pastEnd == nil || len(pastEnd) != 0 {
		t.Fatalf("offset past end = %v, %v", pastEnd, err)
	}

	if rows, err := store.AuditLogs().List(ctx, db.AuditLogFilter{EventType: "login_success"}); err == nil || rows != nil {
		t.Fatalf("nil-user list = %v, %v; want error and no rows", rows, err)
	} else {
		var ae *autherr.Error
		if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
			t.Fatalf("nil-user list want validation error, got %v", err)
		}
	}
	if err := store.AuditLogs().Create(ctx, nil); err == nil {
		t.Fatal("nil entry create want error")
	} else {
		var ae *autherr.Error
		if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
			t.Fatalf("nil entry create want validation error, got %v", err)
		}
	}
	dup := &db.AuditLog{ID: presetID, UserID: u1, EventType: "login_success"}
	if err := store.AuditLogs().Create(ctx, dup); err == nil {
		t.Fatal("duplicate id create want error")
	}
	afterDup, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil || len(afterDup) != 2 {
		t.Fatalf("after duplicate = %d rows, %v; want 2", len(afterDup), err)
	}
}

func TestMagicLinkTokenStore_ConsumeByHashClaimsAndReadsInOneTransaction(t *testing.T) {
	database, store := setupTestDB(t)
	ctx := context.Background()

	var updatePool, readPool gormdriver.ConnPool
	const updateCB, readCB = "test:capture_magic_link_update", "test:capture_magic_link_read"
	if err := database.Callback().Update().After("gorm:update").Register(updateCB, func(tx *gormdriver.DB) {
		if tx.Statement.Table == "magic_link_tokens" {
			updatePool = tx.Statement.ConnPool
		}
	}); err != nil {
		t.Fatalf("register update callback: %v", err)
	}
	if err := database.Callback().Query().After("gorm:query").Register(readCB, func(tx *gormdriver.DB) {
		if tx.Statement.Table == "magic_link_tokens" {
			readPool = tx.Statement.ConnPool
		}
	}); err != nil {
		t.Fatalf("register query callback: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Callback().Update().Remove(updateCB)
		_ = database.Callback().Query().Remove(readCB)
	})

	userID := uuid.New()
	tokenHash := []byte("magic-link-token-hash-32-bytes!")
	if err := store.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	tok, err := store.MagicLinkTokens().ConsumeByHash(ctx, tokenHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("ConsumeByHash: %v", err)
	}
	if tok == nil || tok.UserID != userID {
		t.Fatalf("ConsumeByHash returned %+v", tok)
	}
	if _, ok := updatePool.(*sql.Tx); !ok {
		t.Fatalf("claim UPDATE ran outside a transaction: %T", updatePool)
	}
	if _, ok := readPool.(*sql.Tx); !ok {
		t.Fatalf("claimed-row SELECT ran outside a transaction: %T", readPool)
	}
	if updatePool != readPool {
		t.Fatal("claim UPDATE and claimed-row SELECT ran in different transactions")
	}
}

func TestMagicLinkTokenStore_ConsumeByHashIsSingleUse(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	tokenHash := []byte("single-use-magic-link-token-hash!")
	if err := store.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, tokenHash, time.Now().UTC()); err != nil {
		t.Fatalf("first ConsumeByHash: %v", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, tokenHash, time.Now().UTC()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("second ConsumeByHash = %v, want ErrNotFound", err)
	}
}

func TestMagicLinkTokenStore_DeleteByHashRemovesOnlyTarget(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	userID := uuid.New()
	targetHash := []byte("target-magic-link-token-hash-32b")
	otherHash := []byte("other-magic-link-token-hash-32-b")
	for _, hash := range [][]byte{targetHash, otherHash} {
		if err := store.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
			ID:        uuid.New(),
			UserID:    userID,
			TokenHash: hash,
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		}); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	if err := store.MagicLinkTokens().DeleteByHash(ctx, targetHash); err != nil {
		t.Fatalf("DeleteByHash: %v", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, targetHash, time.Now().UTC()); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("target ConsumeByHash = %v, want ErrNotFound", err)
	}
	if _, err := store.MagicLinkTokens().ConsumeByHash(ctx, otherHash, time.Now().UTC()); err != nil {
		t.Fatalf("other ConsumeByHash: %v", err)
	}
}

func TestMagicLinkTokenStore_BindsEmail(t *testing.T) {
	_, store := setupTestDB(t)
	ctx := context.Background()
	tokenHash := []byte("address-bound-magic-link-hash!")
	if err := store.MagicLinkTokens().Create(ctx, &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		Email:     "bound@example.com",
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	tok, err := store.MagicLinkTokens().ConsumeByHash(ctx, tokenHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("ConsumeByHash: %v", err)
	}
	if tok.Email != "bound@example.com" {
		t.Fatalf("Email = %q, want bound@example.com", tok.Email)
	}
}
