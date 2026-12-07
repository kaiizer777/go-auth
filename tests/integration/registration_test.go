//go:build integration

package integration

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/db"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
	"github.com/kaiizer777/go-auth/email"
)

func TestRegistration_PersistenceAndDefaults(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var rawToken string
	_ = rawToken
	cfg.DisableAsyncEmailDispatch = true
	cfg.SendVerificationEmail = func(_ context.Context, p email.VerificationEmailPayload) error {
		mu.Lock()
		rawToken = p.Token
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	ctx := context.Background()

	// 1. Successful Signup
	user, err := authInst.Auth.Signup(ctx, auth.SignupRequest{
		Email:    "tester@example.com",
		Password: "SuperSecurePassword123!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}
	if user == nil {
		t.Fatal("expected created user, got nil")
	}
	if user.ID == uuid.Nil {
		t.Fatal("expected non-nil UUID for user")
	}
	if user.Email != "tester@example.com" {
		t.Fatalf("expected email tester@example.com, got %s", user.Email)
	}
	mu.Lock()
	capturedToken := rawToken
	mu.Unlock()
	if capturedToken == "" {
		t.Fatal("expected non-empty verification rawToken")
	}

	// Verify persistence in PG
	var dbUser db.User
	if err := database.Where("id = ?", user.ID).First(&dbUser).Error; err != nil {
		t.Fatalf("failed to query created user in DB: %v", err)
	}
	if dbUser.EmailVerified {
		t.Fatal("expected email_verified to be false initially")
	}

	// Verify DB-level DEFAULT uuid_generate_v4() when inserting without Go UUID
	var rawIDStr string
	err = database.Raw(`
		INSERT INTO users (email, password_hash, email_verified) 
		VALUES ('dbdefault@example.com', 'dummyhash', false) 
		RETURNING id
	`).Scan(&rawIDStr).Error
	if err != nil {
		t.Fatalf("inserting user with default UUID failed: %v", err)
	}
	parsedUUID, err := uuid.Parse(rawIDStr)
	if err != nil || parsedUUID == uuid.Nil {
		t.Fatalf("expected database DEFAULT uuid_generate_v4() to produce valid UUID, got: %s", rawIDStr)
	}
}

func TestRegistration_CaseInsensitiveUniqueEmailAndAntiEnumeration(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var rawToken string
	var emailCount int
	cfg.DisableAsyncEmailDispatch = true
	cfg.SendVerificationEmail = func(_ context.Context, p email.VerificationEmailPayload) error {
		mu.Lock()
		rawToken = p.Token
		emailCount++
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	ctx := context.Background()

	// 1. Initial signup
	user1, err := authInst.Auth.Signup(ctx, auth.SignupRequest{
		Email:    "Alice@Example.COM",
		Password: "Password12345!",
	})
	if err != nil {
		t.Fatalf("initial signup failed: %v", err)
	}
	mu.Lock()
	tok1 := rawToken
	rawToken = ""
	mu.Unlock()
	if user1 == nil || tok1 == "" {
		t.Fatal("expected successful initial signup")
	}

	// 2. Duplicate signup with different casing -> triggers LOWER(email) unique index
	// Must return (nil, nil) anti-enumeration silent success
	user2, err := authInst.Auth.Signup(ctx, auth.SignupRequest{
		Email:    "alice@example.com",
		Password: "Password12345!",
	})
	if err != nil {
		t.Fatalf("duplicate signup returned error: %v", err)
	}
	if user2 != nil {
		t.Fatalf("expected nil user for anti-enumeration silent success, got %+v", user2)
	}
	mu.Lock()
	gotEmailCount := emailCount
	gotDupToken := rawToken
	mu.Unlock()
	if gotEmailCount != 1 || gotDupToken != "" {
		t.Fatalf("expected no verification email on duplicate signup, got count=%d token=%q", gotEmailCount, gotDupToken)
	}
}

func TestRegistration_ConcurrentDuplicateRace(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	var mu sync.Mutex
	var rawToken string
	cfg.DisableAsyncEmailDispatch = true
	cfg.SendVerificationEmail = func(_ context.Context, p email.VerificationEmailPayload) error {
		mu.Lock()
		rawToken = p.Token
		mu.Unlock()
		return nil
	}

	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}
	defer func() {
		if err := authInst.Close(); err != nil {
			t.Errorf("authInst.Close failed: %v", err)
		}
	}()

	const concurrency = 8
	var wg sync.WaitGroup
	var successCreatedCount atomic.Int32
	var silentSuccessCount atomic.Int32
	var errorCount atomic.Int32

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Vary casing across concurrent callers
			emailVariant := "raceUser@Example.com"
			if idx%2 == 1 {
				emailVariant = "RACEUSER@example.com"
			}

			user, err := authInst.Auth.Signup(context.Background(), auth.SignupRequest{
				Email:    emailVariant,
				Password: "RacePassword123!",
			})
			if err != nil {
				errorCount.Add(1)
				return
			}
			if user != nil {
				successCreatedCount.Add(1)
			} else {
				silentSuccessCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	if errorCount.Load() > 0 {
		t.Fatalf("expected 0 errors under concurrent registration, got %d", errorCount.Load())
	}
	if successCreatedCount.Load() != 1 {
		t.Fatalf("expected exactly 1 user created under race, got %d", successCreatedCount.Load())
	}
	if silentSuccessCount.Load() != concurrency-1 {
		t.Fatalf("expected %d silent successes, got %d", concurrency-1, silentSuccessCount.Load())
	}
	mu.Lock()
	tok := rawToken
	mu.Unlock()
	if tok == "" {
		t.Fatal("expected verification token for created user")
	}

	// Verify only 1 row exists in DB
	var count int64
	if err := database.Model(&db.User{}).Where("LOWER(email) = LOWER(?)", "raceuser@example.com").Count(&count).Error; err != nil {
		t.Fatalf("counting users failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 row in DB, found %d", count)
	}
}
