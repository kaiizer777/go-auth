//go:build integration

package integration

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

func TestSessions_PersistenceAndForeignKeyCascade(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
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

	// 1. Create a user
	user, err := authInst.AuthService().Signup(ctx, auth.SignupRequest{
		Email:    "session-owner@example.com",
		Password: "InitialPassword123!",
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	// 2. Insert active session record in PostgreSQL sessions table
	_, sessionTokenHash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	sessionHashHex := hex.EncodeToString(sessionTokenHash[:])

	session := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            sessionHashHex,
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}

	if err := database.Create(&session).Error; err != nil {
		t.Fatalf("failed to insert session: %v", err)
	}

	// 3. Query session back
	var queriedSession db.Session
	if err := database.Where("id_hash = ?", sessionHashHex).First(&queriedSession).Error; err != nil {
		t.Fatalf("failed to query session by id_hash: %v", err)
	}
	if queriedSession.UserID != user.ID {
		t.Fatalf("expected user ID %s, got %s", user.ID, queriedSession.UserID)
	}

	// 4. Unique id_hash constraint check: inserting another session with identical id_hash must fail
	duplicateSession := db.Session{
		ID:                uuid.New(),
		UserID:            user.ID,
		IDHash:            sessionHashHex,
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := database.Create(&duplicateSession).Error; err == nil {
		t.Fatal("expected duplicate session id_hash insertion to fail unique constraint, got nil")
	}

	// 5. Foreign Key CASCADE deletion: deleting user must automatically delete dependent sessions
	if err := database.Where("id = ?", user.ID).Delete(&db.User{}).Error; err != nil {
		t.Fatalf("failed to delete user: %v", err)
	}

	var sessionCount int64
	if err := database.Model(&db.Session{}).Where("user_id = ?", user.ID).Count(&sessionCount).Error; err != nil {
		t.Fatalf("counting sessions after user deletion failed: %v", err)
	}
	if sessionCount != 0 {
		t.Fatalf("expected 0 sessions after user cascade delete, found %d", sessionCount)
	}
}

func TestSessions_LogoutContract(t *testing.T) {
	database, cfg := setupDB(t)

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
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

	// Verify Logout contract (stubbed for Phase 4 session management, returns nil)
	if err := authInst.AuthService().Logout(ctx, "session-id-12345"); err != nil {
		t.Fatalf("Logout returned unexpected error: %v", err)
	}
}
