package memstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
)

func assertErrCode(t *testing.T, err error, want autherr.Code) {
	t.Helper()
	var appErr *autherr.Error
	if !errors.As(err, &appErr) || appErr.Code() != want {
		t.Fatalf("expected error code %s, got %v", want, err)
	}
}

func TestWebAuthnStoreCredentials(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := New().WebAuthn()
	userID := uuid.New()

	cred := &db.WebAuthnCredential{
		UserID:       userID,
		CredentialID: []byte("cred-1"),
		PublicKey:    []byte("pk-1"),
		SignCount:    1,
		Transports:   []string{"internal"},
		Name:         "MacBook",
	}
	if err := store.CreateCredential(ctx, cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	assertErrCode(t, store.CreateCredential(ctx, cred), autherr.CodeWebAuthnCredentialExists)

	got, err := store.GetCredentialByID(ctx, []byte("cred-1"))
	if err != nil {
		t.Fatalf("GetCredentialByID: %v", err)
	}
	if got.Name != "MacBook" || got.SignCount != 1 {
		t.Fatalf("unexpected credential: %+v", got)
	}

	if err := store.UpdateSignCount(ctx, []byte("cred-1"), 5, true); err != nil {
		t.Fatalf("UpdateSignCount: %v", err)
	}
	got, _ = store.GetCredentialByID(ctx, []byte("cred-1"))
	if got.SignCount != 5 || !got.CloneWarning {
		t.Fatalf("expected updated sign count 5 and clone warning, got %+v", got)
	}

	list, err := store.ListCredentialsByUserID(ctx, userID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCredentialsByUserID: len=%d err=%v", len(list), err)
	}

	assertErrCode(t, store.DeleteCredential(ctx, uuid.New(), got.ID), autherr.CodeWebAuthnCredentialNotFound)
	if err := store.DeleteCredential(ctx, userID, got.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
}

func TestWebAuthnStoreChallengeSingleUseAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := New().WebAuthn()
	now := time.Now().UTC()

	ch := &db.WebAuthnChallenge{
		Challenge:   "ch-1",
		Ceremony:    "registration",
		SessionData: []byte(`{"challenge":"ch-1"}`),
		ExpiresAt:   now.Add(5 * time.Minute),
	}
	if err := store.CreateChallenge(ctx, ch); err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	// Wrong ceremony fails and consumes/leaves invalid
	_, err := store.ConsumeChallenge(ctx, "ch-1", "authentication", now)
	assertErrCode(t, err, autherr.CodeWebAuthnChallengeInvalid)

	got, err := store.ConsumeChallenge(ctx, "ch-1", "registration", now)
	if err != nil || got.Challenge != "ch-1" {
		t.Fatalf("ConsumeChallenge: got=%+v err=%v", got, err)
	}

	// Replay fails
	_, err = store.ConsumeChallenge(ctx, "ch-1", "registration", now)
	assertErrCode(t, err, autherr.CodeWebAuthnChallengeInvalid)

	// Expired challenge fails
	expired := &db.WebAuthnChallenge{
		Challenge: "ch-exp",
		Ceremony:  "authentication",
		ExpiresAt: now.Add(-time.Second),
	}
	if err := store.CreateChallenge(ctx, expired); err != nil {
		t.Fatalf("CreateChallenge expired: %v", err)
	}
	_, err = store.ConsumeChallenge(ctx, "ch-exp", "authentication", now)
	assertErrCode(t, err, autherr.CodeWebAuthnChallengeExpired)
}

func TestWebAuthnInvariants(t *testing.T) {
	s := New()
	ctx := context.Background()
	uid := uuid.New()
	if err := s.Users().Create(ctx, &db.User{ID: uid, Email: "wa@example.com"}); err != nil {
		t.Fatalf("Users.Create: %v", err)
	}
	credID := uuid.New()
	cred := &db.WebAuthnCredential{
		ID:           credID,
		UserID:       uid,
		CredentialID: []byte("cred-dup-uuid"),
		PublicKey:    []byte("pk"),
		SignCount:    5,
	}
	if err := s.WebAuthn().CreateCredential(ctx, cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	// Duplicate UUID rejected.
	err := s.WebAuthn().CreateCredential(ctx, &db.WebAuthnCredential{
		ID:           credID,
		UserID:       uid,
		CredentialID: []byte("other-cred-id"),
		PublicKey:    []byte("pk"),
	})
	assertErrCode(t, err, autherr.CodeWebAuthnCredentialExists)

	// Sticky CloneWarning and monotonic SignCount.
	if err := s.WebAuthn().UpdateSignCount(ctx, []byte("cred-dup-uuid"), 10, true); err != nil {
		t.Fatalf("UpdateSignCount(10, true): %v", err)
	}
	if err := s.WebAuthn().UpdateSignCount(ctx, []byte("cred-dup-uuid"), 3, false); err != nil {
		t.Fatalf("UpdateSignCount(3, false): %v", err)
	}
	got, err := s.WebAuthn().GetCredentialByID(ctx, []byte("cred-dup-uuid"))
	if err != nil {
		t.Fatalf("GetCredentialByID: %v", err)
	}
	if got.SignCount != 10 || !got.CloneWarning {
		t.Fatalf("got SignCount=%d CloneWarning=%v; want 10, true", got.SignCount, got.CloneWarning)
	}

	// Duplicate live challenge rejected.
	now := time.Now().UTC()
	ch := &db.WebAuthnChallenge{
		Challenge: "live-ch",
		UserID:    &uid,
		Ceremony:  "registration",
		ExpiresAt: now.Add(time.Minute),
	}
	if err := s.WebAuthn().CreateChallenge(ctx, ch); err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}
	err = s.WebAuthn().CreateChallenge(ctx, ch)
	assertErrCode(t, err, autherr.CodeWebAuthnChallengeInvalid)

	// DeleteUser cascades WebAuthn credentials and challenges.
	if err := s.Users().Delete(ctx, uid); err != nil {
		t.Fatalf("Users.Delete: %v", err)
	}
	creds, err := s.WebAuthn().ListCredentialsByUserID(ctx, uid)
	if err != nil {
		t.Fatalf("ListCredentialsByUserID: %v", err)
	}
	if len(creds) != 0 {
		t.Fatalf("expected 0 credentials after DeleteUser, got %d", len(creds))
	}
	_, err = s.WebAuthn().ConsumeChallenge(ctx, "live-ch", "registration", now)
	assertErrCode(t, err, autherr.CodeWebAuthnChallengeInvalid)
}
