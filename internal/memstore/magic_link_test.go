package memstore_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

func TestMagicLinkTokenStore_CreateAndConsume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memstore.New()
	ml := store.MagicLinkTokens()

	now := time.Now().UTC().Truncate(time.Second)
	hash := sha256.Sum256([]byte("secret-token"))
	tok := &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		TokenHash: hash[:],
		ExpiresAt: now.Add(15 * time.Minute),
	}

	if err := ml.Create(ctx, tok); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := ml.Create(ctx, tok); !errors.Is(err, autherr.ErrDuplicateKey) {
		t.Fatalf("duplicate Create: got %v, want ErrDuplicateKey", err)
	}
	if err := ml.Create(ctx, &db.MagicLinkToken{}); err == nil {
		t.Fatal("empty Create: expected error, got nil")
	}

	consumed, err := ml.ConsumeByHash(ctx, hash[:], now)
	if err != nil {
		t.Fatalf("ConsumeByHash failed: %v", err)
	}
	if consumed.ID != tok.ID || consumed.UserID != tok.UserID {
		t.Fatalf("consumed token mismatch: got %+v, want %+v", consumed, tok)
	}
	if consumed.ConsumedAt == nil || !consumed.ConsumedAt.Equal(now) {
		t.Fatalf("ConsumedAt = %v, want %v", consumed.ConsumedAt, now)
	}

	if _, err := ml.ConsumeByHash(ctx, hash[:], now.Add(time.Second)); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("replay ConsumeByHash: got %v, want ErrNotFound", err)
	}
	if _, err := ml.ConsumeByHash(ctx, nil, now); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("nil hash ConsumeByHash: got %v, want ErrNotFound", err)
	}
}

func TestMagicLinkTokenStore_ExpiredAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memstore.New()
	ml := store.MagicLinkTokens()

	now := time.Now().UTC().Truncate(time.Second)
	userA := uuid.New()
	userB := uuid.New()

	expiredHash := sha256.Sum256([]byte("expired"))
	validAHash := sha256.Sum256([]byte("valid-a"))
	validBHash := sha256.Sum256([]byte("valid-b"))

	for _, tok := range []*db.MagicLinkToken{
		{ID: uuid.New(), UserID: userA, TokenHash: expiredHash[:], ExpiresAt: now.Add(-time.Minute)},
		{ID: uuid.New(), UserID: userA, TokenHash: validAHash[:], ExpiresAt: now.Add(10 * time.Minute)},
		{ID: uuid.New(), UserID: userB, TokenHash: validBHash[:], ExpiresAt: now.Add(10 * time.Minute)},
	} {
		if err := ml.Create(ctx, tok); err != nil {
			t.Fatalf("Create failed: %v", err)
		}
	}

	if _, err := ml.ConsumeByHash(ctx, expiredHash[:], now); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expired ConsumeByHash: got %v, want ErrNotFound", err)
	}

	n, err := ml.DeleteExpired(ctx, now)
	if err != nil {
		t.Fatalf("DeleteExpired failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("DeleteExpired count = %d, want 1", n)
	}

	if err := ml.DeleteByUserID(ctx, userA); err != nil {
		t.Fatalf("DeleteByUserID failed: %v", err)
	}
	if _, err := ml.ConsumeByHash(ctx, validAHash[:], now); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("userA token should be deleted, got %v", err)
	}
	if _, err := ml.ConsumeByHash(ctx, validBHash[:], now); err != nil {
		t.Fatalf("userB token should remain, got %v", err)
	}
}

func TestMagicLinkTokenStore_ConcurrentConsume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memstore.New()
	ml := store.MagicLinkTokens()

	now := time.Now().UTC()
	hash := sha256.Sum256([]byte("race-token"))
	if err := ml.Create(ctx, &db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		TokenHash: hash[:],
		ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	const goroutines = 16
	var wg sync.WaitGroup
	wg.Add(goroutines)
	results := make(chan error, goroutines)

	for range goroutines {
		go func() {
			defer wg.Done()
			_, err := ml.ConsumeByHash(ctx, hash[:], now)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	var successes int
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent ConsumeByHash successes = %d, want 1", successes)
	}
}

func TestMagicLinkToken_LogValueRedactsHash(t *testing.T) {
	t.Parallel()
	tok := db.MagicLinkToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		TokenHash: []byte("super-secret-hash-bytes"),
		ExpiresAt: time.Now().UTC(),
	}
	val := tok.LogValue()
	if val.Kind() != slog.KindGroup {
		t.Fatalf("LogValue kind = %v, want Group", val.Kind())
	}
	rendered := val.String()
	if strings.Contains(rendered, "super-secret-hash-bytes") {
		t.Fatal("LogValue leaked TokenHash")
	}
	if !strings.Contains(rendered, "[REDACTED]") {
		t.Fatal("LogValue missing [REDACTED]")
	}
}
