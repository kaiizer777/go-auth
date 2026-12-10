package totp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
)

// rotatedKeyring is the post-rotation ring: k2 encrypts, the old hex key stays
// available under kid "legacy".
func rotatedKeyring(t *testing.T) string {
	t.Helper()

	raw, err := hex.DecodeString(validTestHexKey())
	if err != nil {
		t.Fatalf("decode hex key: %v", err)
	}
	return testKeyringSpec("k2", 0x42) + "," + legacyKeyID + ":" + base64.StdEncoding.EncodeToString(raw)
}

func seedSecret(t *testing.T, store db.Store, email string, blob []byte, enabled bool) *db.TOTPSecret {
	t.Helper()

	user := createTestUser(t, store, email, true)
	return seedSecretFor(t, store, user.ID, blob, enabled)
}

func seedSecretFor(t *testing.T, store db.Store, userID uuid.UUID, blob []byte, enabled bool) *db.TOTPSecret {
	t.Helper()

	record := &db.TOTPSecret{
		ID:              uuid.New(),
		UserID:          userID,
		EncryptedSecret: blob,
		BackupCodes:     []byte("[]"),
		Enabled:         enabled,
	}
	if err := store.TOTP().CreateSecret(context.Background(), record); err != nil {
		t.Fatalf("seed secret for %s: %v", userID, err)
	}
	return record
}

func storedBlob(t *testing.T, store db.Store, userID uuid.UUID) []byte {
	t.Helper()

	record, err := store.TOTP().GetSecretByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("load secret for %s: %v", userID, err)
	}
	return record.EncryptedSecret
}

func storedHint(t *testing.T, store db.Store, secretID uuid.UUID) string {
	t.Helper()

	rows, err := store.TOTP().ListSecretsForRewrap(context.Background(), uuid.Nil, 1000)
	if err != nil {
		t.Fatalf("read secret_kid: %v", err)
	}
	for _, r := range rows {
		if r.ID == secretID {
			return r.SecretKid
		}
	}
	t.Fatalf("secret %s not found", secretID)
	return ""
}

func TestRewrapSecrets_LegacyRowsFailClosed(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)
	legacyBlob := readLegacyFixture(t, "legacy_secret.hex")
	braceBlob := readLegacyFixture(t, "legacy_secret_brace.hex")

	enabledRow := seedSecret(t, store, "rewrap-enabled@example.com", legacyBlob, true)
	pendingRow := seedSecret(t, store, "rewrap-pending@example.com", braceBlob, false)

	cfg := config.TOTPConfig{EncryptionKey: validTestHexKey()}
	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), cfg, nil)
	if err == nil {
		t.Fatal("RewrapSecrets opened a non-envelope row")
	}
	if rewritten != 0 {
		t.Fatalf("rewritten = %d, want 0", rewritten)
	}

	// Neither row was rewritten, and neither opens for any owner.
	if got := storedBlob(t, store, enabledRow.UserID); !bytes.Equal(got, legacyBlob) {
		t.Fatal("enabled non-envelope row was modified")
	}
	if got := storedBlob(t, store, pendingRow.UserID); !bytes.Equal(got, braceBlob) {
		t.Fatal("pending non-envelope row was modified")
	}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	for _, row := range []*db.TOTPSecret{enabledRow, pendingRow} {
		if _, err := crypt.Decrypt(row.UserID, storedBlob(t, store, row.UserID)); err == nil {
			t.Fatalf("row %s opens for its owner", row.ID)
		}
		if _, err := crypt.Decrypt(uuid.New(), storedBlob(t, store, row.UserID)); err == nil {
			t.Fatalf("row %s opens for another user", row.ID)
		}
	}
}

func TestRewrapSecrets_IsIdempotent(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	oldCrypto, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto(old): %v", err)
	}
	user := createTestUser(t, store, "rewrap-idempotent@example.com", true)
	envelope, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal under retired kid: %v", err)
	}
	row := seedSecretFor(t, store, user.ID, envelope, true)

	cfg := config.TOTPConfig{Keyring: rotatedKeyring(t)}
	if _, err := RewrapSecrets(context.Background(), store.TOTP(), cfg, nil); err != nil {
		t.Fatalf("first RewrapSecrets: %v", err)
	}
	afterFirst := storedBlob(t, store, row.UserID)

	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), cfg, nil)
	if err != nil {
		t.Fatalf("second RewrapSecrets: %v", err)
	}
	if rewritten != 0 {
		t.Fatalf("second run rewrote %d rows, want 0", rewritten)
	}
	if !bytes.Equal(storedBlob(t, store, row.UserID), afterFirst) {
		t.Fatal("second run rewrote the ciphertext")
	}
}

func TestRewrapSecrets_RotatesRetiredKid(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	oldCrypto, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto(old): %v", err)
	}
	if oldCrypto.ActiveKeyID() != legacyKeyID {
		t.Fatalf("old active kid = %q", oldCrypto.ActiveKeyID())
	}

	user := createTestUser(t, store, "rewrap-rotated@example.com", true)
	envelope, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal under retired kid: %v", err)
	}
	rotatedRow := seedSecretFor(t, store, user.ID, envelope, true)

	rotatedCfg := config.TOTPConfig{Keyring: rotatedKeyring(t)}
	rotated, err := NewCrypto(rotatedCfg)
	if err != nil {
		t.Fatalf("NewCrypto(rotated): %v", err)
	}
	if rotated.ActiveKeyID() != "k2" {
		t.Fatalf("rotated active kid = %q, want k2", rotated.ActiveKeyID())
	}

	// The retired kid still opens before the sweep runs.
	if _, err := rotated.Decrypt(user.ID, envelope); err != nil {
		t.Fatalf("retired kid does not open a stored envelope: %v", err)
	}

	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), rotatedCfg, nil)
	if err != nil {
		t.Fatalf("RewrapSecrets: %v", err)
	}
	if rewritten != 1 {
		t.Fatalf("rewritten = %d, want 1", rewritten)
	}

	blob := storedBlob(t, store, user.ID)
	if kid, ok := rotated.EnvelopeKeyID(blob); !ok || kid != "k2" {
		t.Fatalf("rewritten row = (kid %q, envelope %v), want k2", kid, ok)
	}
	if hint := storedHint(t, store, rotatedRow.ID); hint != "k2" {
		t.Errorf("rewritten row hint = %q, want k2", hint)
	}
	plaintext, err := rotated.Decrypt(user.ID, blob)
	if err != nil || string(plaintext) != legacyFixtureSecret {
		t.Fatalf("rewritten row = (%q, %v)", plaintext, err)
	}

	// The key parked under the retired kid still opens rows this sweep has not
	// touched, which is what makes a partially drained rotation safe.
	late, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal under retired kid: %v", err)
	}
	if _, err := rotated.Decrypt(user.ID, late); err != nil {
		t.Fatalf("retired kid no longer opens unrewrapped rows: %v", err)
	}
}

func TestRewrapSecrets_SkipsRowsAlreadyOnActiveKid(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	cfg := config.TOTPConfig{EncryptionKey: validTestHexKey()}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	user := createTestUser(t, store, "rewrap-skip@example.com", true)
	sealed, err := crypt.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	row := seedSecretFor(t, store, user.ID, sealed, true)

	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), cfg, nil)
	if err != nil {
		t.Fatalf("RewrapSecrets: %v", err)
	}
	if rewritten != 0 {
		t.Fatalf("rewritten = %d, want 0 for a row already on the active kid", rewritten)
	}
	if !bytes.Equal(storedBlob(t, store, row.UserID), sealed) {
		t.Fatal("row on the active kid was rewritten")
	}
}

func TestRewrapSecrets_CorruptRowClaimingActiveKidAborts(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	cfg := config.TOTPConfig{EncryptionKey: validTestHexKey()}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	user := createTestUser(t, store, "rewrap-corrupt-kid@example.com", true)
	sealed, err := crypt.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	corrupt := corruptSealedCiphertext(t, sealed)
	row := seedSecretFor(t, store, user.ID, corrupt, true)

	// The claim names the active kid, yet the blob no longer authenticates.
	if kid, ok := crypt.EnvelopeKeyID(corrupt); !ok || kid != crypt.ActiveKeyID() {
		t.Fatalf("corrupt row kid = (%q, %v), want the active kid", kid, ok)
	}
	if _, err := crypt.Decrypt(user.ID, corrupt); err == nil {
		t.Fatal("corrupt row still opens")
	}

	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), cfg, nil)
	if err == nil {
		t.Fatal("RewrapSecrets skipped a corrupt row claiming the active kid")
	}
	if rewritten != 0 {
		t.Fatalf("rewritten = %d, want 0", rewritten)
	}
	if !strings.Contains(err.Error(), row.UserID.String()) {
		t.Errorf("error does not name the failing owner: %v", err)
	}
	if !bytes.Equal(storedBlob(t, store, row.UserID), corrupt) {
		t.Fatal("corrupt row was modified")
	}
}

// corruptSealedCiphertext keeps the envelope structurally valid and its kid
// claim intact, but flips a ciphertext bit so it can no longer be opened.
func corruptSealedCiphertext(t *testing.T, envelope []byte) []byte {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(envelope, &doc); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	ct, ok := doc["ct"].(string)
	if !ok {
		t.Fatalf("envelope has no ct field: %s", envelope)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(ct)
	if err != nil || len(raw) == 0 {
		t.Fatalf("decode ct: %v", err)
	}
	raw[0] ^= 0xff
	doc["ct"] = base64.RawURLEncoding.EncodeToString(raw)

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return out
}

func TestRewrapSecrets_UnopenableRowAbortsAndPreservesBytes(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	cfg := config.TOTPConfig{EncryptionKey: validTestHexKey()}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}

	broken := []byte("not-a-secret-blob")
	brokenRow := seedSecret(t, store, "rewrap-broken@example.com", broken, true)

	goodUser := createTestUser(t, store, "rewrap-good@example.com", true)
	goodEnvelope, err := crypt.Encrypt(goodUser.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal good row: %v", err)
	}
	goodRow := seedSecretFor(t, store, goodUser.ID, goodEnvelope, true)

	_, err = RewrapSecrets(context.Background(), store.TOTP(), cfg, nil)
	if err == nil {
		t.Fatal("RewrapSecrets succeeded despite an unopenable row")
	}
	if !strings.Contains(err.Error(), brokenRow.UserID.String()) {
		t.Errorf("error does not name the failing owner: %v", err)
	}

	if !bytes.Equal(storedBlob(t, store, brokenRow.UserID), broken) {
		t.Fatal("unopenable row was modified")
	}

	// The readable row stays readable after the aborted run.
	goodBlob := storedBlob(t, store, goodRow.UserID)
	if _, openErr := crypt.Decrypt(goodRow.UserID, goodBlob); openErr != nil {
		t.Fatalf("row left by the aborted run is unreadable: %v", openErr)
	}
}

func TestRewrapSecrets_ResumesAfterCancellation(t *testing.T) {
	t.Parallel()

	base := setupTestStore(t)

	oldCrypto, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto(old): %v", err)
	}

	seeded := make(map[uuid.UUID][]byte, 3)
	rows := make([]*db.TOTPSecret, 0, 3)
	for _, email := range []string{
		"rewrap-cancel-1@example.com",
		"rewrap-cancel-2@example.com",
		"rewrap-cancel-3@example.com",
	} {
		user := createTestUser(t, base, email, true)
		envelope, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
		if err != nil {
			t.Fatalf("seal retired-kid row: %v", err)
		}
		seeded[user.ID] = envelope
		rows = append(rows, seedSecretFor(t, base, user.ID, envelope, true))
	}

	cfg := config.TOTPConfig{Keyring: rotatedKeyring(t)}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	interrupted := &cancelAfterWriteStore{inner: base.TOTP(), cancel: cancel, remaining: 1}
	rewritten, err := rewrapSecrets(ctx, interrupted, crypt, 1, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted run error = %v, want context.Canceled", err)
	}
	if rewritten != 1 {
		t.Fatalf("interrupted run rewrote %d rows, want 1", rewritten)
	}

	migratedAfterInterrupt := make(map[uuid.UUID][]byte, len(rows))
	for _, row := range rows {
		migratedAfterInterrupt[row.UserID] = storedBlob(t, base, row.UserID)
	}

	rewritten, err = RewrapSecrets(context.Background(), base.TOTP(), cfg, nil)
	if err != nil {
		t.Fatalf("resumed RewrapSecrets: %v", err)
	}
	if rewritten != len(rows)-1 {
		t.Fatalf("resumed run rewrote %d rows, want %d", rewritten, len(rows)-1)
	}
	for _, row := range rows {
		blob := storedBlob(t, base, row.UserID)
		if kid, ok := crypt.EnvelopeKeyID(blob); !ok || kid != "k2" {
			t.Fatalf("row %s not migrated: (kid %q, envelope %v)", row.ID, kid, ok)
		}
		plaintext, err := crypt.Decrypt(row.UserID, blob)
		if err != nil || string(plaintext) != legacyFixtureSecret {
			t.Fatalf("row %s = (%q, %v)", row.ID, plaintext, err)
		}
		// A row the interrupted run had already migrated must not be sealed again.
		if before := migratedAfterInterrupt[row.UserID]; !bytes.Equal(before, seeded[row.UserID]) && !bytes.Equal(before, blob) {
			t.Fatalf("row %s was sealed twice by the resume", row.ID)
		}
	}
}

func TestRewrapSecrets_CASMissSkips(t *testing.T) {
	t.Parallel()

	base := setupTestStore(t)

	oldCrypto, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto(old): %v", err)
	}
	user := createTestUser(t, base, "rewrap-cas@example.com", true)
	envelope, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
	if err != nil {
		t.Fatalf("seal retired-kid row: %v", err)
	}
	row := seedSecretFor(t, base, user.ID, envelope, true)

	cfg := config.TOTPConfig{Keyring: rotatedKeyring(t)}
	rewritten, err := RewrapSecrets(context.Background(), &casMissStore{inner: base.TOTP()}, cfg, nil)
	if err != nil {
		t.Fatalf("RewrapSecrets: %v", err)
	}
	if rewritten != 0 {
		t.Fatalf("rewritten = %d, want 0 on a CAS miss", rewritten)
	}
	if !bytes.Equal(storedBlob(t, base, row.UserID), envelope) {
		t.Fatal("CAS miss still modified the row")
	}
}

func TestRewrapSecrets_NoRows(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	rewritten, err := RewrapSecrets(context.Background(), store.TOTP(), config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil)
	if err != nil {
		t.Fatalf("RewrapSecrets: %v", err)
	}
	if rewritten != 0 {
		t.Fatalf("rewritten = %d, want 0", rewritten)
	}
}

func TestRewrapSecrets_RequiresConfiguredKeys(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	if _, err := RewrapSecrets(context.Background(), store.TOTP(), config.TOTPConfig{}, nil); !errors.Is(err, autherr.ErrTOTPEncryptionKeyInvalid) {
		t.Fatalf("RewrapSecrets without a key error = %v, want ErrTOTPEncryptionKeyInvalid", err)
	}
}

func TestRewrapSecrets_BatchBoundary(t *testing.T) {
	t.Parallel()

	store := setupTestStore(t)

	oldCrypto, err := NewCrypto(config.TOTPConfig{EncryptionKey: validTestHexKey()})
	if err != nil {
		t.Fatalf("NewCrypto(old): %v", err)
	}

	const rows = 4
	seeded := make([]*db.TOTPSecret, 0, rows)
	for i := 0; i < rows; i++ {
		user := createTestUser(t, store, "rewrap-batch-"+uuid.New().String()+"@example.com", true)
		envelope, err := oldCrypto.Encrypt(user.ID, []byte(legacyFixtureSecret))
		if err != nil {
			t.Fatalf("seal retired-kid row: %v", err)
		}
		seeded = append(seeded, seedSecretFor(t, store, user.ID, envelope, i%2 == 0))
	}

	cfg := config.TOTPConfig{Keyring: rotatedKeyring(t)}
	crypt, err := NewCrypto(cfg)
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	rewritten, err := rewrapSecrets(context.Background(), store.TOTP(), crypt, rows, nil)
	if err != nil {
		t.Fatalf("rewrapSecrets: %v", err)
	}
	if rewritten != rows {
		t.Fatalf("rewritten = %d, want %d", rewritten, rows)
	}
	for _, row := range seeded {
		if kid, ok := crypt.EnvelopeKeyID(storedBlob(t, store, row.UserID)); !ok || kid != "k2" {
			t.Fatalf("row %s not migrated", row.ID)
		}
	}
}

func TestRewrapSecrets_NilStoreReturnsError(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		rewritten, err := RewrapSecrets(context.Background(), nil, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("err = %v, want CodeDatabaseError", err)
		}
		if rewritten != 0 {
			t.Fatalf("rewritten = %d, want 0", rewritten)
		}
	})

	t.Run("typed_nil", func(t *testing.T) {
		t.Parallel()
		var typedNil *casMissStore
		rewritten, err := RewrapSecrets(context.Background(), typedNil, config.TOTPConfig{EncryptionKey: validTestHexKey()}, nil)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeDatabaseError {
			t.Fatalf("err = %v, want CodeDatabaseError", err)
		}
		if rewritten != 0 {
			t.Fatalf("rewritten = %d, want 0", rewritten)
		}
	})
}

// cancelAfterWriteStore cancels the sweep context after a successful CAS write,
// which is how the resume test interrupts a run between two committed rows.
type cancelAfterWriteStore struct {
	inner     RewrapStore
	cancel    context.CancelFunc
	remaining int32
}

var _ RewrapStore = (*cancelAfterWriteStore)(nil)

func (s *cancelAfterWriteStore) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	return s.inner.ListSecretsForRewrap(ctx, afterID, limit)
}

func (s *cancelAfterWriteStore) UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error) {
	wrote, err := s.inner.UpdateSecretForRewrap(ctx, id, expectedCiphertext, newCiphertext, newKid)
	if wrote && atomic.AddInt32(&s.remaining, -1) == 0 {
		s.cancel()
	}
	return wrote, err
}

// casMissStore simulates a concurrent writer claiming every row first.
type casMissStore struct {
	inner RewrapStore
}

var _ RewrapStore = (*casMissStore)(nil)

func (s *casMissStore) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	return s.inner.ListSecretsForRewrap(ctx, afterID, limit)
}

func (s *casMissStore) UpdateSecretForRewrap(context.Context, uuid.UUID, []byte, []byte, string) (bool, error) {
	return false, nil
}
