package db

import (
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestClampPaginationLimit(t *testing.T) {
	tests := []struct {
		name  string
		limit int
		want  int
	}{
		{name: "zero defaults", limit: 0, want: DefaultPaginationLimit},
		{name: "negative defaults", limit: -1, want: DefaultPaginationLimit},
		{name: "large negative defaults", limit: -1000, want: DefaultPaginationLimit},
		{name: "one passes", limit: 1, want: 1},
		{name: "default passes", limit: DefaultPaginationLimit, want: DefaultPaginationLimit},
		{name: "max passes", limit: MaxPaginationLimit, want: MaxPaginationLimit},
		{name: "above max clamps", limit: MaxPaginationLimit + 1, want: MaxPaginationLimit},
		{name: "huge clamps", limit: 1 << 20, want: MaxPaginationLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ClampPaginationLimit(tt.limit); got != tt.want {
				t.Fatalf("ClampPaginationLimit(%d) = %d, want %d", tt.limit, got, tt.want)
			}
		})
	}
}

func TestTokenModelsOmitDeprecatedFields(t *testing.T) {
	tokenModels := []struct {
		name  string
		model any
	}{
		{name: "VerificationToken", model: VerificationToken{}},
		{name: "PasswordResetToken", model: PasswordResetToken{}},
	}

	for _, tc := range tokenModels {
		t.Run(tc.name, func(t *testing.T) {
			typ := reflect.TypeOf(tc.model)
			if _, ok := typ.FieldByName("ID"); ok {
				t.Fatalf("model %s must not have an ID field", tc.name)
			}
			if _, ok := typ.FieldByName("Used"); ok {
				t.Fatalf("model %s must not have a Used field", tc.name)
			}
		})
	}
}

func TestSessionDeprecatedFields(t *testing.T) {
	typ := reflect.TypeOf(Session{})

	deprecated := []string{"TokenHash", "ExpiresAt", "IdleExpiresAt", "UpdatedAt", "CSRFToken"}
	for _, name := range deprecated {
		if _, exists := typ.FieldByName(name); exists {
			t.Errorf("Session must not have deprecated field %q", name)
		}
	}
}

func TestUserPasswordHashLogValuer(t *testing.T) {
	rawHash := "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$9s"
	u := User{
		ID:                uuid.New(),
		Email:             "secure@example.com",
		PasswordHash:      rawHash,
		CredentialVersion: 1,
		EmailVerified:     true,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}

	val := u.LogValue()
	attrs := val.Group()
	var foundRedacted bool
	for _, a := range attrs {
		if a.Key == "password_hash" {
			if a.Value.String() != "[REDACTED]" {
				t.Fatalf("expected [REDACTED], got %s", a.Value.String())
			}
			foundRedacted = true
		}
	}
	if !foundRedacted {
		t.Fatal("LogValue() did not contain password_hash attribute")
	}

	vt := VerificationToken{
		TokenHash: []byte("sensitive_hash"),
		UserID:    u.ID,
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	}
	vtVal := vt.LogValue()
	for _, a := range vtVal.Group() {
		if a.Key == "token_hash" && a.Value.String() != "[REDACTED]" {
			t.Fatalf("VerificationToken LogValue expected [REDACTED], got %s", a.Value.String())
		}
	}

	prt := PasswordResetToken{
		TokenHash: []byte("sensitive_hash"),
		UserID:    u.ID,
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	}
	prtVal := prt.LogValue()
	for _, a := range prtVal.Group() {
		if a.Key == "token_hash" && a.Value.String() != "[REDACTED]" {
			t.Fatalf("PasswordResetToken LogValue expected [REDACTED], got %s", a.Value.String())
		}
	}
}

func TestTOTPModels_MaskingAndInvariants(t *testing.T) {
	t.Parallel()

	// Invariant: TwoFactorToken MUST NOT have DeletedAt (hard delete only)
	if _, ok := reflect.TypeOf(TwoFactorToken{}).FieldByName("DeletedAt"); ok {
		t.Fatal("CRITICAL INVARIANT VIOLATION: TwoFactorToken contains DeletedAt; soft deletes are banned on security tokens")
	}

	// 4. slog.LogValuer masking tests
	ts := TOTPSecret{
		ID:              uuid.New(),
		UserID:          uuid.New(),
		EncryptedSecret: []byte("super-secret-totp-blob"),
		BackupCodes:     []byte(`["argon2id-phc-hash"]`),
		Enabled:         true,
	}
	for _, a := range ts.LogValue().Group() {
		if a.Key == "encrypted_secret" && a.Value.String() != "[REDACTED]" {
			t.Errorf("TOTPSecret EncryptedSecret not redacted: %s", a.Value.String())
		}
		if a.Key == "backup_codes" && a.Value.String() != "[REDACTED]" {
			t.Errorf("TOTPSecret BackupCodes not redacted: %s", a.Value.String())
		}
	}

	tuc := TOTPUsedCode{
		ID:       uuid.New(),
		UserID:   uuid.New(),
		CodeHash: []byte("sha256-code-hash"),
		UsedAt:   time.Now(),
	}
	for _, a := range tuc.LogValue().Group() {
		if a.Key == "code_hash" && a.Value.String() != "[REDACTED]" {
			t.Errorf("TOTPUsedCode CodeHash not redacted: %s", a.Value.String())
		}
	}

	tft := TwoFactorToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		TokenHash: []byte("sha256-two-factor-token-hash"),
		ExpiresAt: time.Now().Add(10 * time.Minute),
		Attempts:  2,
	}
	for _, a := range tft.LogValue().Group() {
		if a.Key == "token_hash" && a.Value.String() != "[REDACTED]" {
			t.Errorf("TwoFactorToken TokenHash not redacted: %s", a.Value.String())
		}
	}
}

func TestSession_LogValue_RedactsIDHash(t *testing.T) {
	s := Session{
		ID:                uuid.New(),
		UserID:            uuid.New(),
		IDHash:            "sensitive-session-hash-12345",
		SessionType:       SessionTypeBearer,
		IPAddress:         "127.0.0.1",
		UserAgent:         "TestAgent",
		CredentialVersion: 1,
		LastActiveAt:      time.Now(),
		AbsoluteExpiresAt: time.Now().Add(24 * time.Hour),
		CreatedAt:         time.Now(),
	}
	found := false
	for _, a := range s.LogValue().Group() {
		if a.Key == "id_hash" {
			found = true
			if a.Value.String() != "[REDACTED]" {
				t.Errorf("Session IDHash not redacted: %s", a.Value.String())
			}
		}
	}
	if !found {
		t.Errorf("expected id_hash in Session.LogValue()")
	}
}

func TestOAuthAccount_LogValue_RedactsTokensAndKeepsNilExpiry(t *testing.T) {
	account := OAuthAccount{
		ID:                      uuid.New(),
		UserID:                  uuid.New(),
		AccessTokenCiphertext:   "sealed-access-envelope",
		RefreshTokenCiphertext:  "sealed-refresh-envelope",
		RefreshTokenFingerprint: "0123456789abcdef",
		TokenScope:              "users.read offline.access",
	}

	attrs := make(map[string]slog.Value)
	for _, a := range account.LogValue().Group() {
		attrs[a.Key] = a.Value
	}
	for _, key := range []string{"access_token_ciphertext", "refresh_token_ciphertext", "refresh_token_fingerprint"} {
		if got := attrs[key].String(); got != "[REDACTED]" {
			t.Errorf("%s = %q; want [REDACTED]", key, got)
		}
	}
	if got := attrs["token_scope"].String(); got != account.TokenScope {
		t.Errorf("token_scope = %q; want %q", got, account.TokenScope)
	}
	if got := attrs["token_expires_at"]; got.Kind() != slog.KindAny || got.Any() != nil {
		t.Errorf("nil token_expires_at must log as null, got %v (kind %v)", got, got.Kind())
	}

	expiresAt := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	account.TokenExpiresAt = &expiresAt
	for _, a := range account.LogValue().Group() {
		if a.Key != "token_expires_at" {
			continue
		}
		if got := a.Value.Time(); !got.Equal(expiresAt) {
			t.Errorf("token_expires_at = %v; want %v", got, expiresAt)
		}
	}
}
