package crypto

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestDefaultHashParams(t *testing.T) {
	params := DefaultHashParams()

	if params.Memory != 65536 {
		t.Errorf("Memory = %d; want 65536 (64 MiB RFC 9106 default)", params.Memory)
	}
	if params.Time != 3 {
		t.Errorf("Time = %d; want 3 (RFC 9106 default)", params.Time)
	}
	if params.Parallelism != 4 {
		t.Errorf("Parallelism = %d; want 4 (RFC 9106 default)", params.Parallelism)
	}
	if params.SaltLength != 16 {
		t.Errorf("SaltLength = %d; want 16 (128-bit RFC 9106 default)", params.SaltLength)
	}
	if params.KeyLength != 32 {
		t.Errorf("KeyLength = %d; want 32 (256-bit RFC 9106 default)", params.KeyLength)
	}
}

func TestHashPassword_DefaultParams(t *testing.T) {
	params := DefaultHashParams()
	password := "SecureP@ssword2026!"

	phc, err := HashPassword(password, params)
	if err != nil {
		t.Fatalf("HashPassword with DefaultHashParams failed: %v", err)
	}

	expectedPrefix := "$argon2id$v=19$m=65536,t=3,p=4$"
	if !strings.HasPrefix(phc, expectedPrefix) {
		t.Fatalf("PHC hash = %q; want prefix %q", phc, expectedPrefix)
	}

	match, err := VerifyPassword(password, phc)
	if err != nil {
		t.Fatalf("VerifyPassword failed: %v", err)
	}
	if !match {
		t.Fatal("expected password to match hash generated with DefaultHashParams")
	}

	wrongMatch, err := VerifyPassword("WrongPassword!", phc)
	if err != nil {
		t.Fatalf("VerifyPassword on wrong password failed: %v", err)
	}
	if wrongMatch {
		t.Fatal("expected wrong password to not match")
	}
}

func TestHashPassword_BoundaryParams(t *testing.T) {
	tests := []struct {
		name    string
		params  HashParams
		wantErr bool
	}{
		{
			name:    "valid minimal boundary (time=1, memory=8, parallelism=1, salt=16, key=1)",
			params:  HashParams{Memory: 8, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 1},
			wantErr: false,
		},
		{
			name:    "memory below 8*parallelism fails",
			params:  HashParams{Memory: 7, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "memory exceeds 262144 (256 MiB) fails",
			params:  HashParams{Memory: 262145, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "time exceeds 10 fails",
			params:  HashParams{Memory: 1024, Time: 11, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "parallelism above 16 fails",
			params:  HashParams{Memory: 65536, Time: 1, Parallelism: 17, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "time zero fails",
			params:  HashParams{Memory: 1024, Time: 0, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "parallelism zero fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 0, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "memory zero fails",
			params:  HashParams{Memory: 0, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "salt length below 16 fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 15, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "salt length exactly 16 succeeds",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: false,
		},
		{
			name:    "key length zero fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 0},
			wantErr: true,
		},
		{
			name:    "key length 1 succeeds",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 1},
			wantErr: false,
		},
		{
			name:    "salt length exactly 64 succeeds",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 64, KeyLength: 32},
			wantErr: false,
		},
		{
			name:    "salt length 65 fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 65, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "huge salt length fails before allocation",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 1 << 20, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "key length exactly 128 succeeds",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 128},
			wantErr: false,
		},
		{
			name:    "key length 129 fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 129},
			wantErr: true,
		},
		{
			name:    "key length 256 fails",
			params:  HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 256},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := HashPassword("test-password", tt.params)
			if (err != nil) != tt.wantErr {
				t.Fatalf("HashPassword(%+v) err = %v; wantErr %v", tt.params, err, tt.wantErr)
			}
		})
	}
}

func TestHashPassword_UpperBounds(t *testing.T) {
	tests := []struct {
		name   string
		params HashParams
	}{
		{
			name:   "memory exceeding 262144 is rejected",
			params: HashParams{Memory: 262145, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		},
		{
			name:   "time exceeding 10 is rejected",
			params: HashParams{Memory: 1024, Time: 11, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		},
		{
			name:   "salt length exceeding 64 is rejected",
			params: HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 65, KeyLength: 32},
		},
		{
			name:   "key length exceeding 128 is rejected",
			params: HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 129},
		},
		{
			name:   "key length 256 is rejected",
			params: HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 256},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := HashPassword("test-password", tt.params)
			if err == nil {
				t.Fatalf("HashPassword(%+v) expected error, got nil", tt.params)
			}
			if !errors.Is(err, ErrArgon2ParamsInvalid) {
				t.Fatalf("HashPassword(%+v) err = %v; want ErrArgon2ParamsInvalid", tt.params, err)
			}
		})
	}
}

func TestHashPassword_MaxLengthsVerify(t *testing.T) {
	params := HashParams{Memory: 1024, Time: 1, Parallelism: 1, SaltLength: 64, KeyLength: 128}

	phc, err := HashPassword("test-password", params)
	if err != nil {
		t.Fatalf("HashPassword at max lengths failed: %v", err)
	}

	match, err := VerifyPassword("test-password", phc)
	if err != nil {
		t.Fatalf("VerifyPassword failed: %v", err)
	}
	if !match {
		t.Fatal("expected password to match hash at max lengths")
	}

	wrongMatch, err := VerifyPassword("wrong-password", phc)
	if err != nil {
		t.Fatalf("VerifyPassword on wrong password failed: %v", err)
	}
	if wrongMatch {
		t.Fatal("expected wrong password not to match hash at max lengths")
	}
}

func TestVerifyPassword_OversizedSaltAndHashRejected(t *testing.T) {
	phc := func(saltLen, hashLen int) string {
		salt := base64.RawStdEncoding.EncodeToString(make([]byte, saltLen))
		hash := base64.RawStdEncoding.EncodeToString(make([]byte, hashLen))
		return "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" + hash
	}

	for _, tc := range []struct {
		name string
		phc  string
	}{
		{name: "salt 65 bytes rejected", phc: phc(65, 32)},
		{name: "hash 129 bytes rejected", phc: phc(16, 129)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match, err := VerifyPassword("test-password", tc.phc)
			if match || !errors.Is(err, ErrInvalidHashFormat) {
				t.Fatalf("VerifyPassword() = (%v, %v); want (false, ErrInvalidHashFormat)", match, err)
			}
		})
	}
}
