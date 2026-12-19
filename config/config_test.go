package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

// TestConfigValidate_FailingValidationLeavesConfigUntouched pins the no-write
// contract: defaults and provider normalization are applied to a working copy,
// so a config rejected by a later check is not silently rewritten first.
func TestConfigValidate_FailingValidationLeavesConfigUntouched(t *testing.T) {
	cfg := validOAuthBase()
	cfg.Session.IdleTimeout = 0
	cfg.OAuth.Providers = map[string]ProviderConfig{
		"microsoft": {
			ClientID:     "ms-client-id",
			ClientSecret: "ms-client-secret",
			RedirectURL:  "https://example.com/auth/oauth/microsoft/callback",
			Enabled:      true,
			Entra:        EntraConfig{Tenant: "  Contoso.OnMicrosoft.com  "},
		},
	}
	// Fails at the TOTP key check, which runs after the session defaults and
	// the provider-map normalization.
	cfg.TOTP.EncryptionKey = "not-a-64-byte-hex-key"
	want := cfg.clone()

	if err := cfg.Validate(); !errors.Is(err, autherr.ErrTOTPEncryptionKeyInvalid) {
		t.Fatalf("Validate = %v; want %v", err, autherr.ErrTOTPEncryptionKeyInvalid)
	}
	if cfg.Session.IdleTimeout != 0 {
		t.Fatalf("SessionIdleTimeout = %v; want 0 (default written before the failing check)", cfg.Session.IdleTimeout)
	}
	if got := cfg.OAuth.Providers["microsoft"].Entra.Tenant; got != "  Contoso.OnMicrosoft.com  " {
		t.Fatalf("microsoft tenant = %q; want the unnormalized input", got)
	}
	if !reflect.DeepEqual(cfg, *want) {
		t.Fatalf("rejected Validate mutated the config:\n got %#v\nwant %#v", cfg, *want)
	}
}

// TestValidateGraphVersion_ParityWithConfigValidate pins that Config.Validate
// applies the same grammar the exported validator exposes. The empty version is
// covered separately: applyProviderDefaults rewrites it to v19.0 before the
// validation loop, so it is not a grammar disagreement.
func TestValidateGraphVersion_ParityWithConfigValidate(t *testing.T) {
	versions := []string{
		"v19.0", "v22.0", "v100.10", "19.0", "v0x13", "v19.0 beta", "../x",
		"v18.9", "v19", "v19.0.1", " v19.0", "v19.0 ", "V19.0", "v019.0",
	}
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			cfg := validOAuthBase()
			cfg.OAuth.Facebook = &FacebookConfig{
				AppID:        "fb-app-id",
				AppSecret:    "fb-app-secret",
				RedirectURI:  "https://example.com/callback",
				GraphVersion: version,
			}

			validateErr := ValidateGraphVersion(version)
			configErr := cfg.Validate()
			got := errors.Is(configErr, autherr.ErrOAuthGraphVersionInvalid)
			want := errors.Is(validateErr, autherr.ErrOAuthGraphVersionInvalid)
			if got != want {
				t.Fatalf("Config.Validate error = %v; ValidateGraphVersion error = %v", configErr, validateErr)
			}
			if validateErr == nil && configErr != nil {
				t.Fatalf("Config.Validate = %v; want nil", configErr)
			}
		})
	}

	cfg := validOAuthBase()
	cfg.OAuth.Facebook = &FacebookConfig{
		AppID:       "fb-app-id",
		AppSecret:   "fb-app-secret",
		RedirectURI: "https://example.com/callback",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate with an empty graph version = %v; want nil", err)
	}
	if got := cfg.OAuth.Providers["facebook"].Facebook.GraphVersion; got != "v19.0" {
		t.Fatalf("resolved graph version = %q; want v19.0", got)
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.MigrationsPath != "db/migrations" {
		t.Errorf("got %q, want %q", cfg.MigrationsPath, "db/migrations")
	}
	if cfg.MaxOpenConns != 25 {
		t.Errorf("got %d, want 25", cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns != 10 {
		t.Errorf("got %d, want 10", cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime != time.Hour {
		t.Errorf("got %v, want 1h", cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime != 30*time.Minute {
		t.Errorf("got %v, want 30m", cfg.ConnMaxIdleTime)
	}
	if cfg.RequestTimeout != DefaultRequestTimeout {
		t.Errorf("got %v, want %v", cfg.RequestTimeout, DefaultRequestTimeout)
	}
	if len(cfg.AllowedOrigins) != 0 {
		t.Errorf("expected empty AllowedOrigins, got %v", cfg.AllowedOrigins)
	}
	if len(cfg.AllowedMethods) == 0 {
		t.Error("expected non-empty AllowedMethods")
	}
	if len(cfg.AllowedHeaders) == 0 {
		t.Error("expected non-empty AllowedHeaders")
	}
	hasCSRFHeader := false
	for _, h := range cfg.AllowedHeaders {
		if h == "X-CSRF-Token" {
			hasCSRFHeader = true
			break
		}
	}
	if !hasCSRFHeader {
		t.Errorf("expected AllowedHeaders to contain X-CSRF-Token, got %v", cfg.AllowedHeaders)
	}
	if cfg.Argon2.Memory != 65536 {
		t.Errorf("got %d, want 65536", cfg.Argon2.Memory)
	}
	if cfg.Argon2.Time != 3 {
		t.Errorf("got %d, want 3", cfg.Argon2.Time)
	}
	if cfg.Argon2.Parallelism != 4 {
		t.Errorf("got %d, want 4", cfg.Argon2.Parallelism)
	}
	if cfg.Argon2.SaltLength != 16 {
		t.Errorf("got %d, want 16", cfg.Argon2.SaltLength)
	}
	if cfg.Argon2.KeyLength != 32 {
		t.Errorf("got %d, want 32", cfg.Argon2.KeyLength)
	}
	if cfg.Password.MinLength != 8 {
		t.Errorf("got %d, want 8", cfg.Password.MinLength)
	}
	if cfg.Password.MaxLength != 128 {
		t.Errorf("got %d, want 128", cfg.Password.MaxLength)
	}
	if cfg.Password.DisableEmailVerification {
		t.Errorf("expected DisableEmailVerification false, got true")
	}
	if cfg.Password.VerificationTokenExpiry != 30*time.Minute {
		t.Errorf("got %v, want 30m", cfg.Password.VerificationTokenExpiry)
	}
	if cfg.Password.ResetTokenExpiry != 30*time.Minute {
		t.Errorf("got %v, want 30m", cfg.Password.ResetTokenExpiry)
	}
}

func TestConfigValidate_ZeroValueUsesAsyncEmailDispatch(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}
	if cfg.DisableAsyncEmailDispatch {
		t.Fatal("zero-value config disabled async email dispatch")
	}
}

func TestConfigValidate_MinimalStructLiteralDefaults(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}
	if cfg.Session.IdleTimeout != 30*time.Minute {
		t.Errorf("got SessionIdleTimeout %v, want 30m", cfg.Session.IdleTimeout)
	}
	if cfg.Session.AbsoluteMaxAge != 24*time.Hour {
		t.Errorf("got SessionAbsoluteMaxAge %v, want 24h", cfg.Session.AbsoluteMaxAge)
	}
	if cfg.RateLimit.LoginMax != 10 {
		t.Errorf("got RateLimitLoginMax %d, want 10", cfg.RateLimit.LoginMax)
	}
	if cfg.RateLimit.ResetMax != 5 {
		t.Errorf("got RateLimitResetMax %d, want 5", cfg.RateLimit.ResetMax)
	}
	if cfg.RateLimit.SignupMax != 10 {
		t.Errorf("got RateLimitSignupMax %d, want 10", cfg.RateLimit.SignupMax)
	}
}

func TestConfigGroups_ValidateMatchesDefaultConfig(t *testing.T) {
	defaults := DefaultConfig()
	validated := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
	}
	if err := validated.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}

	tests := []struct {
		name string
		want any
		got  any
	}{
		{"Password.MinLength", defaults.Password.MinLength, validated.Password.MinLength},
		{"Password.MaxLength", defaults.Password.MaxLength, validated.Password.MaxLength},
		{"Password.DisableEmailVerification", defaults.Password.DisableEmailVerification, validated.Password.DisableEmailVerification},
		{"Password.VerificationTokenExpiry", defaults.Password.VerificationTokenExpiry, validated.Password.VerificationTokenExpiry},
		{"Password.ResetTokenExpiry", defaults.Password.ResetTokenExpiry, validated.Password.ResetTokenExpiry},
		{"Session.IdleTimeout", defaults.Session.IdleTimeout, validated.Session.IdleTimeout},
		{"Session.AbsoluteMaxAge", defaults.Session.AbsoluteMaxAge, validated.Session.AbsoluteMaxAge},
		{"Session.CookieName", defaults.Session.CookieName, validated.Session.CookieName},
		{"Session.CookieDomain", defaults.Session.CookieDomain, validated.Session.CookieDomain},
		{"Session.CookiePath", defaults.Session.CookiePath, validated.Session.CookiePath},
		{"Session.DisableSessionCookieSecure", defaults.Session.DisableSessionCookieSecure, validated.Session.DisableSessionCookieSecure},
		{"Session.CookieSameSite", defaults.Session.CookieSameSite, validated.Session.CookieSameSite},
		{"CSRF.CookieName", defaults.CSRF.CookieName, validated.CSRF.CookieName},
		{"CSRF.HeaderName", defaults.CSRF.HeaderName, validated.CSRF.HeaderName},
		{"CSRF.CookieMaxAge", defaults.CSRF.CookieMaxAge, validated.CSRF.CookieMaxAge},
		{"RateLimit.LoginWindow", defaults.RateLimit.LoginWindow, validated.RateLimit.LoginWindow},
		{"RateLimit.LoginMax", defaults.RateLimit.LoginMax, validated.RateLimit.LoginMax},
		{"RateLimit.LoginIPMax", defaults.RateLimit.LoginIPMax, validated.RateLimit.LoginIPMax},
		{"RateLimit.ResetWindow", defaults.RateLimit.ResetWindow, validated.RateLimit.ResetWindow},
		{"RateLimit.ResetMax", defaults.RateLimit.ResetMax, validated.RateLimit.ResetMax},
		{"RateLimit.ResetIPMax", defaults.RateLimit.ResetIPMax, validated.RateLimit.ResetIPMax},
		{"RateLimit.SignupWindow", defaults.RateLimit.SignupWindow, validated.RateLimit.SignupWindow},
		{"RateLimit.SignupMax", defaults.RateLimit.SignupMax, validated.RateLimit.SignupMax},
		{"RateLimit.SignupIPMax", defaults.RateLimit.SignupIPMax, validated.RateLimit.SignupIPMax},
		{"RateLimit.OAuthWindow", defaults.RateLimit.OAuthWindow, validated.RateLimit.OAuthWindow},
		{"RateLimit.OAuthIPMax", defaults.RateLimit.OAuthIPMax, validated.RateLimit.OAuthIPMax},
		{"RateLimit.CleanupTick", defaults.RateLimit.CleanupTick, validated.RateLimit.CleanupTick},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("validate() = %v; DefaultConfig() = %v", tt.got, tt.want)
			}
		})
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name               string
		mutate             func(*Config)
		wantErr            error
		notWantErr         error
		wantMigrationsPath string
	}{
		{
			name: "valid configuration",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
			},
			wantErr:            nil,
			wantMigrationsPath: "db/migrations",
		},
		{
			name: "missing database URL",
			mutate: func(c *Config) {
				c.DatabaseURL = ""
			},
			wantErr: autherr.ErrDatabaseURLRequired,
		},
		{
			name: "valid keyword value DSN with host and dbname",
			mutate: func(c *Config) {
				c.DatabaseURL = "host=localhost port=5432 user=alice password=secret dbname=mydb"
				c.BaseURL = "https://example.com"
			},
			wantErr: nil,
		},
		{
			name: "valid keyword value DSN with dbname only",
			mutate: func(c *Config) {
				c.DatabaseURL = "dbname=mydb sslmode=disable"
				c.BaseURL = "https://example.com"
			},
			wantErr: nil,
		},
		{
			name: "invalid database URL string lacking URL scheme and DSN keywords",
			mutate: func(c *Config) {
				c.DatabaseURL = "random-invalid-string"
				c.BaseURL = "https://example.com"
			},
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name: "missing base URL",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = ""
			},
			wantErr:    autherr.ErrBaseURLRequired,
			notWantErr: autherr.ErrBaseURLInvalid,
		},
		{
			name: "negative max open connections",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MaxOpenConns = -1
			},
			wantErr: autherr.ErrMaxOpenConnsNegative,
		},
		{
			name: "negative max idle connections",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MaxIdleConns = -1
			},
			wantErr: autherr.ErrMaxIdleConnsNegative,
		},
		{
			name: "max idle exceeds max open",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MaxOpenConns = 5
				c.MaxIdleConns = 10
			},
			wantErr: autherr.ErrMaxIdleExceedsOpen,
		},
		{
			name: "max open zero permits positive max idle (unlimited connections)",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MaxOpenConns = 0
				c.MaxIdleConns = 10
			},
			wantErr: nil,
		},
		{
			name: "max open equals max idle at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MaxOpenConns = 10
				c.MaxIdleConns = 10
			},
			wantErr: nil,
		},
		{
			name: "invalid base URL",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "example.com"
			},
			wantErr:    autherr.ErrBaseURLInvalid,
			notWantErr: autherr.ErrBaseURLRequired,
		},
		{
			name: "base URL with unparsable value",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = ":not-a-url"
			},
			wantErr:    autherr.ErrBaseURLInvalid,
			notWantErr: autherr.ErrBaseURLRequired,
		},
		{
			name: "base URL with non-http scheme",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "ftp://example.com"
			},
			wantErr:    autherr.ErrBaseURLInvalid,
			notWantErr: autherr.ErrBaseURLRequired,
		},
		{
			name: "base URL trailing slash removed",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com/"
			},
			wantErr: nil,
		},
		{
			name: "negative conn max lifetime",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.ConnMaxLifetime = -time.Second
			},
			wantErr: autherr.ErrConnMaxLifetimeNegative,
		},
		{
			name: "negative conn max idle time",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.ConnMaxIdleTime = -time.Second
			},
			wantErr: autherr.ErrConnMaxIdleTimeNegative,
		},
		{
			name: "negative email dispatch timeout",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.EmailDispatchTimeout = -time.Second
			},
			wantErr: autherr.ErrEmailDispatchTimeoutNegative,
		},
		{
			name: "zero durations permitted as no-limit",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.ConnMaxLifetime = 0
				c.ConnMaxIdleTime = 0
			},
			wantErr:            nil,
			wantMigrationsPath: "db/migrations",
		},
		{
			name: "zero email dispatch timeout uses default",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.EmailDispatchTimeout = 0
			},
			wantErr: nil,
		},
		{
			name: "negative request timeout",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.RequestTimeout = -time.Second
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "sub-minimum request timeout",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.RequestTimeout = 500 * time.Millisecond
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "over-maximum request timeout",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.RequestTimeout = 61 * time.Second
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "empty migrations path falls back to default",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MigrationsPath = ""
			},
			wantErr:            nil,
			wantMigrationsPath: "db/migrations",
		},
		{
			name: "custom migrations path preserved",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.MigrationsPath = "custom/migrations"
			},
			wantErr:            nil,
			wantMigrationsPath: "custom/migrations",
		},
		{
			name: "zero value struct defaults all phase 3 settings",
			mutate: func(c *Config) {
				*c = Config{
					DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
					BaseURL:     "https://example.com",
					Session: SessionConfig{
						IdleTimeout:    30 * time.Minute,
						AbsoluteMaxAge: 24 * time.Hour,
					},
					RateLimit: RateLimitConfig{
						LoginMax:  10,
						ResetMax:  5,
						SignupMax: 10,
					},
				}
			},
			wantErr:            nil,
			wantMigrationsPath: "db/migrations",
		},
		{
			name: "argon2 memory too low",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Memory = 19455
			},
			wantErr: autherr.ErrArgon2MemoryTooLow,
		},
		{
			name: "argon2 memory at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Memory = 19456
			},
			wantErr: nil,
		},
		{
			name: "argon2 time too low",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Time = 1
			},
			wantErr: autherr.ErrArgon2TimeTooLow,
		},
		{
			name: "argon2 time at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Time = 2
			},
			wantErr: nil,
		},
		{
			name: "argon2 parallelism zero uses default",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Parallelism = 0
			},
			wantErr: nil,
		},
		{
			name: "argon2 parallelism at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Parallelism = 1
			},
			wantErr: nil,
		},
		{
			name: "argon2 salt length too short",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.SaltLength = 15
			},
			wantErr: autherr.ErrArgon2SaltLengthTooShort,
		},
		{
			name: "argon2 salt length at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.SaltLength = 16
			},
			wantErr: nil,
		},
		{
			name: "argon2 key length too short",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.KeyLength = 31
			},
			wantErr: autherr.ErrArgon2KeyLengthTooShort,
		},
		{
			name: "argon2 key length at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.KeyLength = 32
			},
			wantErr: nil,
		},
		{
			name: "argon2 salt length at maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.SaltLength = 64
			},
			wantErr: nil,
		},
		{
			name: "argon2 salt length above maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.SaltLength = 65
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 salt length huge",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.SaltLength = 1 << 20
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 key length at maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.KeyLength = 128
			},
			wantErr: nil,
		},
		{
			name: "argon2 key length above maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.KeyLength = 129
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 key length 256",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.KeyLength = 256
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 memory at maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Memory = 262144
			},
			wantErr: nil,
		},
		{
			name: "argon2 memory above maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Memory = 262145
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 memory huge",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Memory = 1 << 20
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 time at maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Time = 10
			},
			wantErr: nil,
		},
		{
			name: "argon2 time above maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Time = 11
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 time huge",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Time = 1 << 20
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 parallelism at maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Parallelism = 16
			},
			wantErr: nil,
		},
		{
			name: "argon2 parallelism above maximum",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Parallelism = 17
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "argon2 parallelism huge",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Argon2.Parallelism = 255
			},
			wantErr: autherr.ErrInvalidConfig,
		},
		{
			name: "password min length too short",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.MinLength = 7
			},
			wantErr: autherr.ErrPasswordMinLengthTooShort,
		},
		{
			name: "password max length less than min length",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.MinLength = 10
				c.Password.MaxLength = 9
			},
			wantErr: autherr.ErrPasswordMaxLengthInvalid,
		},
		{
			name: "password max length equal to min length",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.MinLength = 10
				c.Password.MaxLength = 10
			},
			wantErr: autherr.ErrPasswordMaxLengthInvalid,
		},
		{
			name: "password max length exceeds 128",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.MaxLength = 129
			},
			wantErr: autherr.ErrPasswordMaxLengthInvalid,
		},
		{
			name: "password limits at boundary",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.MinLength = 8
				c.Password.MaxLength = 128
			},
			wantErr: nil,
		},
		{
			name: "verification token expiry below 15m",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.VerificationTokenExpiry = 14 * time.Minute
			},
			wantErr: autherr.ErrVerificationTokenExpiryInvalid,
		},
		{
			name: "verification token expiry above 60m",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.VerificationTokenExpiry = 61 * time.Minute
			},
			wantErr: autherr.ErrVerificationTokenExpiryInvalid,
		},
		{
			name: "verification token expiry boundaries valid",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.VerificationTokenExpiry = 15 * time.Minute
			},
			wantErr: nil,
		},
		{
			name: "password reset token expiry below 15m",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.ResetTokenExpiry = 14 * time.Minute
			},
			wantErr: autherr.ErrPasswordResetTokenExpiryInvalid,
		},
		{
			name: "password reset token expiry above 60m",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.ResetTokenExpiry = 61 * time.Minute
			},
			wantErr: autherr.ErrPasswordResetTokenExpiryInvalid,
		},
		{
			name: "password reset token expiry boundaries valid",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.Password.ResetTokenExpiry = 60 * time.Minute
			},
			wantErr: nil,
		},
		{
			name: "allowed origins valid with trimming",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.AllowedOrigins = []string{" https://app.example.com/ ", "*", "http://localhost:3000"}
			},
			wantErr: nil,
		},
		{
			name: "allowed origins invalid without scheme",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.AllowedOrigins = []string{"app.example.com"}
			},
			wantErr: autherr.ErrAllowedOriginInvalid,
		},
		{
			name: "allowed origins invalid with non-http scheme",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.AllowedOrigins = []string{"ftp://app.example.com"}
			},
			wantErr: autherr.ErrAllowedOriginInvalid,
		},
		{
			name: "allowed origins invalid with path",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.AllowedOrigins = []string{"https://app.example.com/api"}
			},
			wantErr: autherr.ErrAllowedOriginInvalid,
		},
		{
			name: "allowed origins invalid empty string",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
				c.BaseURL = "https://example.com"
				c.AllowedOrigins = []string{""}
			},
			wantErr: autherr.ErrAllowedOriginInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Validate() err = %v, wantErr = %v", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Validate() unexpected err = %v", err)
			}
			if tt.notWantErr != nil && errors.Is(err, tt.notWantErr) {
				t.Fatalf("Validate() err = %v, must not match %v", err, tt.notWantErr)
			}
			if tt.wantErr == nil && tt.wantMigrationsPath != "" && cfg.MigrationsPath != tt.wantMigrationsPath {
				t.Errorf("got migrations path %q, want %q", cfg.MigrationsPath, tt.wantMigrationsPath)
			}
			if tt.name == "zero email dispatch timeout uses default" && cfg.EmailDispatchTimeout != 10*time.Second {
				t.Errorf("got email dispatch timeout %v, want 10s", cfg.EmailDispatchTimeout)
			}
			if tt.name == "base URL trailing slash removed" && cfg.BaseURL != "https://example.com" {
				t.Errorf("got base URL %q, want %q", cfg.BaseURL, "https://example.com")
			}
			if tt.name == "argon2 parallelism zero uses default" && cfg.Argon2.Parallelism != 4 {
				t.Errorf("got parallelism %d, want 4", cfg.Argon2.Parallelism)
			}
			if tt.name == "allowed origins valid with trimming" {
				if cfg.AllowedOrigins[0] != "https://app.example.com" {
					t.Errorf("got origin %q, want https://app.example.com", cfg.AllowedOrigins[0])
				}
				if cfg.AllowedOrigins[1] != "*" {
					t.Errorf("got origin %q, want *", cfg.AllowedOrigins[1])
				}
				if cfg.AllowedOrigins[2] != "http://localhost:3000" {
					t.Errorf("got origin %q, want http://localhost:3000", cfg.AllowedOrigins[2])
				}
			}
		})
	}
}

func TestConfigValidate_PartialArgon2Overrides(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMax:  10,
			ResetMax:  5,
			SignupMax: 10,
		},
		Argon2: Argon2Config{
			Memory: 32768,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if cfg.Argon2.Memory != 32768 {
		t.Errorf("got Memory %d, want 32768", cfg.Argon2.Memory)
	}
	if cfg.Argon2.Time != 3 {
		t.Errorf("got Time %d, want 3", cfg.Argon2.Time)
	}
	if cfg.Argon2.Parallelism != 4 {
		t.Errorf("got Parallelism %d, want 4", cfg.Argon2.Parallelism)
	}
	if cfg.Argon2.SaltLength != 16 {
		t.Errorf("got SaltLength %d, want 16", cfg.Argon2.SaltLength)
	}
	if cfg.Argon2.KeyLength != 32 {
		t.Errorf("got KeyLength %d, want 32", cfg.Argon2.KeyLength)
	}
}

func TestConfigValidate_MaxOpenConnsZeroUnlimited(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMax:  10,
			ResetMax:  5,
			SignupMax: 10,
		},
		MaxOpenConns: 0,
		MaxIdleConns: 50,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err for MaxOpenConns=0 and MaxIdleConns=50: %v", err)
	}
	if cfg.MaxOpenConns != 0 {
		t.Fatalf("cfg.MaxOpenConns = %d; want 0", cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns != 50 {
		t.Fatalf("cfg.MaxIdleConns = %d; want 50", cfg.MaxIdleConns)
	}
}

func TestConfigValidate_EmailDispatchTimeoutRetention(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMax:  10,
			ResetMax:  5,
			SignupMax: 10,
		},
		EmailDispatchTimeout: 5 * time.Second,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}
	if cfg.EmailDispatchTimeout != 5*time.Second {
		t.Fatalf("EmailDispatchTimeout = %v; want 5s", cfg.EmailDispatchTimeout)
	}
}

func TestConfigValidate_EmailDispatchTimeoutDefault(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMax:  10,
			ResetMax:  5,
			SignupMax: 10,
		},
		EmailDispatchTimeout: 0,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}
	if cfg.EmailDispatchTimeout != 10*time.Second {
		t.Fatalf("EmailDispatchTimeout = %v; want 10s", cfg.EmailDispatchTimeout)
	}
}

func TestConfigValidate_RequestTimeout(t *testing.T) {
	base := func() Config {
		return Config{
			DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
			BaseURL:     "https://example.com",
			Session: SessionConfig{
				IdleTimeout:    30 * time.Minute,
				AbsoluteMaxAge: 24 * time.Hour,
			},
			RateLimit: RateLimitConfig{
				LoginMax:  10,
				ResetMax:  5,
				SignupMax: 10,
			},
		}
	}
	tests := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
		wantErr bool
	}{
		{name: "zero uses default", timeout: 0, want: DefaultRequestTimeout},
		{name: "minimum retained", timeout: MinRequestTimeout, want: MinRequestTimeout},
		{name: "maximum retained", timeout: MaxRequestTimeout, want: MaxRequestTimeout},
		{name: "negative rejected", timeout: -time.Second, wantErr: true},
		{name: "sub-minimum rejected", timeout: 500 * time.Millisecond, wantErr: true},
		{name: "over-maximum rejected", timeout: 61 * time.Second, wantErr: true},
		{name: "huge rejected", timeout: 24 * time.Hour, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.RequestTimeout = tt.timeout
			before := cfg.clone()
			err := cfg.Validate()
			if tt.wantErr {
				if !errors.Is(err, autherr.ErrInvalidConfig) {
					t.Fatalf("Validate() err = %v; want ErrInvalidConfig", err)
				}
				if !reflect.DeepEqual(cfg, *before) {
					t.Fatalf("rejected Validate mutated config:\n got %#v\nwant %#v", cfg, *before)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() unexpected err = %v", err)
			}
			if cfg.RequestTimeout != tt.want {
				t.Fatalf("RequestTimeout = %v; want %v", cfg.RequestTimeout, tt.want)
			}
		})
	}
	// Both entry points apply the same rule.
	cfg := base()
	cfg.RequestTimeout = 0
	if err := cfg.ValidateForExternalStore(); err != nil {
		t.Fatalf("ValidateForExternalStore() unexpected err = %v", err)
	}
	if cfg.RequestTimeout != DefaultRequestTimeout {
		t.Fatalf("RequestTimeout = %v; want %v", cfg.RequestTimeout, DefaultRequestTimeout)
	}
}

func TestConfig_SessionDefaults(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Session.IdleTimeout != 30*time.Minute {
		t.Errorf("SessionIdleTimeout = %v; want 30m", cfg.Session.IdleTimeout)
	}
	if cfg.Session.AbsoluteMaxAge != 24*time.Hour {
		t.Errorf("SessionAbsoluteMaxAge = %v; want 24h", cfg.Session.AbsoluteMaxAge)
	}
	if cfg.Session.CookieName != "sid" {
		t.Errorf("SessionCookieName = %q; want %q", cfg.Session.CookieName, "sid")
	}
	if cfg.Session.CookieDomain != "" {
		t.Errorf("SessionCookieDomain = %q; want empty string", cfg.Session.CookieDomain)
	}
	if cfg.Session.CookiePath != "/" {
		t.Errorf("SessionCookiePath = %q; want %q", cfg.Session.CookiePath, "/")
	}
	if cfg.Session.DisableSessionCookieSecure {
		t.Errorf("DisableSessionCookieSecure = %v; want false", cfg.Session.DisableSessionCookieSecure)
	}
	if cfg.Session.CookieSameSite != http.SameSiteLaxMode {
		t.Errorf("SessionCookieSameSite = %v; want %v", cfg.Session.CookieSameSite, http.SameSiteLaxMode)
	}
	if cfg.CSRF.CookieName != "csrf_token" {
		t.Errorf("CSRFCookieName = %q; want %q", cfg.CSRF.CookieName, "csrf_token")
	}
	if cfg.CSRF.HeaderName != "X-CSRF-Token" {
		t.Errorf("CSRFHeaderName = %q; want %q", cfg.CSRF.HeaderName, "X-CSRF-Token")
	}
	if cfg.RateLimit.LoginWindow != 15*time.Minute {
		t.Errorf("RateLimitLoginWindow = %v; want 15m", cfg.RateLimit.LoginWindow)
	}
	if cfg.RateLimit.LoginMax != 10 {
		t.Errorf("RateLimitLoginMax = %d; want 10", cfg.RateLimit.LoginMax)
	}
	if cfg.RateLimit.ResetWindow != 15*time.Minute {
		t.Errorf("RateLimitResetWindow = %v; want 15m", cfg.RateLimit.ResetWindow)
	}
	if cfg.RateLimit.ResetMax != 5 {
		t.Errorf("RateLimitResetMax = %d; want 5", cfg.RateLimit.ResetMax)
	}
	if cfg.RateLimit.SignupWindow != 15*time.Minute {
		t.Errorf("RateLimitSignupWindow = %v; want 15m", cfg.RateLimit.SignupWindow)
	}
	if cfg.RateLimit.SignupMax != 10 {
		t.Errorf("RateLimitSignupMax = %d; want 10", cfg.RateLimit.SignupMax)
	}
	if cfg.RateLimit.CleanupTick != 5*time.Minute {
		t.Errorf("RateLimitCleanupTick = %v; want 5m", cfg.RateLimit.CleanupTick)
	}
}

func TestConfig_SessionIdleTimeoutZero_Defaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.IdleTimeout = 0

	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if cfg.Session.IdleTimeout != 30*time.Minute {
		t.Fatalf("SessionIdleTimeout = %v; want 30m", cfg.Session.IdleTimeout)
	}
}

func TestConfig_AbsoluteLessThanIdle_Error(t *testing.T) {
	tests := []struct {
		name        string
		idleTimeout time.Duration
		absoluteAge time.Duration
	}{
		{
			name:        "absolute age strictly less than idle timeout",
			idleTimeout: 30 * time.Minute,
			absoluteAge: 15 * time.Minute,
		},
		{
			name:        "absolute age equal to idle timeout",
			idleTimeout: 30 * time.Minute,
			absoluteAge: 30 * time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://example.com"
			cfg.Session.IdleTimeout = tt.idleTimeout
			cfg.Session.AbsoluteMaxAge = tt.absoluteAge

			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionAbsoluteMaxAgeInvalid) {
				t.Fatalf("Validate() err = %v; want %v", err, autherr.ErrSessionAbsoluteMaxAgeInvalid)
			}
		})
	}
}

func TestConfig_DisableSessionCookieSecure_Warns(t *testing.T) {
	var buf bytes.Buffer
	handler := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})
	logger := slog.New(handler)
	prev := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() {
		slog.SetDefault(prev)
	})

	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.DisableSessionCookieSecure = true

	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "DisableSessionCookieSecure is true — not safe for production") {
		t.Fatalf("expected warning log in output, got %q", output)
	}
	if !strings.Contains(output, "level=WARN") {
		t.Fatalf("expected level=WARN in log output, got %q", output)
	}
}

const emailVerificationWarning = "DisableEmailVerification is true — password login is permitted before the email address is verified"

func TestConfig_DisableEmailVerification_Warns(t *testing.T) {
	var buf bytes.Buffer
	handler := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() {
		slog.SetDefault(prev)
	})

	t.Run("explicit opt-out warns and stays valid", func(t *testing.T) {
		buf.Reset()
		cfg := DefaultConfig()
		cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		cfg.BaseURL = "https://example.com"
		cfg.Password.DisableEmailVerification = true

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() rejected explicit true: %v", err)
		}
		if !cfg.Password.DisableEmailVerification {
			t.Fatal("Validate() flipped explicit true to false")
		}
		output := buf.String()
		if !strings.Contains(output, emailVerificationWarning) {
			t.Fatalf("expected warning log in output, got %q", output)
		}
		if !strings.Contains(output, "level=WARN") {
			t.Fatalf("expected level=WARN in log output, got %q", output)
		}
	})

	t.Run("zero-value literal does not warn through external-store validation", func(t *testing.T) {
		buf.Reset()
		cfg := Config{BaseURL: "https://example.com"}

		if err := cfg.ValidateForExternalStore(); err != nil {
			t.Fatalf("ValidateForExternalStore() unexpected err = %v", err)
		}
		if cfg.Password.DisableEmailVerification {
			t.Fatal("ValidateForExternalStore() enabled the opt-out on a zero-value field")
		}
		if strings.Contains(buf.String(), emailVerificationWarning) {
			t.Fatalf("zero value warned: %q", buf.String())
		}
	})

	t.Run("default does not warn", func(t *testing.T) {
		buf.Reset()
		cfg := DefaultConfig()
		cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		cfg.BaseURL = "https://example.com"

		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if strings.Contains(buf.String(), emailVerificationWarning) {
			t.Fatalf("safe default warned: %q", buf.String())
		}
	})
}

func TestConfig_RateLimitMax_Error(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "RateLimitLoginMax negative",
			mutate: func(c *Config) { c.RateLimit.LoginMax = -1 },
		},
		{
			name:   "RateLimitResetMax negative",
			mutate: func(c *Config) { c.RateLimit.ResetMax = -2 },
		},
		{
			name:   "RateLimitSignupMax negative",
			mutate: func(c *Config) { c.RateLimit.SignupMax = -5 },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://example.com"
			tt.mutate(&cfg)

			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrRateLimitMaxInvalid) {
				t.Fatalf("Validate() err = %v; want %v", err, autherr.ErrRateLimitMaxInvalid)
			}
		})
	}
}

func TestConfig_RateLimitMaxZero_Defaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.RateLimit.LoginMax = 0
	cfg.RateLimit.ResetMax = 0
	cfg.RateLimit.SignupMax = 0

	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if cfg.RateLimit.LoginMax != 10 {
		t.Errorf("got RateLimitLoginMax %d, want 10", cfg.RateLimit.LoginMax)
	}
	if cfg.RateLimit.ResetMax != 5 {
		t.Errorf("got RateLimitResetMax %d, want 5", cfg.RateLimit.ResetMax)
	}
	if cfg.RateLimit.SignupMax != 10 {
		t.Errorf("got RateLimitSignupMax %d, want 10", cfg.RateLimit.SignupMax)
	}
}

func TestConfig_SessionIdleTimeoutNegative_Error(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.IdleTimeout = -5 * time.Minute

	err := cfg.Validate()
	if !errors.Is(err, autherr.ErrSessionIdleTimeoutInvalid) {
		t.Fatalf("Validate() err = %v; want %v", err, autherr.ErrSessionIdleTimeoutInvalid)
	}
}

func TestConfig_RateLimitWindowNegative_Error(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "RateLimitLoginWindow negative",
			mutate: func(c *Config) { c.RateLimit.LoginWindow = -1 * time.Minute },
		},
		{
			name:   "RateLimitResetWindow negative",
			mutate: func(c *Config) { c.RateLimit.ResetWindow = -2 * time.Minute },
		},
		{
			name:   "RateLimitSignupWindow negative",
			mutate: func(c *Config) { c.RateLimit.SignupWindow = -3 * time.Minute },
		},
		{
			name:   "RateLimitCleanupTick negative",
			mutate: func(c *Config) { c.RateLimit.CleanupTick = -10 * time.Second },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://example.com"
			tt.mutate(&cfg)

			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrRateLimitWindowInvalid) {
				t.Fatalf("Validate() err = %v; want %v", err, autherr.ErrRateLimitWindowInvalid)
			}
		})
	}
}

func TestConfig_RateLimitWindowZero_Defaults(t *testing.T) {
	const (
		defaultWindow = 15 * time.Minute
		defaultTick   = 5 * time.Minute
	)
	tests := []struct {
		name string
		zero func(*Config)
		got  func(Config) time.Duration
		want time.Duration
	}{
		{
			name: "LoginWindow",
			zero: func(c *Config) { c.RateLimit.LoginWindow = 0 },
			got:  func(c Config) time.Duration { return c.RateLimit.LoginWindow },
			want: defaultWindow,
		},
		{
			name: "ResetWindow",
			zero: func(c *Config) { c.RateLimit.ResetWindow = 0 },
			got:  func(c Config) time.Duration { return c.RateLimit.ResetWindow },
			want: defaultWindow,
		},
		{
			name: "SignupWindow",
			zero: func(c *Config) { c.RateLimit.SignupWindow = 0 },
			got:  func(c Config) time.Duration { return c.RateLimit.SignupWindow },
			want: defaultWindow,
		},
		{
			name: "OAuthWindow",
			zero: func(c *Config) { c.RateLimit.OAuthWindow = 0 },
			got:  func(c Config) time.Duration { return c.RateLimit.OAuthWindow },
			want: defaultWindow,
		},
		{
			name: "CleanupTick",
			zero: func(c *Config) { c.RateLimit.CleanupTick = 0 },
			got:  func(c Config) time.Duration { return c.RateLimit.CleanupTick },
			want: defaultTick,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://example.com"
			tt.zero(&cfg)

			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() err = %v; want nil", err)
			}
			if got := tt.got(cfg); got != tt.want {
				t.Fatalf("%s = %v; want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestConfig_SessionCookieSameSiteNoneWithoutSecure_Error(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.CookieSameSite = http.SameSiteNoneMode
	cfg.Session.DisableSessionCookieSecure = true

	err := cfg.Validate()
	if !errors.Is(err, autherr.ErrSessionSameSiteNoneInsecure) {
		t.Fatalf("Validate() err = %v; want %v", err, autherr.ErrSessionSameSiteNoneInsecure)
	}
}

func TestConfig_SessionCookieSameSiteNoneWithSecure_Valid(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.CookieSameSite = http.SameSiteNoneMode

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}
}

func TestConfig_ZeroValueIsSecure(t *testing.T) {
	assertAllOptOutsOff := func(name string, cfg Config) {
		t.Helper()
		if cfg.Password.DisableEmailVerification {
			t.Errorf("%s: DisableEmailVerification = true; want false", name)
		}
		if cfg.Session.DisableSessionCookieSecure {
			t.Errorf("%s: DisableSessionCookieSecure = true; want false", name)
		}
		if cfg.SecurityHeaders.DisableHSTS {
			t.Errorf("%s: DisableHSTS = true; want false", name)
		}
		if cfg.SecurityHeaders.DisableHSTSIncludeSubdomains {
			t.Errorf("%s: DisableHSTSIncludeSubdomains = true; want false", name)
		}
	}

	assertAllOptOutsOff("Config{}", Config{})
	assertAllOptOutsOff("DefaultConfig()", DefaultConfig())
}

func TestConfig_SessionCookieSameSiteNoneOptOutMatrix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		disable bool
		wantErr error
	}{
		{"secure default allows None", false, nil},
		{"opt-out rejects None", true, autherr.ErrSessionSameSiteNoneInsecure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
			cfg.BaseURL = "https://example.com"
			cfg.Session.CookieSameSite = http.SameSiteNoneMode
			cfg.Session.DisableSessionCookieSecure = tc.disable

			if err := cfg.Validate(); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate() err = %v; want %v", err, tc.wantErr)
			}
		})
	}
}

func TestConfig_CookieDefaults_AppliedInValidate(t *testing.T) {
	cfg := Config{
		DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
		BaseURL:     "https://example.com",
		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMax:  10,
			ResetMax:  5,
			SignupMax: 10,
		},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected err = %v", err)
	}

	if cfg.Session.CookieName != "sid" {
		t.Errorf("SessionCookieName = %q; want %q", cfg.Session.CookieName, "sid")
	}
	if cfg.Session.CookiePath != "/" {
		t.Errorf("SessionCookiePath = %q; want %q", cfg.Session.CookiePath, "/")
	}
	if cfg.CSRF.CookieName != "csrf_token" {
		t.Errorf("CSRFCookieName = %q; want %q", cfg.CSRF.CookieName, "csrf_token")
	}
	if cfg.CSRF.HeaderName != "X-CSRF-Token" {
		t.Errorf("CSRFHeaderName = %q; want %q", cfg.CSRF.HeaderName, "X-CSRF-Token")
	}
	if cfg.Session.CookieSameSite != http.SameSiteLaxMode {
		t.Errorf("SessionCookieSameSite = %v; want %v", cfg.Session.CookieSameSite, http.SameSiteLaxMode)
	}
}

func TestConfig_CookieAndHeaderRFCValidation(t *testing.T) {
	baseCfg := func() Config {
		c := DefaultConfig()
		c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		c.BaseURL = "https://example.com"
		return c
	}

	t.Run("invalid session cookie name", func(t *testing.T) {
		invalidNames := []string{"bad sid", "sid;name", "sid=val", "sid,name", "sid/name", "sid@domain", "sid{1}"}
		for _, name := range invalidNames {
			cfg := baseCfg()
			cfg.Session.CookieName = name
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionCookieNameInvalid) {
				t.Errorf("Validate(%q) err = %v; want ErrSessionCookieNameInvalid", name, err)
			}
		}
	})

	t.Run("valid custom session cookie name", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Session.CookieName = "custom_session-id.v1"
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected err = %v", err)
		}
	})

	t.Run("invalid session cookie path", func(t *testing.T) {
		invalidPaths := []string{"no-leading-slash", "/path;semicolon", "/path\x00null"}
		for _, p := range invalidPaths {
			cfg := baseCfg()
			cfg.Session.CookiePath = p
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionCookiePathInvalid) {
				t.Errorf("Validate(path=%q) err = %v; want ErrSessionCookiePathInvalid", p, err)
			}
		}
	})

	t.Run("session path must cover mounted prefixes", func(t *testing.T) {
		narrowPaths := []string{
			"/api/auth", "/sessions",
			"/api/v1/auth", "/auth/oauth", "//",
		}
		for _, p := range narrowPaths {
			cfg := baseCfg()
			cfg.Session.CookiePath = p
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionCookiePathInvalid) {
				t.Errorf("Validate(path=%q) err = %v; "+
					"want ErrSessionCookiePathInvalid", p, err)
			}
		}
	})

	t.Run("valid session cookie path", func(t *testing.T) {
		for _, p := range []string{"/", "", "/auth"} {
			cfg := baseCfg()
			cfg.Session.CookiePath = p
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate(path=%q) unexpected err = %v", p, err)
			}
			want := p
			if want == "" {
				want = "/"
			}
			if cfg.Session.CookiePath != want {
				t.Errorf("path=%q normalized to %q; want %q",
					p, cfg.Session.CookiePath, want)
			}
		}
	})

	t.Run("oauth path must cover mounted prefixes", func(t *testing.T) {
		narrowPaths := []string{
			"/api/auth", "/sessions",
			"/api/v1/auth", "/auth/oauth", "//",
		}
		for _, p := range narrowPaths {
			cfg := baseCfg()
			cfg.OAuth.StateCookiePath = p
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrOAuthStateCookiePathInvalid) {
				t.Errorf("Validate(state path=%q) err = %v; "+
					"want ErrOAuthStateCookiePathInvalid", p, err)
			}
		}
	})

	t.Run("valid oauth state cookie path", func(t *testing.T) {
		for _, p := range []string{"/", "", "/auth"} {
			cfg := baseCfg()
			cfg.OAuth.StateCookiePath = p
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate(state path=%q) unexpected err = %v", p, err)
			}
			want := p
			if want == "" {
				want = "/"
			}
			if cfg.OAuth.StateCookiePath != want {
				t.Errorf("state path=%q normalized to %q; want %q",
					p, cfg.OAuth.StateCookiePath, want)
			}
		}
	})

	t.Run("effective cookie paths fall back to root", func(t *testing.T) {
		if got := EffectiveSessionCookiePath(nil); got != "/" {
			t.Errorf("EffectiveSessionCookiePath(nil) = %q; want /", got)
		}
		if got := EffectiveStateCookiePath(nil); got != "/" {
			t.Errorf("EffectiveStateCookiePath(nil) = %q; want /", got)
		}
		for _, tc := range []struct{ path, want string }{
			{"", "/"},
			{"/", "/"},
			{"/auth", "/auth"},
			{"/auth/", "/"},
			{"/auth/oauth", "/"},
			{"/sessions", "/"},
			{"relative/path", "/"},
			{"/auth;x", "/"},
			{"/auth\x00x", "/"},
			{"//", "/"},
		} {
			cfg := baseCfg()
			cfg.Session.CookiePath = tc.path
			cfg.OAuth.StateCookiePath = tc.path
			if got := EffectiveSessionCookiePath(&cfg); got != tc.want {
				t.Errorf("EffectiveSessionCookiePath(%q) = %q; want %q", tc.path, got, tc.want)
			}
			if got := EffectiveStateCookiePath(&cfg); got != tc.want {
				t.Errorf("EffectiveStateCookiePath(%q) = %q; want %q", tc.path, got, tc.want)
			}
		}
	})

	t.Run("invalid session cookie domain", func(t *testing.T) {
		invalidDomains := []string{"example .com", "example;com", "example\x00.com"}
		for _, d := range invalidDomains {
			cfg := baseCfg()
			cfg.Session.CookieDomain = d
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionCookieDomainInvalid) {
				t.Errorf("Validate(domain=%q) err = %v; want ErrSessionCookieDomainInvalid", d, err)
			}
		}
	})

	t.Run("invalid CSRF cookie name", func(t *testing.T) {
		invalidNames := []string{"csrf token", "csrf;tok", "csrf@tok", "csrf/token"}
		for _, name := range invalidNames {
			cfg := baseCfg()
			cfg.CSRF.CookieName = name
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrCSRFCookieNameInvalid) {
				t.Errorf("Validate(csrf_cookie=%q) err = %v; want ErrCSRFCookieNameInvalid", name, err)
			}
		}
	})

	t.Run("valid custom CSRF cookie name", func(t *testing.T) {
		cfg := baseCfg()
		cfg.CSRF.CookieName = "my-csrf_token.v2"
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected err = %v", err)
		}
	})

	t.Run("CSRF cookie name collides with session cookie name", func(t *testing.T) {
		cfg := baseCfg()
		cfg.CSRF.CookieName = cfg.Session.CookieName
		if err := cfg.Validate(); !errors.Is(err, autherr.ErrCSRFCookieNameCollision) {
			t.Errorf("Validate() err = %v; want ErrCSRFCookieNameCollision", err)
		}
	})

	t.Run("invalid CSRF header name", func(t *testing.T) {
		invalidHeaders := []string{"Bad Header", "Header:Name", "Header@Name", "Header/Name"}
		for _, h := range invalidHeaders {
			cfg := baseCfg()
			cfg.CSRF.HeaderName = h
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrCSRFHeaderNameInvalid) {
				t.Errorf("Validate(csrf_header=%q) err = %v; want ErrCSRFHeaderNameInvalid", h, err)
			}
		}
	})

	t.Run("valid custom CSRF header name", func(t *testing.T) {
		cfg := baseCfg()
		cfg.CSRF.HeaderName = "X-App-CSRF-Token"
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpected err = %v", err)
		}
	})
}

func TestConfig_DatabaseURL_Validation(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr error
	}{
		{
			name:    "valid postgres scheme with port and db",
			url:     "postgres://user:pass@localhost:5432/mydb",
			wantErr: nil,
		},
		{
			name:    "valid postgresql scheme",
			url:     "postgresql://user:pass@127.0.0.1:5432/mydb?sslmode=disable",
			wantErr: nil,
		},
		{
			name:    "valid postgresql scheme with unix domain socket in host query",
			url:     "postgresql:///mydb?host=/var/run/postgresql",
			wantErr: nil,
		},
		{
			name:    "rejects postgres scheme with unsupported socket query parameter",
			url:     "postgres:///mydb?socket=/var/run/postgresql/.s.PGSQL.5432",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "valid postgresql scheme with credentials and socket query",
			url:     "postgresql://user:pass@/mydb?host=/var/run/postgresql",
			wantErr: nil,
		},
		{
			name:    "missing host and query socket in postgres url",
			url:     "postgres:///mydb",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "empty host query parameter in postgres url",
			url:     "postgresql:///mydb?host=",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "empty database URL returns ErrDatabaseURLRequired",
			url:     "",
			wantErr: autherr.ErrDatabaseURLRequired,
		},
		{
			name:    "malformed scheme prefix",
			url:     "://bad-url",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "unsupported scheme http",
			url:     "http://localhost:5432/mydb",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "unsupported scheme mysql",
			url:     "mysql://user:pass@localhost:3306/mydb",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "missing host in postgres url",
			url:     "postgres://",
			wantErr: autherr.ErrDatabaseURLInvalid,
		},
		{
			name:    "valid keyword dsn with password containing scheme separator",
			url:     "host=localhost port=5432 user=postgres dbname=mydb password='https://secret-vault/token'",
			wantErr: nil,
		},
		{
			name:    "valid keyword dsn with double-quoted password containing scheme separator",
			url:     `host=localhost port=5432 user=postgres dbname=mydb password="custom://auth-token"`,
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.BaseURL = "https://example.com"
			cfg.DatabaseURL = tt.url

			err := cfg.Validate()
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Validate() unexpected err = %v", err)
				}
			} else {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Validate() err = %v; want %v", err, tt.wantErr)
				}
			}
		})
	}
}

func TestConfig_CookieDomain_RFC6265Boundaries(t *testing.T) {
	baseCfg := func() Config {
		c := DefaultConfig()
		c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		c.BaseURL = "https://example.com"
		return c
	}

	invalidDomains := []struct {
		name   string
		domain string
	}{
		{"contains port", "example.com:8080"},
		{"contains http scheme", "http://example.com"},
		{"contains https scheme", "https://example.com"},
		{"contains path slash", "example.com/path"},
		{"contains backslash", "example.com\\path"},
		{"contains space", "example .com"},
		{"contains semicolon", "example;com"},
		{"contains control char", "example\x00.com"},
		{"contains query param", "example.com?foo=bar"},
		{"contains fragment", "example.com#anchor"},
	}

	for _, tt := range invalidDomains {
		t.Run("rejects "+tt.name, func(t *testing.T) {
			cfg := baseCfg()
			cfg.Session.CookieDomain = tt.domain
			err := cfg.Validate()
			if !errors.Is(err, autherr.ErrSessionCookieDomainInvalid) {
				t.Fatalf("Validate(domain=%q) err = %v; want ErrSessionCookieDomainInvalid", tt.domain, err)
			}
		})
	}

	validDomains := []string{
		"",
		"example.com",
		".example.com",
		"auth.sub.example.com",
		"localhost",
	}

	for _, d := range validDomains {
		t.Run("accepts valid domain "+d, func(t *testing.T) {
			cfg := baseCfg()
			cfg.Session.CookieDomain = d
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(domain=%q) unexpected err = %v", d, err)
			}
		})
	}
}

func TestConfig_PasswordLength_Boundaries(t *testing.T) {
	baseCfg := func() Config {
		c := DefaultConfig()
		c.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
		c.BaseURL = "https://example.com"
		return c
	}

	t.Run("min length below 8 is rejected", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Password.MinLength = 7
		if err := cfg.Validate(); !errors.Is(err, autherr.ErrPasswordMinLengthTooShort) {
			t.Fatalf("expected ErrPasswordMinLengthTooShort, got %v", err)
		}
	})

	t.Run("max length exceeding 128 is rejected", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Password.MinLength = 8
		cfg.Password.MaxLength = 129
		if err := cfg.Validate(); !errors.Is(err, autherr.ErrPasswordMaxLengthInvalid) {
			t.Fatalf("expected ErrPasswordMaxLengthInvalid, got %v", err)
		}
	})

	t.Run("min length greater than 128 is rejected via max length check", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Password.MinLength = 130
		cfg.Password.MaxLength = 140
		if err := cfg.Validate(); !errors.Is(err, autherr.ErrPasswordMaxLengthInvalid) {
			t.Fatalf("expected ErrPasswordMaxLengthInvalid, got %v", err)
		}
	})
}

func TestConfig_SecretRedaction_LogValue_String(t *testing.T) {
	t.Run("RedactURL credentials masking", func(t *testing.T) {
		cases := []struct {
			input string
			want  string
		}{
			{"postgres://user:secret@localhost:5432/mydb?sslmode=disable", "postgres://user:REDACTED@localhost:5432/mydb?sslmode=disable"},
			{"postgres://:secret@localhost:5432/mydb", "postgres://:REDACTED@localhost:5432/mydb"},
			{"postgres://localhost:5432/mydb", "postgres://localhost:5432/mydb"},
			{"postgres://localhost:5432/mydb?password=secret", "postgres://localhost:5432/mydb?password=REDACTED"},
			{"postgres://localhost:5432/mydb?token=topsecret&sslmode=disable", "postgres://localhost:5432/mydb?sslmode=disable&token=REDACTED"},
			{"postgres://localhost:5432/mydb?api_key=mykey&pass=mypass", "postgres://localhost:5432/mydb?api_key=REDACTED&pass=REDACTED"},
			{"postgres://user:secret1@localhost:5432/mydb?password=secret2&sslmode=disable", "postgres://user:REDACTED@localhost:5432/mydb?password=REDACTED&sslmode=disable"},
			{"postgresql:///mydb?host=/var/run/postgresql&password=secret", "postgresql:///mydb?host=%2Fvar%2Frun%2Fpostgresql&password=REDACTED"},
			{"host=localhost user=alice password=secret dbname=mydb", "host=localhost user=alice password=REDACTED dbname=mydb"},
			{`user=foo password="bar with spaces" dbname=baz`, `user=foo password=REDACTED dbname=baz`},
			{`user=foo password='bar with spaces' dbname=baz`, `user=foo password=REDACTED dbname=baz`},
			{`host=localhost user=alice password = "bar with spaces" dbname=mydb`, `host=localhost user=alice password = REDACTED dbname=mydb`},
			{`host=localhost pass="my pass" token='secret token' dbname=mydb`, `host=localhost pass=REDACTED token=REDACTED dbname=mydb`},
			{`user=foo password="bar \"with\" spaces" dbname=baz`, `user=foo password=REDACTED dbname=baz`},
			{"", ""},
		}

		for _, tc := range cases {
			if got := RedactURL(tc.input); got != tc.want {
				t.Errorf("RedactURL(%q) = %q; want %q", tc.input, got, tc.want)
			}
		}
	})

	t.Run("RedactURL unix socket and query secret", func(t *testing.T) {
		raw := "postgresql:///mydb?host=/var/run/postgresql&password=supersecret"
		got := RedactURL(raw)
		if strings.Contains(got, "supersecret") {
			t.Errorf("RedactURL leaked plaintext secret: %q", got)
		}
		if !strings.Contains(got, "password=REDACTED") {
			t.Errorf("expected password=REDACTED, got: %q", got)
		}
	})

	t.Run("RedactURL quoted DSN with spaces", func(t *testing.T) {
		raw := `user=foo password="bar with spaces" dbname=baz`
		got := RedactURL(raw)
		if strings.Contains(got, "bar with spaces") {
			t.Errorf("RedactURL leaked plaintext password: %q", got)
		}
		want := `user=foo password=REDACTED dbname=baz`
		if got != want {
			t.Errorf("RedactURL(%q) = %q; want %q", raw, got, want)
		}
	})

	t.Run("Config.LogValue redacts DatabaseURL", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.DatabaseURL = "postgres://admin:supersecret@localhost:5432/auth_db"
		cfg.BaseURL = "https://auth.example.com"

		val := cfg.LogValue()
		if val.Kind() != slog.KindGroup {
			t.Fatalf("LogValue kind = %v; want KindGroup", val.Kind())
		}

		var dbURLValue string
		for _, attr := range val.Group() {
			if attr.Key == "database_url" {
				dbURLValue = attr.Value.String()
			}
		}

		if strings.Contains(dbURLValue, "supersecret") {
			t.Fatalf("DatabaseURL in LogValue leaked plaintext password: %q", dbURLValue)
		}
		if !strings.Contains(dbURLValue, "REDACTED") {
			t.Fatalf("DatabaseURL in LogValue expected REDACTED: %q", dbURLValue)
		}
	})

	t.Run("Config.String redacts DatabaseURL", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.DatabaseURL = "postgres://admin:supersecret@localhost:5432/auth_db"

		str := cfg.String()
		if strings.Contains(str, "supersecret") {
			t.Fatalf("Config.String() leaked plaintext password: %q", str)
		}
		if !strings.Contains(str, "REDACTED") {
			t.Fatalf("Config.String() expected REDACTED, got: %q", str)
		}
	})

	t.Run("ProviderConfig redacts ClientSecret", func(t *testing.T) {
		oauthCfg := ProviderConfig{
			ClientID:     "my-client-id",
			ClientSecret: "top-secret-token",
			RedirectURL:  "https://example.com/callback",
		}

		val := oauthCfg.LogValue()
		var secretVal string
		for _, attr := range val.Group() {
			if attr.Key == "client_secret" {
				secretVal = attr.Value.String()
			}
		}
		if strings.Contains(secretVal, "top-secret-token") {
			t.Fatalf("ProviderConfig.LogValue leaked client secret: %q", secretVal)
		}
		if secretVal != "[REDACTED]" {
			t.Fatalf("ProviderConfig.LogValue expected [REDACTED], got: %q", secretVal)
		}

		str := oauthCfg.String()
		if strings.Contains(str, "top-secret-token") {
			t.Fatalf("ProviderConfig.String() leaked client secret: %q", str)
		}
	})

	t.Run("TOTPConfig redacts EncryptionKey", func(t *testing.T) {
		totpCfg := TOTPConfig{
			EncryptionKey:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Issuer:               "test-app",
			ChallengeTokenTTL:    10 * time.Minute,
			AttemptWindow:        5 * time.Minute,
			MaxAttemptsPerWindow: 5,
		}

		val := totpCfg.LogValue()
		var secretVal string
		for _, attr := range val.Group() {
			if attr.Key == "encryption_key" {
				secretVal = attr.Value.String()
			}
		}
		if strings.Contains(secretVal, "0123456789abcdef") {
			t.Fatalf("TOTPConfig.LogValue leaked encryption key: %q", secretVal)
		}
		if secretVal != "[REDACTED]" {
			t.Fatalf("TOTPConfig.LogValue expected [REDACTED], got: %q", secretVal)
		}

		str := totpCfg.String()
		if strings.Contains(str, "0123456789abcdef") {
			t.Fatalf("TOTPConfig.String() leaked encryption key: %q", str)
		}
		if !strings.Contains(str, "EncryptionKey: [REDACTED]") {
			t.Fatalf("TOTPConfig.String() expected EncryptionKey: [REDACTED], got: %q", str)
		}

		formatted := fmt.Sprintf("%+v", totpCfg)
		if strings.Contains(formatted, "0123456789abcdef") {
			t.Fatalf("fmt.Sprintf(%%+v) leaked encryption key: %q", formatted)
		}
		if !strings.Contains(formatted, "EncryptionKey: [REDACTED]") {
			t.Fatalf("fmt.Sprintf(%%+v) expected EncryptionKey: [REDACTED], got: %q", formatted)
		}

		emptyCfg := TOTPConfig{Issuer: "test-app"}
		if strings.Contains(emptyCfg.String(), "[REDACTED]") {
			t.Fatalf("empty EncryptionKey should not contain [REDACTED], got: %q", emptyCfg.String())
		}
	})
}

func TestProviderConfigJSONExcludesSecrets(t *testing.T) {
	const (
		clientID     = "sentinel-client-id"
		clientSecret = "sentinel-client-secret"
		privateKey   = "sentinel-private-key"
	)
	provider := ProviderConfig{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Apple:        AppleConfig{PrivateKey: privateKey},
	}

	direct, err := json.Marshal(provider)
	if err != nil {
		t.Fatalf("marshal ProviderConfig: %v", err)
	}
	viaOAuth, err := json.Marshal(OAuthConfig{
		Providers: map[string]ProviderConfig{"apple": provider},
	})
	if err != nil {
		t.Fatalf("marshal OAuthConfig: %v", err)
	}

	for _, out := range []string{string(direct), string(viaOAuth)} {
		for _, secret := range []string{clientSecret, privateKey} {
			if strings.Contains(out, secret) {
				t.Errorf("JSON output leaked %q: %s", secret, out)
			}
		}
		if !strings.Contains(out, clientID) {
			t.Errorf("JSON output missing non-secret ClientID: %s", out)
		}
	}

	var decoded ProviderConfig
	raw := `{"ClientID":"id","ClientSecret":"secret","Apple":{"PrivateKey":"key"}}`
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("unmarshal ProviderConfig: %v", err)
	}
	if decoded.ClientSecret != "" || decoded.Apple.PrivateKey != "" {
		t.Errorf("unmarshal populated secrets: ClientSecret=%q PrivateKey=%q",
			decoded.ClientSecret, decoded.Apple.PrivateKey)
	}
}

func TestConfigSecretsMaskedUnderFormatVerbs(t *testing.T) {
	const (
		dbPassword    = "db-super-secret"
		stateSecret   = "state-super-secret"
		tokenKEK      = "kek-super-secret"
		clientSecret  = "provider-super-secret"
		privateKey    = "private-key-super-secret"
		totpKey       = "totp-super-secret"
		totpKeyring   = "totp-keyring-super-secret"
		msSecret      = "microsoft-super-secret"
		fbSecret      = "facebook-super-secret"
		discordSecret = "discord-super-secret"
		xSecret       = "x-super-secret"
	)

	provider := ProviderConfig{ClientID: "id", ClientSecret: clientSecret, Apple: AppleConfig{PrivateKey: privateKey}}
	oauthCfg := OAuthConfig{
		Providers: map[string]ProviderConfig{"google": provider},
		Microsoft: &MicrosoftConfig{
			ClientID:     "ms-id",
			ClientSecret: msSecret,
		},
		Facebook: &FacebookConfig{
			AppID:     "fb-id",
			AppSecret: fbSecret,
		},
		Discord: &DiscordConfig{
			ClientID:     "discord-id",
			ClientSecret: discordSecret,
		},
		X: &XConfig{
			ClientID:     "x-id",
			ClientSecret: xSecret,
		},
		StateSecret: stateSecret,
		TokenKEK:    tokenKEK,
	}
	cfg := Config{
		DatabaseURL: "postgres://admin:" + dbPassword + "@localhost:5432/auth",
		OAuth:       oauthCfg,
		TOTP:        TOTPConfig{EncryptionKey: totpKey, Keyring: totpKeyring},
	}

	cases := []struct {
		name    string
		value   any
		secrets []string
	}{
		{"Config", cfg, []string{dbPassword, stateSecret, tokenKEK, clientSecret, privateKey, totpKey, totpKeyring}},
		{"OAuthConfig", oauthCfg, []string{stateSecret, tokenKEK, clientSecret, privateKey, msSecret, fbSecret, discordSecret, xSecret}},
		{"ProviderConfig", provider, []string{clientSecret, privateKey}},
		{"AppleConfig", provider.Apple, []string{privateKey}},
		{"TOTPConfig", cfg.TOTP, []string{totpKey, totpKeyring}},
		{"MicrosoftConfig", *oauthCfg.Microsoft, []string{msSecret}},
		{"FacebookConfig", *oauthCfg.Facebook, []string{fbSecret}},
		{"DiscordConfig", *oauthCfg.Discord, []string{discordSecret}},
		{"XConfig", *oauthCfg.X, []string{xSecret}},
	}
	for _, tc := range cases {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			out := fmt.Sprintf(verb, tc.value)
			for _, secret := range tc.secrets {
				if strings.Contains(out, secret) {
					t.Errorf("%s under %s leaked %q: %s", tc.name, verb, secret, out)
				}
			}
		}
	}
}
func TestConfigValidate_SecurityHeaders(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf(`DefaultConfig Validate = %v`, err)
	}

	badFrame := DefaultConfig()
	badFrame.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	badFrame.BaseURL = "https://example.com"
	badFrame.SecurityHeaders.FrameOptions = `ALLOW`
	if err := badFrame.Validate(); !errors.Is(err, autherr.ErrFrameOptionsInvalid) {
		t.Errorf(`FrameOptions err = %v`, err)
	}

	negHSTS := DefaultConfig()
	negHSTS.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	negHSTS.BaseURL = "https://example.com"
	negHSTS.SecurityHeaders.HSTSMaxAge = -time.Second
	if err := negHSTS.Validate(); !errors.Is(err, autherr.ErrHSTSMaxAgeNegative) {
		t.Errorf(`HSTSMaxAge err = %v`, err)
	}

	subSecondHSTS := DefaultConfig()
	subSecondHSTS.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	subSecondHSTS.BaseURL = "https://example.com"
	subSecondHSTS.SecurityHeaders.HSTSMaxAge = 500 * time.Millisecond
	if err := subSecondHSTS.Validate(); !errors.Is(err, autherr.ErrHSTSMaxAgeTooSmall) {
		t.Errorf(`sub-second HSTSMaxAge err = %v`, err)
	}

	badRef := DefaultConfig()
	badRef.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	badRef.BaseURL = "https://example.com"
	badRef.SecurityHeaders.ReferrerPolicy = `nope`
	if err := badRef.Validate(); !errors.Is(err, autherr.ErrReferrerPolicyInvalid) {
		t.Errorf(`ReferrerPolicy err = %v`, err)
	}

	zeroCSRF := DefaultConfig()
	zeroCSRF.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	zeroCSRF.BaseURL = "https://example.com"
	zeroCSRF.CSRF.CookieMaxAge = -time.Second
	if err := zeroCSRF.Validate(); !errors.Is(err, autherr.ErrCSRFCookieMaxAgeInvalid) {
		t.Errorf(`CSRFCookieMaxAge err = %v`, err)
	}

	subSecondCSRF := DefaultConfig()
	subSecondCSRF.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	subSecondCSRF.BaseURL = "https://example.com"
	subSecondCSRF.CSRF.CookieMaxAge = 500 * time.Millisecond
	if err := subSecondCSRF.Validate(); !errors.Is(err, autherr.ErrCSRFCookieMaxAgeInvalid) {
		t.Errorf(`sub-second CSRFCookieMaxAge err = %v`, err)
	}
}

func TestDatabaseType_Validation(t *testing.T) {
	t.Run("default empty is treated as postgres", func(t *testing.T) {
		cfg := Config{
			DatabaseURL: "postgres://user:pass@localhost:5432/testdb",
			BaseURL:     "https://example.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if cfg.DatabaseType != DatabaseTypePostgres {
			t.Errorf("got %q, want %q", cfg.DatabaseType, DatabaseTypePostgres)
		}
	})

	t.Run("explicit postgres", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypePostgres,
			DatabaseURL:  "postgres://user:pass@localhost:5432/testdb",
			BaseURL:      "https://example.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("unsupported database type", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseType("sqlite"),
			DatabaseURL:  "sqlite://auth.db",
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for unsupported database type, got nil")
		}
		if !errors.Is(err, autherr.ErrDatabaseUnsupported) {
			t.Errorf("got %v, want ErrDatabaseUnsupported", err)
		}
	})

	t.Run("mysql valid config", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMySQL,
			DatabaseURL:  "user:pass@tcp(127.0.0.1:3306)/auth?parseTime=true",
			BaseURL:      "https://example.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if cfg.MaxOpenConns != 25 {
			t.Errorf("expected MaxOpenConns 25, got %d", cfg.MaxOpenConns)
		}
	})

	t.Run("mysql missing DSN", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMySQL,
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for empty MySQL DSN, got nil")
		}
	})

	t.Run("mysql missing parseTime", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMySQL,
			DatabaseURL:  "user:pass@tcp(127.0.0.1:3306)/auth",
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for missing parseTime=true, got nil")
		}
	})

	t.Run("mongodb valid uri", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017/auth",
			BaseURL:      "https://example.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("mongodb valid srv uri", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb+srv://user:pass@cluster0.example.com/mydb",
			BaseURL:      "https://example.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("mongodb missing uri", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for empty Mongo URI, got nil")
		}
	})

	t.Run("mongodb invalid prefix", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "http://localhost:27017/auth",
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for invalid Mongo URI prefix, got nil")
		}
	})

	t.Run("mongodb empty database returns ErrInvalidConfig", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017",
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for empty MongoDB database, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidConfig) {
			t.Errorf("got %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("mongodb negative connect timeout returns ErrInvalidConfig", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017/auth",
			BaseURL:      "https://example.com",
			MongoDB: MongoDBConfig{
				Database:       "auth",
				ConnectTimeout: -1 * time.Second,
			},
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for negative ConnectTimeout, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidConfig) {
			t.Errorf("got %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("mongodb negative server selection timeout returns ErrInvalidConfig", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017/auth",
			BaseURL:      "https://example.com",
			MongoDB: MongoDBConfig{
				Database:               "auth",
				ServerSelectionTimeout: -1 * time.Second,
			},
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for negative ServerSelectionTimeout, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidConfig) {
			t.Errorf("got %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("mongodb negative max conn idle time returns ErrInvalidConfig", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017/auth",
			BaseURL:      "https://example.com",
			MongoDB: MongoDBConfig{
				Database:        "auth",
				MaxConnIdleTime: -1 * time.Second,
			},
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for negative MaxConnIdleTime, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidConfig) {
			t.Errorf("got %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("mongodb invalid query timeout returns ErrInvalidConfig", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017/auth?connectTimeoutMS=-5",
			BaseURL:      "https://example.com",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error for negative connectTimeoutMS query, got nil")
		}
		if !errors.Is(err, autherr.ErrInvalidConfig) {
			t.Errorf("got %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("mongodb explicit valid config", func(t *testing.T) {
		cfg := Config{
			DatabaseType: DatabaseTypeMongoDB,
			DatabaseURL:  "mongodb://user:pass@localhost:27017",
			BaseURL:      "https://example.com",
			MongoDB: MongoDBConfig{
				Database:               "custom_auth",
				ConnectTimeout:         5 * time.Second,
				ServerSelectionTimeout: 5 * time.Second,
				MaxConnIdleTime:        10 * time.Minute,
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if cfg.MongoDB.Database != "custom_auth" {
			t.Errorf("got %q, want %q", cfg.MongoDB.Database, "custom_auth")
		}
	})
}

func TestRedactURL_Dialects(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		expected string
	}{
		{
			name:     "postgres standard",
			raw:      "postgres://admin:secret123@localhost:5432/mydb?sslmode=disable",
			expected: "postgres://admin:REDACTED@localhost:5432/mydb?sslmode=disable",
		},
		{
			name:     "mysql dsn",
			raw:      "root:secret123@tcp(127.0.0.1:3306)/auth?parseTime=true",
			expected: "root:REDACTED@tcp(127.0.0.1:3306)/auth?parseTime=true",
		},
		{
			name:     "mysql dsn password with @ symbol",
			raw:      "user:p@ss@word@tcp(127.0.0.1:3306)/db",
			expected: "user:REDACTED@tcp(127.0.0.1:3306)/db",
		},
		{
			name:     "mysql dsn unix socket password with @ symbol",
			raw:      "user:p@ss@word@unix(/var/run/mysqld/mysqld.sock)/db",
			expected: "user:REDACTED@unix(/var/run/mysqld/mysqld.sock)/db",
		},
		{
			name:     "mongo standard uri",
			raw:      "mongodb://admin:secret123@localhost:27017/auth",
			expected: "mongodb://admin:REDACTED@localhost:27017/auth",
		},
		{
			name:     "mongo srv uri",
			raw:      "mongodb+srv://admin:secret123@cluster0.example.com/auth",
			expected: "mongodb+srv://admin:REDACTED@cluster0.example.com/auth",
		},
		{
			name:     "no password",
			raw:      "localhost:5432/mydb",
			expected: "localhost:5432/mydb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactURL(tc.raw)
			if got != tc.expected {
				t.Errorf("RedactURL(%q) = %q, want %q", tc.raw, got, tc.expected)
			}
		})
	}
}

func TestRedactURL_MySQLPasswordsWithAtSymbol(t *testing.T) {
	rawDSN := "user:p@ss@word@tcp(127.0.0.1:3306)/auth_db?charset=utf8mb4&parseTime=True"
	redacted := RedactURL(rawDSN)

	if strings.Contains(redacted, "p@ss@word") {
		t.Fatalf("RedactURL leaked password containing @: %s", redacted)
	}
	if !strings.Contains(redacted, "user:REDACTED@tcp(127.0.0.1:3306)/auth_db") {
		t.Fatalf("unexpected redacted DSN format: %s", redacted)
	}

	cfg := DefaultConfig()
	cfg.DatabaseType = DatabaseTypeMySQL
	cfg.DatabaseURL = rawDSN

	logVal := cfg.LogValue()
	logStr := fmt.Sprintf("%v", logVal)
	if strings.Contains(logStr, "p@ss@word") {
		t.Fatalf("Config.LogValue leaked password containing @: %s", logStr)
	}

	cfgStr := cfg.String()
	if strings.Contains(cfgStr, "p@ss@word") {
		t.Fatalf("Config.String leaked password containing @: %s", cfgStr)
	}
}

func TestConfigValidate_MongoDBDefaultsAppliedWhenUnset(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DatabaseType = DatabaseTypeMongoDB
	cfg.DatabaseURL = "mongodb://localhost:27017/auth"
	cfg.BaseURL = "http://localhost:8080"

	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	if cfg.MongoDB.ConnectTimeout != 10*time.Second {
		t.Errorf("got MongoDB.ConnectTimeout %v, want 10s", cfg.MongoDB.ConnectTimeout)
	}
	if cfg.MongoDB.ServerSelectionTimeout != 10*time.Second {
		t.Errorf("got MongoDB.ServerSelectionTimeout %v, want 10s", cfg.MongoDB.ServerSelectionTimeout)
	}
	if cfg.MongoDB.MaxConnIdleTime != 30*time.Minute {
		t.Errorf("got MongoDB.MaxConnIdleTime %v, want 30m", cfg.MongoDB.MaxConnIdleTime)
	}
}

func TestConfigValidate_DisabledProviderWithIncompleteCredentialsBoots(t *testing.T) {
	off := false
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "disabled provider in map with empty credentials",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"discord": {
						Enabled: false,
					},
				}
			},
		},
		{
			name: "disabled provider in map with partial credentials",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"google": {
						ClientID: "google-id",
						Enabled:  false,
					},
				}
			},
		},
		{
			name: "disabled provider in map with incomplete typed struct",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"microsoft": {
						Enabled: false,
					},
				}
				c.OAuth.Microsoft = &MicrosoftConfig{
					ClientID: "ms-client-id",
				}
			},
		},
		{
			name: "disabled typed provider with missing credentials",
			mutate: func(c *Config) {
				c.OAuth.Microsoft = &MicrosoftConfig{
					Enabled:  &off,
					ClientID: "ms-client-id",
				}
			},
		},
		{
			name: "typed disabled overrides enabled map entry with missing credentials",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"discord": {
						Enabled:  true,
						ClientID: "discord-id",
					},
				}
				c.OAuth.Discord = &DiscordConfig{
					Enabled: &off,
				}
			},
		},
		{
			name: "map disabled overrides typed enabled with missing credentials",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"facebook": {
						Enabled: false,
					},
				}
				c.OAuth.Facebook = &FacebookConfig{
					AppID: "fb-app-id",
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validOAuthBase()
			tt.mutate(&cfg)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v; want nil for disabled provider", err)
			}
		})
	}
}

func TestConfigValidate_SplitCredentialsBoot(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		mutate   func(*Config)
		wantID   string
		wantSec  string
		wantURI  string
	}{
		{
			name:     "microsoft client ID in map and secret in typed",
			provider: "microsoft",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"microsoft": {
						ClientID:    "ms-map-id",
						RedirectURL: "https://example.com/callback",
						Enabled:     true,
						Entra:       EntraConfig{Tenant: "common"},
					},
				}
				c.OAuth.Microsoft = &MicrosoftConfig{
					ClientSecret: "ms-typed-secret",
				}
			},
			wantID:  "ms-map-id",
			wantSec: "ms-typed-secret",
			wantURI: "https://example.com/callback",
		},
		{
			name:     "discord client secret in map and id/redirect in typed",
			provider: "discord",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"discord": {
						ClientSecret: "discord-map-secret",
						Enabled:      true,
					},
				}
				c.OAuth.Discord = &DiscordConfig{
					ClientID:    "discord-typed-id",
					RedirectURI: "https://example.com/discord/callback",
				}
			},
			wantID:  "discord-typed-id",
			wantSec: "discord-map-secret",
			wantURI: "https://example.com/discord/callback",
		},
		{
			name:     "facebook app id in typed and secret/redirect in map",
			provider: "facebook",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"facebook": {
						ClientSecret: "fb-map-secret",
						RedirectURL:  "https://example.com/fb/callback",
						Enabled:      true,
					},
				}
				c.OAuth.Facebook = &FacebookConfig{
					AppID: "fb-typed-id",
				}
			},
			wantID:  "fb-typed-id",
			wantSec: "fb-map-secret",
			wantURI: "https://example.com/fb/callback",
		},
		{
			name:     "x client id and redirect in map and secret in typed",
			provider: "x",
			mutate: func(c *Config) {
				c.OAuth.Providers = map[string]ProviderConfig{
					"x": {
						ClientID:    "x-map-id",
						RedirectURL: "https://example.com/x/callback",
						Enabled:     true,
					},
				}
				c.OAuth.X = &XConfig{
					ClientSecret: "x-typed-secret",
				}
			},
			wantID:  "x-map-id",
			wantSec: "x-typed-secret",
			wantURI: "https://example.com/x/callback",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validOAuthBase()
			tt.mutate(&cfg)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v; want nil for valid split-credential config", err)
			}
			p, ok := cfg.OAuth.Providers[tt.provider]
			if !ok {
				t.Fatalf("provider %q not found in merged Providers map", tt.provider)
			}
			if !p.Enabled {
				t.Fatalf("provider %q Enabled = false; want true", tt.provider)
			}
			if p.ClientID != tt.wantID {
				t.Errorf("ClientID = %q; want %q", p.ClientID, tt.wantID)
			}
			if p.ClientSecret != tt.wantSec {
				t.Errorf("ClientSecret = %q; want %q", p.ClientSecret, tt.wantSec)
			}
			if p.RedirectURL != tt.wantURI {
				t.Errorf("RedirectURL = %q; want %q", p.RedirectURL, tt.wantURI)
			}
		})
	}
}

func TestConfig_ValidateForExternalStore(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.DatabaseURL = ""

	if err := cfg.Validate(); !errors.Is(err, autherr.ErrDatabaseURLRequired) {
		t.Fatalf("Validate() err = %v; want ErrDatabaseURLRequired", err)
	}
	if err := cfg.ValidateForExternalStore(); err != nil {
		t.Fatalf("ValidateForExternalStore() err = %v; want nil", err)
	}

	bad := DefaultConfig()
	bad.DatabaseURL = ""
	bad.BaseURL = ""
	if err := bad.ValidateForExternalStore(); !errors.Is(err, autherr.ErrBaseURLRequired) {
		t.Fatalf("ValidateForExternalStore() with empty BaseURL = %v; want ErrBaseURLRequired", err)
	}

	t.Run("zero-value config normalizes DatabaseType", func(t *testing.T) {
		zero := Config{BaseURL: "https://auth.example.com"}
		if err := zero.ValidateForExternalStore(); err != nil {
			t.Fatalf("ValidateForExternalStore() err = %v; want nil", err)
		}
		if zero.DatabaseType != DatabaseTypePostgres {
			t.Fatalf("DatabaseType = %q; want %q", zero.DatabaseType, DatabaseTypePostgres)
		}
	})

	t.Run("preserves explicit custom DatabaseType", func(t *testing.T) {
		custom := Config{BaseURL: "https://auth.example.com", DatabaseType: "custom"}
		if err := custom.ValidateForExternalStore(); err != nil {
			t.Fatalf("ValidateForExternalStore() err = %v; want nil", err)
		}
		if custom.DatabaseType != "custom" {
			t.Fatalf("DatabaseType = %q; want %q", custom.DatabaseType, "custom")
		}
	})

	t.Run("failed validation does not mutate caller config", func(t *testing.T) {
		invalid := Config{}
		if err := invalid.ValidateForExternalStore(); !errors.Is(err, autherr.ErrBaseURLRequired) {
			t.Fatalf("ValidateForExternalStore() err = %v; want ErrBaseURLRequired", err)
		}
		if invalid.DatabaseType != "" {
			t.Fatalf("DatabaseType = %q; want empty on failed validation", invalid.DatabaseType)
		}
	})
}
