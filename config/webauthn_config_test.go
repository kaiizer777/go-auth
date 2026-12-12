package config

import (
	"testing"
	"time"
)

func TestWebAuthnConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     WebAuthnConfig
		wantErr bool
	}{
		{
			name:    "disabled skips validation",
			cfg:     WebAuthnConfig{Enabled: false},
			wantErr: false,
		},
		{
			name: "valid enabled config",
			cfg: WebAuthnConfig{
				Enabled:          true,
				RPID:             "example.com",
				RPDisplayName:    "Example",
				RPOrigins:        []string{"https://example.com"},
				ChallengeTTL:     5 * time.Minute,
				UserVerification: "required",
			},
			wantErr: false,
		},
		{
			name: "missing rp_id",
			cfg: WebAuthnConfig{
				Enabled:       true,
				RPDisplayName: "Example",
				RPOrigins:     []string{"https://example.com"},
			},
			wantErr: true,
		},
		{
			name: "wildcard in rp_origins",
			cfg: WebAuthnConfig{
				Enabled:       true,
				RPID:          "example.com",
				RPDisplayName: "Example",
				RPOrigins:     []string{"https://*.example.com"},
			},
			wantErr: true,
		},
		{
			name: "invalid user_verification",
			cfg: WebAuthnConfig{
				Enabled:          true,
				RPID:             "example.com",
				RPDisplayName:    "Example",
				RPOrigins:        []string{"https://example.com"},
				UserVerification: "discouraged",
			},
			wantErr: true,
		},
		{
			name: "ttl out of range",
			cfg: WebAuthnConfig{
				Enabled:       true,
				RPID:          "example.com",
				RPDisplayName: "Example",
				RPOrigins:     []string{"https://example.com"},
				ChallengeTTL:  10 * time.Second,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := tt.cfg
			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
