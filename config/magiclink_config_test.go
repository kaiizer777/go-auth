package config

import (
	"testing"
	"time"
)

func TestMagicLinkConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     MagicLinkConfig
		wantErr bool
		wantTTL time.Duration
	}{
		{
			name:    "zero values apply defaults",
			cfg:     MagicLinkConfig{Enabled: true},
			wantTTL: 15 * time.Minute,
		},
		{
			name:    "valid custom ttl",
			cfg:     MagicLinkConfig{Enabled: true, TokenTTL: 30 * time.Minute},
			wantTTL: 30 * time.Minute,
		},
		{
			name:    "ttl below minimum",
			cfg:     MagicLinkConfig{Enabled: true, TokenTTL: 4 * time.Minute},
			wantErr: true,
		},
		{
			name:    "ttl above maximum",
			cfg:     MagicLinkConfig{Enabled: true, TokenTTL: 61 * time.Minute},
			wantErr: true,
		},
		{
			name:    "negative rate limit window",
			cfg:     MagicLinkConfig{Enabled: true, RateLimitWindow: -time.Second},
			wantErr: true,
		},
		{
			name:    "negative rate limit max",
			cfg:     MagicLinkConfig{Enabled: true, RateLimitMax: -1},
			wantErr: true,
		},
		{
			name:    "negative rate limit ip max",
			cfg:     MagicLinkConfig{Enabled: true, RateLimitIPMax: -1},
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
			if !tt.wantErr && tt.wantTTL != 0 && cfg.TokenTTL != tt.wantTTL {
				t.Fatalf("TokenTTL = %v, want %v", cfg.TokenTTL, tt.wantTTL)
			}
		})
	}
}
