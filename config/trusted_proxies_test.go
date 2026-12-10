package config

import (
	"errors"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
)

func TestConfig_TrustedProxiesValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		proxies []string
		wantErr bool
	}{
		{name: "empty default", proxies: nil, wantErr: false},
		{name: "valid IPv4 and CIDR", proxies: []string{"127.0.0.1", "10.0.0.0/8"}, wantErr: false},
		{name: "valid IPv6 and CIDR", proxies: []string{"::1", "fd00::/8"}, wantErr: false},
		{name: "invalid IP", proxies: []string{"not-an-ip"}, wantErr: true},
		{name: "invalid CIDR", proxies: []string{"10.0.0.0/99"}, wantErr: true},
		{name: "empty entry", proxies: []string{""}, wantErr: true},
		{name: "IPv4 catch-all", proxies: []string{"0.0.0.0/0"}, wantErr: true},
		{name: "IPv6 catch-all", proxies: []string{"::/0"}, wantErr: true},
		{name: "IPv4-mapped catch-all", proxies: []string{"::ffff:0.0.0.0/96"}, wantErr: true},
		{name: "valid IPv4-mapped CIDR", proxies: []string{"::ffff:192.168.0.0/112"}, wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := DefaultConfig()
			cfg.BaseURL = "https://example.com"
			cfg.TrustedProxies = tt.proxies

			err := cfg.ValidateForExternalStore()
			if tt.wantErr {
				if !errors.Is(err, autherr.ErrInvalidConfig) {
					t.Fatalf("err = %v, want ErrInvalidConfig", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
		})
	}
}
