package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewIPResolver(t *testing.T) {
	t.Parallel()

	if _, err := NewIPResolver([]string{"127.0.0.1", "10.0.0.0/8", "::1", "::ffff:192.168.0.0/112"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, bad := range [][]string{{"bad-ip"}, {"10.0.0.0/99"}, {""}, {"::ffff:0.0.0.0/64"}, {"::ffff:0.0.0.0/96"}, {"0.0.0.0/0"}, {"::/0"}} {
		if _, err := NewIPResolver(bad); err == nil {
			t.Fatalf("expected error for %v, got nil", bad)
		}
	}
}

func TestIPResolver_Resolve(t *testing.T) {
	t.Parallel()

	trusted, err := NewIPResolver([]string{"10.0.0.0/8", "127.0.0.1", "::1"})
	if err != nil {
		t.Fatalf("NewIPResolver: %v", err)
	}
	empty, err := NewIPResolver(nil)
	if err != nil {
		t.Fatalf("NewIPResolver(nil): %v", err)
	}

	if got := trusted.Resolve(nil); got != "" {
		t.Fatalf("Resolve(nil) = %q, want empty", got)
	}

	tests := []struct {
		name       string
		resolver   *IPResolver
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{
			name:       "nil resolver falls back to socket peer",
			resolver:   nil,
			remoteAddr: "203.0.113.5:4321",
			headers:    map[string]string{"X-Forwarded-For": "1.2.3.4"},
			want:       "203.0.113.5",
		},
		{
			name:       "empty trusted proxies ignores forwarding headers",
			resolver:   empty,
			remoteAddr: "127.0.0.1:8080",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.1", "Forwarded": "for=198.51.100.2"},
			want:       "127.0.0.1",
		},
		{
			name:       "untrusted peer ignores forwarding headers",
			resolver:   trusted,
			remoteAddr: "203.0.113.9:1234",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.1"},
			want:       "203.0.113.9",
		},
		{
			name:       "trusted peer uses leftmost untrusted XFF",
			resolver:   trusted,
			remoteAddr: "10.0.0.5:9000",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.10, 10.1.2.3, 127.0.0.1"},
			want:       "198.51.100.10",
		},
		{
			name:       "trusted peer XFF strips ports and unmaps IPv4-mapped IPv6",
			resolver:   trusted,
			remoteAddr: "[::ffff:127.0.0.1]:8080",
			headers:    map[string]string{"X-Forwarded-For": "[::ffff:198.51.100.42]:5555"},
			want:       "198.51.100.42",
		},
		{
			name:       "trusted peer all hops trusted falls back to socket peer",
			resolver:   trusted,
			remoteAddr: "127.0.0.1:8080",
			headers:    map[string]string{"X-Forwarded-For": "10.0.0.1, 10.0.0.2"},
			want:       "127.0.0.1",
		},
		{
			name:       "XFF takes precedence over Forwarded",
			resolver:   trusted,
			remoteAddr: "127.0.0.1:8080",
			headers:    map[string]string{"Forwarded": `for="[2001:db8::1]:443";proto=https`, "X-Forwarded-For": "198.51.100.1"},
			want:       "198.51.100.1",
		},
		{
			name:       "malformed XFF falls back to socket peer",
			resolver:   trusted,
			remoteAddr: "127.0.0.1:8080",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.1, not-an-ip"},
			want:       "127.0.0.1",
		},
		{
			name:       "malformed Forwarded falls back to socket peer",
			resolver:   trusted,
			remoteAddr: "127.0.0.1:8080",
			headers:    map[string]string{"Forwarded": "for=unknown"},
			want:       "127.0.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			if got := tt.resolver.Resolve(req); got != tt.want {
				t.Fatalf("Resolve() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIPResolver_AllTrustedChainIgnoresHeaderRotation(t *testing.T) {
	t.Parallel()

	resolver, err := NewIPResolver([]string{"10.0.0.0/8", "127.0.0.1"})
	if err != nil {
		t.Fatalf("NewIPResolver: %v", err)
	}
	for _, leftmost := range []string{"10.9.9.1", "10.9.9.2", "10.9.9.3"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "127.0.0.1:8080"
		req.Header.Set("X-Forwarded-For", leftmost+", 10.0.0.2")
		if got := resolver.Resolve(req); got != "127.0.0.1" {
			t.Fatalf("Resolve() with rotated leftmost %q = %q, want socket peer", leftmost, got)
		}
	}
}

func TestNewIPResolverWithHeader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		header  ProxyHeader
		wantErr bool
	}{
		{name: "auto", header: ProxyHeaderAuto},
		{name: "xff", header: ProxyHeaderXForwardedFor},
		{name: "forwarded", header: ProxyHeaderForwarded},
		{name: "invalid", header: ProxyHeader("X-Real-IP"), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewIPResolverWithHeader([]string{"127.0.0.1"}, tt.header)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NewIPResolverWithHeader() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestIPResolver_Resolve_SingleHeader(t *testing.T) {
	t.Parallel()

	xffOnly, err := NewIPResolverWithHeader([]string{"127.0.0.1"}, ProxyHeaderXForwardedFor)
	if err != nil {
		t.Fatalf("NewIPResolverWithHeader(xff) error = %v", err)
	}
	fwdOnly, err := NewIPResolverWithHeader([]string{"127.0.0.1"}, ProxyHeaderForwarded)
	if err != nil {
		t.Fatalf("NewIPResolverWithHeader(forwarded) error = %v", err)
	}
	auto, err := NewIPResolverWithHeader([]string{"127.0.0.1"}, ProxyHeaderAuto)
	if err != nil {
		t.Fatalf("NewIPResolverWithHeader(auto) error = %v", err)
	}

	tests := []struct {
		name     string
		resolver *IPResolver
		headers  map[string]string
		want     string
	}{
		{
			name:     "xff only uses X-Forwarded-For",
			resolver: xffOnly,
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.10", "Forwarded": "for=198.51.100.2"},
			want:     "203.0.113.10",
		},
		{
			name:     "xff only ignores Forwarded when X-Forwarded-For absent",
			resolver: xffOnly,
			headers:  map[string]string{"Forwarded": "for=198.51.100.2"},
			want:     "127.0.0.1",
		},
		{
			name:     "xff only ignores Forwarded when X-Forwarded-For malformed",
			resolver: xffOnly,
			headers:  map[string]string{"X-Forwarded-For": "not-an-ip", "Forwarded": "for=198.51.100.2"},
			want:     "127.0.0.1",
		},
		{
			name:     "forwarded only uses Forwarded",
			resolver: fwdOnly,
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.10", "Forwarded": "for=198.51.100.2"},
			want:     "198.51.100.2",
		},
		{
			name:     "forwarded only ignores X-Forwarded-For when Forwarded absent",
			resolver: fwdOnly,
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.10"},
			want:     "127.0.0.1",
		},
		{
			name:     "forwarded only ignores X-Forwarded-For when Forwarded malformed",
			resolver: fwdOnly,
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.10", "Forwarded": "for=unknown"},
			want:     "127.0.0.1",
		},
		{
			name:     "auto falls back to Forwarded when X-Forwarded-For absent",
			resolver: auto,
			headers:  map[string]string{"Forwarded": "for=198.51.100.2"},
			want:     "198.51.100.2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = "127.0.0.1:8080"
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			if got := tt.resolver.Resolve(req); got != tt.want {
				t.Fatalf("Resolve() = %q, want %q", got, tt.want)
			}
		})
	}
}
