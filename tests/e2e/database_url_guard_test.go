//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

func TestValidateTestDatabaseURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{name: "ci goauth_test with query", rawURL: "postgres://postgres:postgrespassword@localhost:5432/goauth_test?sslmode=disable"},
		{name: "default fallback url", rawURL: defaultTestDBURL},
		{name: "custom test suffix", rawURL: "postgres://user:pass@test-host:5432/app_test"},
		{name: "bare underscore test name", rawURL: "postgres://user:pass@test-host:5432/_test"},
		{name: "query params after test name", rawURL: "postgres://user:pass@test-host:5432/goauth_test?sslmode=disable&connect_timeout=5"},

		{name: "production database", rawURL: "postgres://user:secretpw@production-host:5432/live_db", wantErr: true},
		{name: "no suffix", rawURL: "postgres://user:pass@test-host:5432/goauth", wantErr: true},
		{name: "test not at end", rawURL: "postgres://user:pass@test-host:5432/goauth_test_db", wantErr: true},
		{name: "empty database name", rawURL: "postgres://user:pass@test-host:5432/", wantErr: true},
		{name: "missing database name", rawURL: "postgres://user:pass@test-host:5432", wantErr: true},
		{name: "empty url", rawURL: "", wantErr: true},
		{name: "test suffix only in query", rawURL: "postgres://user:pass@test-host:5432/goauth?dbname=goauth_test", wantErr: true},
		{name: "query params without database", rawURL: "postgres://user:pass@test-host:5432?sslmode=disable", wantErr: true},
		{name: "extra path segment", rawURL: "postgres://user:pass@test-host:5432/goauth_test/extra", wantErr: true},
		{name: "missing scheme", rawURL: "/goauth_test", wantErr: true},
		{name: "unparseable url", rawURL: "postgres://user:secretpw@test-host:5432/%zz", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := validateTestDatabaseURL(tt.rawURL)
			if tt.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil", tt.rawURL)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("expected no error for %q, got %v", tt.rawURL, err)
			}
			if err != nil && strings.Contains(err.Error(), "secretpw") {
				t.Fatalf("error leaks credentials from %q: %v", tt.rawURL, err)
			}
		})
	}
}

func TestResolveDatabaseURL_AllowsTestDatabaseAndDefault(t *testing.T) {
	for _, env := range []string{
		"E2E_DATABASE_URL",
		"DATABASE_URL",
		"TEST_DATABASE_URL",
		"GOAUTH_TEST_DATABASE_URL",
	} {
		t.Setenv(env, "")
	}

	if got := resolveDatabaseURL(t); got != defaultTestDBURL {
		t.Fatalf("unset env vars: expected default %q, got %q", defaultTestDBURL, got)
	}

	ciURL := "postgres://postgres:postgrespassword@localhost:5432/goauth_test?sslmode=disable"
	t.Setenv("DATABASE_URL", ciURL)
	if got := resolveDatabaseURL(t); got != ciURL {
		t.Fatalf("DATABASE_URL at a _test database: expected %q, got %q", ciURL, got)
	}
}
