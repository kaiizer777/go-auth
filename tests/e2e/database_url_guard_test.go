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
		{name: "dbname query override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?sslmode=disable&dbname=live_db", wantErr: true},
		{name: "database query override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?database=live_db", wantErr: true},
		{name: "empty dbname query override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?dbname=", wantErr: true},
		{name: "dbname query override matching path", rawURL: "postgres://user:pass@test-host:5432/goauth_test?dbname=goauth_test", wantErr: true},
		{name: "encoded dbname key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?%64bname=live_db", wantErr: true},
		{name: "encoded database key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?datab%61se=live_db", wantErr: true},
		{name: "uppercase dbname key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?DBName=live_db", wantErr: true},
		{name: "encoded uppercase dbname key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?%44%42NAME=live_db", wantErr: true},
		{name: "space padded dbname key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?%20dbname=live_db", wantErr: true},
		{name: "service query override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?service=live", wantErr: true},
		{name: "servicefile query override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?servicefile=/tmp/pg_service.conf", wantErr: true},
		{name: "encoded service key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?serv%69ce=live", wantErr: true},
		{name: "encoded servicefile key", rawURL: "postgres://user:pass@test-host:5432/goauth_test?servicef%69le=/tmp/pg_service.conf", wantErr: true},
		{name: "uppercase service keys", rawURL: "postgres://user:pass@test-host:5432/goauth_test?Service=live&ServiceFile=/tmp/pg_service.conf", wantErr: true},
		{name: "fragment hides dbname override", rawURL: "postgres://user:pass@test-host:5432/goauth_test#?dbname=live_db", wantErr: true},
		{name: "fragment before dbname override", rawURL: "postgres://user:pass@test-host:5432/goauth_test?sslmode=disable&x=1#&dbname=live_db", wantErr: true},
		{name: "plain fragment", rawURL: "postgres://user:pass@test-host:5432/goauth_test#frag", wantErr: true},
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
