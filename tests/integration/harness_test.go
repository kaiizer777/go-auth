//go:build integration

package integration

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"gorm.io/gorm"

	"github.com/kaiizer777/go-auth/config"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

const defaultTestDBURL = "postgres://postgres:postgres@localhost:5432/goauth_test?sslmode=disable"

// resolveDatabaseURL resolves the PostgreSQL connection URL from environment variables,
// prioritizing TEST_DATABASE_URL and falling back strictly to defaultTestDBURL.
// Generic DATABASE_URL is deliberately ignored to prevent accidental truncation of developer databases.
func resolveDatabaseURL() string {
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	return defaultTestDBURL
}

// testSchemaTables are the tables this suite owns. The reset drops exactly these
// plus the migration bookkeeping, never the whole public schema: an unrelated table
// in the target database survives, and a -run selection that never connects only
// loses data this suite created anyway.
var testSchemaTables = []string{
	"magic_link_tokens",
	"webauthn_challenges",
	"webauthn_credentials",
	"audit_logs",
	"claimed_emails",
	"two_factor_tokens",
	"totp_used_codes",
	"totp_secrets",
	"oauth_accounts",
	"password_reset_tokens",
	"verification_tokens",
	"sessions",
	"users",
	"schema_migrations",
}

// TestMain resets the suite's tables and migration state once per run. This suite
// is destructive by design (it truncates every table and drives migrations down and
// up), and a run that dies mid-migration leaves schema_migrations dirty, which
// fails every later run before it reaches a test. Dropping the suite's own tables
// removes that state instead of forcing a guessed version over a possibly real
// defect.
func TestMain(m *testing.M) {
	reachable, err := resetTestSchema(resolveDatabaseURL())
	if err != nil {
		if reachable {
			// The database is up but the reset failed: running on the dirty state is
			// exactly what the reset exists to prevent, so fail the package.
			fmt.Fprintf(os.Stderr, "integration: schema reset failed: %v\n", err)
			os.Exit(1)
		}
		// An unreachable database must not fail the package: each test skips itself
		// when PostgreSQL is absent.
		fmt.Fprintf(os.Stderr, "integration: schema reset skipped: %v\n", err)
	}
	os.Exit(m.Run())
}

// resetTestSchema drops the tables this suite owns so migrations start from version
// zero, whatever a previous interrupted run left behind. reachable reports whether
// the database answered at all, so a reset failure on a live database can be told
// apart from an absent one. It targets the dedicated test database resolved by
// resolveDatabaseURL; never point TEST_DATABASE_URL at a database whose contents
// matter.
func resetTestSchema(dbURL string) (reachable bool, err error) {
	sqlDB, err := sql.Open("pgx", dbURL)
	if err != nil {
		return false, err
	}
	defer func() { _ = sqlDB.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return false, err
	}
	if _, err := sqlDB.ExecContext(ctx, "DROP TABLE IF EXISTS "+strings.Join(testSchemaTables, ", ")+" CASCADE"); err != nil {
		return true, err
	}
	return true, nil
}

// testConfig returns a standard configuration tuned for integration testing:
// fast Argon2 parameters to prevent timeouts under -race, and a test BaseURL.
func testConfig(databaseURL string) config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = databaseURL
	cfg.BaseURL = "http://localhost:8080"
	cfg.Argon2 = config.Argon2Config{
		Memory:      19456,
		Time:        2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	return cfg
}

// setupDB initializes a real PostgreSQL database connection via gormstore.Connect (which runs migrations)
// and returns the GORM handle and resolved config. If PostgreSQL is not reachable, the test is skipped.
func setupDB(t *testing.T) (*gorm.DB, config.Config) {
	t.Helper()

	dbURL := resolveDatabaseURL()

	// Probe connectivity first before failing tests
	sqlDB, err := sql.Open("pgx", dbURL)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI: failed to open postgres connection at %s: %v", sanitizeURL(dbURL), err)
		}
		t.Skipf("Postgres not available, skipping integration tests: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("CI: PostgreSQL connection failed at %s: %v", sanitizeURL(dbURL), err)
		}
		t.Skipf("Postgres not available at %s, skipping integration tests: %v", sanitizeURL(dbURL), err)
	}
	_ = sqlDB.Close()

	cfg := testConfig(dbURL)
	database, err := gormstore.Connect(cfg)
	if err != nil {
		t.Fatalf("failed to connect to test database: %v", err)
	}

	t.Cleanup(func() {
		if rawDB, err := database.DB(); err == nil {
			_ = rawDB.Close()
		}
	})

	truncateTables(t, database)
	return database, cfg
}

// truncateTables clears all test tables with CASCADE between tests.
func truncateTables(t *testing.T, database *gorm.DB) {
	t.Helper()
	err := database.Exec("TRUNCATE TABLE users, sessions, verification_tokens, password_reset_tokens, oauth_accounts, totp_secrets, totp_used_codes, two_factor_tokens, claimed_emails CASCADE").Error
	if err != nil {
		t.Fatalf("failed to truncate test tables: %v", err)
	}
}

// sanitizeURL removes user credentials and password query params from
// connection strings for safe logging.
func sanitizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "REDACTED"
	}
	if u.User != nil {
		u.User = url.UserPassword(u.User.Username(), "REDACTED")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "REDACTED"
	}
	redacted := false
	for key, values := range query {
		if !strings.EqualFold(key, "password") {
			continue
		}
		for i := range values {
			values[i] = "REDACTED"
		}
		query[key] = values
		redacted = true
	}
	if redacted {
		u.RawQuery = query.Encode()
	}
	return strings.ReplaceAll(u.String(), "%3A", ":")
}

func TestResolveDatabaseURL_IgnoresGenericDatabaseURL(t *testing.T) {
	origTestURL := os.Getenv("TEST_DATABASE_URL")
	origDBURL := os.Getenv("DATABASE_URL")
	defer func() {
		_ = os.Setenv("TEST_DATABASE_URL", origTestURL)
		_ = os.Setenv("DATABASE_URL", origDBURL)
	}()

	_ = os.Unsetenv("TEST_DATABASE_URL")
	_ = os.Setenv("DATABASE_URL", "postgres://user:pass@production-host:5432/live_db")

	got := resolveDatabaseURL()
	if got != defaultTestDBURL {
		t.Fatalf("expected fallback to %q, got %q", defaultTestDBURL, got)
	}

	_ = os.Setenv("TEST_DATABASE_URL", "postgres://user:pass@test-host:5432/explicit_test")
	got = resolveDatabaseURL()
	if got != "postgres://user:pass@test-host:5432/explicit_test" {
		t.Fatalf("expected explicit TEST_DATABASE_URL, got %q", got)
	}
}

func TestSanitizeURL(t *testing.T) {
	tests := []struct {
		name      string
		rawURL    string
		secrets   []string
		contains  []string
		wantExact string
		unchanged bool
	}{
		{
			name:     "userinfo only",
			rawURL:   "postgres://user:secretpw@host:5432/goauth_test",
			secrets:  []string{"secretpw"},
			contains: []string{"user:REDACTED@"},
		},
		{
			name:     "query only",
			rawURL:   "postgres://postgres@db:5432/goauth_test?sslmode=disable&password=hunter2",
			secrets:  []string{"hunter2"},
			contains: []string{"password=REDACTED", "sslmode=disable"},
		},
		{
			name:     "userinfo and query",
			rawURL:   "postgres://user:secretpw@db:5432/goauth_test?sslmode=disable&password=hunter2",
			secrets:  []string{"secretpw", "hunter2"},
			contains: []string{"user:REDACTED@", "password=REDACTED", "sslmode=disable"},
		},
		{
			name:     "uppercase password key",
			rawURL:   "postgres://postgres@db:5432/goauth_test?PASSWORD=hunter2",
			secrets:  []string{"hunter2"},
			contains: []string{"REDACTED"},
		},
		{
			name:     "percent-encoded password key",
			rawURL:   "postgres://postgres@db:5432/goauth_test?%70assword=hunter2",
			secrets:  []string{"hunter2"},
			contains: []string{"password=REDACTED"},
		},
		{
			name:     "repeated password params",
			rawURL:   "postgres://postgres@db:5432/goauth_test?password=firstpw&password=secondpw",
			secrets:  []string{"firstpw", "secondpw"},
			contains: []string{"password=REDACTED"},
		},
		{
			name:     "empty password value",
			rawURL:   "postgres://postgres@db:5432/goauth_test?password=",
			secrets:  nil,
			contains: []string{"password=REDACTED"},
		},
		{
			name:      "no credentials unchanged",
			rawURL:    "postgres://host:5432/goauth_test?sslmode=disable",
			secrets:   nil,
			contains:  []string{"postgres://host:5432/goauth_test?sslmode=disable"},
			unchanged: true,
		},
		{
			name:      "parse failure fail-closed",
			rawURL:    "postgres://user:secretpw@host:5432/%zz?password=hunter2",
			secrets:   []string{"secretpw", "hunter2"},
			wantExact: "REDACTED",
		},
		{
			name:      "semicolon query fail-closed",
			rawURL:    "postgres://postgres@db:5432/goauth_test?password=hunter2;sslmode=disable",
			secrets:   []string{"hunter2"},
			wantExact: "REDACTED",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := sanitizeURL(tt.rawURL)
			for _, secret := range tt.secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("sanitizeURL(%q) = %q leaks %q", tt.rawURL, got, secret)
				}
			}
			for _, want := range tt.contains {
				if !strings.Contains(got, want) {
					t.Fatalf("sanitizeURL(%q) = %q; want substring %q", tt.rawURL, got, want)
				}
			}
			if tt.wantExact != "" && got != tt.wantExact {
				t.Fatalf("sanitizeURL(%q) = %q; want exact %q", tt.rawURL, got, tt.wantExact)
			}
			if tt.unchanged && got != tt.rawURL {
				t.Fatalf("sanitizeURL(%q) = %q; want unchanged", tt.rawURL, got)
			}
			if tt.unchanged && strings.Contains(got, "REDACTED") {
				t.Fatalf("sanitizeURL(%q) = %q; want no REDACTED", tt.rawURL, got)
			}
		})
	}
}
