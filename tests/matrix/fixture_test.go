package matrix_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
	mongostore "github.com/kaiizer777/go-auth/db/mongo"
)

const matrixTestEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// errProbeAbort aborts the capability probe's transaction so its write is rolled back.
var errProbeAbort = errors.New("mongo transaction probe abort")

// TestAdapter encapsulates a database engine and its go-auth application instance.
type TestAdapter struct {
	Name                 string
	Store                db.Store
	DB                   *gorm.DB
	App                  *goauth.Auth
	Config               config.Config
	SupportsTransactions bool
	Cleanup              func()
}

func baseConfig() config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://postgres:postgres@localhost:5432/testdb"
	cfg.BaseURL = "http://localhost:8080"
	cfg.DisableAsyncEmailDispatch = true
	cfg.Session.IdleTimeout = 30 * time.Minute
	cfg.Session.AbsoluteMaxAge = 24 * time.Hour
	cfg.Session.DisableSessionCookieSecure = true
	cfg.RateLimit.LoginMax = 100
	cfg.RateLimit.LoginIPMax = 100
	cfg.RateLimit.SignupMax = 100
	cfg.RateLimit.SignupIPMax = 100
	cfg.TOTP.EncryptionKey = matrixTestEncryptionKey
	cfg.TOTP.Issuer = "GoAuthMatrixTest"
	cfg.TOTP.ChallengeTokenTTL = 5 * time.Minute
	cfg.TOTP.MaxAttemptsPerWindow = 20
	cfg.TOTP.AttemptWindow = 5 * time.Minute
	return cfg
}

func setupSQLiteAdapter(t *testing.T) TestAdapter {
	t.Helper()
	dbName := fmt.Sprintf("file:matrix_%d_%s?mode=memory&cache=shared&_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)", time.Now().UnixNano(), uuid.New().String())
	database, err := gorm.Open(sqlite.Open(dbName), &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("failed to open sqlite database: %v", err)
	}

	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("failed to get sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)

	// Enforce foreign key constraints and busy timeout in SQLite
	if err := database.Exec("PRAGMA foreign_keys = ON;").Error; err != nil {
		t.Fatalf("failed to enable foreign keys: %v", err)
	}
	if err := database.Exec("PRAGMA busy_timeout = 10000;").Error; err != nil {
		t.Fatalf("failed to set busy timeout: %v", err)
	}

	ddl := `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		email TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		credential_version INTEGER NOT NULL DEFAULT 0,
		email_verified INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME,
		updated_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS verification_tokens (
		token_hash BLOB PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at DATETIME NOT NULL,
		created_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS password_reset_tokens (
		token_hash BLOB PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at DATETIME NOT NULL,
		created_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		id_hash CHAR(64) UNIQUE NOT NULL,
		session_type VARCHAR(10) NOT NULL DEFAULT 'cookie',
		ip_address VARCHAR(45) NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		credential_version INTEGER NOT NULL DEFAULT 0,
		last_active_at DATETIME NOT NULL,
		absolute_expires_at DATETIME NOT NULL,
		created_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS oauth_accounts (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		provider_id VARCHAR(32) NOT NULL,
		provider_tenant_id VARCHAR(64) NOT NULL,
		provider_user_id VARCHAR(255) NOT NULL,
		email VARCHAR(255) NOT NULL,
		verified INTEGER NOT NULL DEFAULT 0,
		access_token_ciphertext TEXT NOT NULL DEFAULT '',
		refresh_token_ciphertext TEXT NOT NULL DEFAULT '',
		refresh_token_fingerprint CHAR(64) NOT NULL DEFAULT '',
		token_expires_at DATETIME,
		token_scope TEXT NOT NULL DEFAULT '',
		created_at DATETIME,
		updated_at DATETIME,
		CONSTRAINT uq_oauth_accounts_provider_tenant_uid UNIQUE (provider_id, provider_tenant_id, provider_user_id)
	);
	CREATE TABLE IF NOT EXISTS totp_secrets (
		id TEXT PRIMARY KEY,
		user_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		encrypted_secret BLOB NOT NULL,
		backup_codes TEXT NOT NULL DEFAULT '[]',
		secret_kid TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME,
		updated_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS totp_used_codes (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		code_hash BLOB NOT NULL,
		used_at DATETIME NOT NULL,
		CONSTRAINT uq_totp_used_codes_user_code UNIQUE (user_id, code_hash)
	);
	CREATE TABLE IF NOT EXISTS two_factor_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash BLOB UNIQUE NOT NULL,
		expires_at DATETIME NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS claimed_emails (
		email VARCHAR(255) PRIMARY KEY,
		owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		verified INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME,
		updated_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS magic_link_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		email VARCHAR(320) NOT NULL DEFAULT '',
		token_hash BLOB NOT NULL UNIQUE,
		expires_at DATETIME NOT NULL,
		consumed_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS webauthn_credentials (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		credential_id BLOB NOT NULL UNIQUE,
		public_key BLOB NOT NULL,
		attestation_type TEXT NOT NULL DEFAULT '',
		aaguid BLOB,
		sign_count INTEGER NOT NULL DEFAULT 0,
		clone_warning INTEGER NOT NULL DEFAULT 0,
		backup_eligible INTEGER NOT NULL DEFAULT 0,
		backup_state INTEGER NOT NULL DEFAULT 0,
		transports TEXT NOT NULL DEFAULT '[]',
		name TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		challenge TEXT NOT NULL UNIQUE,
		user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
		ceremony TEXT NOT NULL,
		session_data BLOB NOT NULL,
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);`
	if err := database.Exec(ddl).Error; err != nil {
		t.Fatalf("failed to execute sqlite ddl: %v", err)
	}

	cfg := baseConfig()
	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed for sqlite: %v", err)
	}
	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed for sqlite: %v", err)
	}

	return TestAdapter{
		Name:                 "SQLite",
		Store:                store,
		DB:                   database,
		App:                  app,
		Config:               cfg,
		SupportsTransactions: true,
		Cleanup: func() {
			truncateSQLTables(database)
			_ = app.Close()
		},
	}
}

func truncateSQLTables(database *gorm.DB) {
	if database == nil {
		return
	}
	tables := []string{
		"webauthn_challenges",
		"webauthn_credentials",
		"magic_link_tokens",
		"claimed_emails",
		"two_factor_tokens",
		"totp_used_codes",
		"totp_secrets",
		"oauth_accounts",
		"sessions",
		"password_reset_tokens",
		"verification_tokens",
		"users",
	}
	for _, tbl := range tables {
		_ = database.Exec(fmt.Sprintf("DELETE FROM %s;", tbl)).Error
	}
}

func setupPostgresAdapter(t *testing.T, pgURL string) (TestAdapter, error) {
	t.Helper()
	cfg := baseConfig()
	cfg.DatabaseType = config.DatabaseTypePostgres
	cfg.DatabaseURL = pgURL

	database, err := gormstore.Connect(cfg)
	if err != nil {
		return TestAdapter{}, err
	}

	store, err := gormstore.New(database)
	if err != nil {
		if sqlDB, dbErr := database.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return TestAdapter{}, err
	}
	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		if sqlDB, dbErr := database.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return TestAdapter{}, err
	}

	return TestAdapter{
		Name:                 "PostgreSQL",
		Store:                store,
		DB:                   database,
		App:                  app,
		Config:               cfg,
		SupportsTransactions: true,
		Cleanup: func() {
			truncateSQLTables(database)
			_ = app.Close()
		},
	}, nil
}

func setupMySQLAdapter(t *testing.T, dsn string) (TestAdapter, error) {
	t.Helper()
	cfg := baseConfig()
	cfg.DatabaseType = config.DatabaseTypeMySQL
	cfg.DatabaseURL = dsn

	database, err := gormstore.Connect(cfg)
	if err != nil {
		return TestAdapter{}, err
	}

	store, err := gormstore.New(database)
	if err != nil {
		if sqlDB, dbErr := database.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return TestAdapter{}, err
	}
	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		if sqlDB, dbErr := database.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return TestAdapter{}, err
	}

	return TestAdapter{
		Name:                 "MySQL",
		Store:                store,
		DB:                   database,
		App:                  app,
		Config:               cfg,
		SupportsTransactions: true,
		Cleanup: func() {
			truncateSQLTables(database)
			_ = app.Close()
		},
	}, nil
}

func setupMongoAdapter(t *testing.T, uri string) (TestAdapter, error) {
	t.Helper()
	cfg := baseConfig()
	cfg.DatabaseType = config.DatabaseTypeMongoDB
	cfg.DatabaseURL = uri
	dbName := fmt.Sprintf("goauth_test_%s", strings.ReplaceAll(uuid.New().String(), "-", ""))
	cfg.MongoDB.Database = dbName

	store, err := mongostore.Connect(cfg)
	if err != nil {
		return TestAdapter{}, err
	}

	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		_ = store.Close()
		return TestAdapter{}, err
	}

	// Dynamically test transaction capability using a strict (non-fallback) store.
	// The probe must perform a real write: an empty callback never issues
	// startTransaction, so a standalone server has nothing to reject.
	var supportsTx bool
	probeStore, err := mongostore.New(store.Client(), store.Database(), false)
	if err != nil {
		_ = app.Close()
		return TestAdapter{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	txErr := probeStore.Transaction(ctx, func(txStore db.Store) error {
		probeUser := &db.User{
			ID:                uuid.New(),
			Email:             fmt.Sprintf("tx_probe_%s@example.com", uuid.New().String()),
			PasswordHash:      "hashed_probe_pw",
			CredentialVersion: 0,
			EmailVerified:     true,
			CreatedAt:         time.Now().UTC(),
			UpdatedAt:         time.Now().UTC(),
		}
		if err := txStore.Users().Create(ctx, probeUser); err != nil {
			return err
		}
		return errProbeAbort
	})
	switch {
	case errors.Is(txErr, errProbeAbort):
		supportsTx = true
	case errors.Is(txErr, autherr.ErrTransactionUnsupported):
		supportsTx = false
	default:
		supportsTx = false
		t.Logf("mongo transaction probe failed; transaction tests will skip: %v", txErr)
	}

	return TestAdapter{
		Name:                 "MongoDB",
		Store:                store,
		App:                  app,
		Config:               cfg,
		SupportsTransactions: supportsTx,
		Cleanup: func() {
			_ = store.Database().Drop(context.Background())
			_ = app.Close()
		},
	}, nil
}

// A missing backend is only fatal under TEST_MATRIX_STRICT=1; local runs keep the
// log-only skip. Never keyed on CI, which is set on the OS matrix that has no DSNs.
func skipOrRequireMatrixDSN(t *testing.T, backend, envVar string) {
	t.Helper()
	if os.Getenv("TEST_MATRIX_STRICT") == "1" {
		t.Fatalf("%s matrix backend is required: %s unset", backend, envVar)
	}
	t.Logf("Skipping %s matrix: %s unset", backend, envVar)
}

type adapterFactory struct {
	Name  string
	Setup func(t *testing.T) (TestAdapter, error)
}

func getAvailableAdapterFactories(t *testing.T) []adapterFactory {
	t.Helper()
	var factories []adapterFactory

	// 1. SQLite (Always present, in-memory)
	factories = append(factories, adapterFactory{
		Name: "SQLite",
		Setup: func(t *testing.T) (TestAdapter, error) {
			return setupSQLiteAdapter(t), nil
		},
	})

	// 2. PostgreSQL
	pgURL := os.Getenv("TEST_POSTGRES_URL")
	if pgURL == "" {
		pgURL = os.Getenv("TEST_DATABASE_URL")
	}
	if pgURL != "" {
		factories = append(factories, adapterFactory{
			Name: "PostgreSQL",
			Setup: func(t *testing.T) (TestAdapter, error) {
				return setupPostgresAdapter(t, pgURL)
			},
		})
	} else {
		skipOrRequireMatrixDSN(t, "PostgreSQL", "TEST_POSTGRES_URL")
	}

	// 3. MySQL
	mysqlDSN := os.Getenv("TEST_MYSQL_DSN")
	if mysqlDSN != "" {
		factories = append(factories, adapterFactory{
			Name: "MySQL",
			Setup: func(t *testing.T) (TestAdapter, error) {
				return setupMySQLAdapter(t, mysqlDSN)
			},
		})
	} else {
		skipOrRequireMatrixDSN(t, "MySQL", "TEST_MYSQL_DSN")
	}

	// 4. MongoDB
	mongoURI := os.Getenv("TEST_MONGO_URI")
	if mongoURI != "" {
		factories = append(factories, adapterFactory{
			Name: "MongoDB",
			Setup: func(t *testing.T) (TestAdapter, error) {
				return setupMongoAdapter(t, mongoURI)
			},
		})
	} else {
		skipOrRequireMatrixDSN(t, "MongoDB", "TEST_MONGO_URI")
	}

	return factories
}

func testMatrix(t *testing.T, fn func(t *testing.T, auth *goauth.Auth, store db.Store)) {
	t.Helper()
	factories := getAvailableAdapterFactories(t)
	for _, f := range factories {
		f := f
		t.Run(f.Name, func(t *testing.T) {
			adapter, err := f.Setup(t)
			if err != nil {
				t.Fatalf("configured %s test backend failed to initialize: %v", f.Name, err)
			}
			if adapter.Cleanup != nil {
				t.Cleanup(adapter.Cleanup)
			}
			fn(t, adapter.App, adapter.Store)
		})
	}
}

func TestMatrixHarness(t *testing.T) {
	testMatrix(t, func(t *testing.T, auth *goauth.Auth, store db.Store) {
		if auth == nil || store == nil {
			t.Fatal("expected non-nil auth and store from testMatrix")
		}
	})
}

func runMatrix(t *testing.T, fn func(t *testing.T, adapter TestAdapter)) {
	t.Helper()
	factories := getAvailableAdapterFactories(t)
	for _, f := range factories {
		f := f
		t.Run(f.Name, func(t *testing.T) {
			adapter, err := f.Setup(t)
			if err != nil {
				t.Fatalf("configured %s test backend failed to initialize: %v", f.Name, err)
			}
			if adapter.Cleanup != nil {
				t.Cleanup(adapter.Cleanup)
			}
			fn(t, adapter)
		})
	}
}

func createTestUser(t *testing.T, store db.Store, email, rawPassword string, verified bool) *db.User {
	t.Helper()
	hash, err := crypto.HashPassword(rawPassword, crypto.DefaultHashParams())
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}
	user := &db.User{
		ID:                uuid.New(),
		Email:             email,
		PasswordHash:      hash,
		CredentialVersion: 0,
		EmailVerified:     verified,
		CreatedAt:         time.Now().UTC(),
		UpdatedAt:         time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}
	return user
}

func init() {
	suppressLogs()
}

func suppressLogs() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
}
