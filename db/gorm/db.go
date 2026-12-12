package gormstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	mysqlmigrate "github.com/golang-migrate/migrate/v4/database/mysql"
	pgmigrate "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	gormmysql "gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
)

//go:embed migrations/*.sql migrations/mysql/*.sql
var defaultMigrationsFS embed.FS

const (
	defaultPingTimeout      = 5 * time.Second
	defaultMigrationTimeout = 30 * time.Second
)

var (
	runMigrationsFn      = runMigrations
	runMySQLMigrationsFn = runMySQLMigrations
	getSQLDBFn           = func(db *gorm.DB) (*sql.DB, error) { return db.DB() }
	sqlDBPingFn          = func(ctx context.Context, db *sql.DB) error { return db.PingContext(ctx) }
)

// Connect runs pending migrations, initializes the GORM database connection,
// and applies connection pooling limits.
func Connect(cfg config.Config) (*gorm.DB, error) {
	var dialector gorm.Dialector
	switch cfg.DatabaseType {
	case config.DatabaseTypeMySQL:
		if err := runMySQLMigrationsFn(cfg.DatabaseURL, cfg.MigrationsPath); err != nil {
			return nil, err
		}
		dialector = gormmysql.New(gormmysql.Config{
			DSN:                       cfg.DatabaseURL,
			SkipInitializeWithVersion: true,
		})
	case config.DatabaseTypePostgres, "":
		if err := runMigrationsFn(cfg.DatabaseURL, cfg.MigrationsPath); err != nil {
			return nil, err
		}
		dialector = postgres.Open(cfg.DatabaseURL)
	default:
		return nil, autherr.New(autherr.CodeInvalidConfig, "unsupported database type for gorm store: "+string(cfg.DatabaseType), nil)
	}

	// 2. Open GORM
	gormLogger := logger.New(
		log.New(os.Stdout, "\r\n", log.LstdFlags),
		logger.Config{
			SlowThreshold:             200 * time.Millisecond,
			LogLevel:                  logger.Warn,
			IgnoreRecordNotFoundError: true,
			ParameterizedQueries:      true,
			Colorful:                  false,
		},
	)

	db, err := gorm.Open(dialector, &gorm.Config{
		Logger:                                   gormLogger,
		DisableForeignKeyConstraintWhenMigrating: true,
		DisableAutomaticPing:                     true,
		PrepareStmt:                              true,
	})
	if err != nil {
		return nil, autherr.New(autherr.CodeDatabaseError, "gorm open failed", err)
	}

	// 3. Pool config
	sqlDB, err := getSQLDBFn(db)
	if err != nil {
		if closer, ok := db.ConnPool.(io.Closer); ok {
			_ = closer.Close()
		}
		return nil, autherr.New(autherr.CodeDatabaseError, "get sql.DB failed", err)
	}

	var success bool
	defer func() {
		if !success {
			_ = sqlDB.Close()
		}
	}()

	sqlDB.SetMaxOpenConns(cfg.MaxOpenConns)
	sqlDB.SetMaxIdleConns(cfg.MaxIdleConns)
	sqlDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	sqlDB.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx, pingCancel := context.WithTimeout(context.Background(), defaultPingTimeout)
	defer pingCancel()

	if err := sqlDBPingFn(pingCtx, sqlDB); err != nil {
		return nil, autherr.New(autherr.CodeDatabaseUnavailable, "db ping failed", err)
	}

	// 4. Boot never scans the account tables. claimed_emails ships empty and the
	// import of pre-000014 addresses is an explicit operator step
	// (db.BackfillClaimedEmails); see docs/email-claims.md.

	success = true
	registerUUIDCallback(db)
	return db, nil
}

// runMigrations executes database migrations using either embedded migration files
// or a custom filesystem directory for PostgreSQL.
func runMigrations(databaseURL, migrationsPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultMigrationTimeout)
	defer cancel()

	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return autherr.New(autherr.CodeDatabaseError, "open database connection failed", err)
	}

	// validate connection before passing to migrate
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return autherr.New(autherr.CodeDatabaseUnavailable, "ping database failed", err)
	}

	// Check out a dedicated connection explicitly: pgmigrate.WithInstance leaks
	// the checked-out *sql.Conn when its internal WithConnection call fails, so
	// the conn lifecycle is owned here instead. WithConnection leaves the driver
	// without a pool reference, so the pool is closed explicitly below.
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return autherr.New(autherr.CodeDatabaseError, "checkout migration connection failed", err)
	}

	driver, err := pgmigrate.WithConnection(ctx, conn, &pgmigrate.Config{
		StatementTimeout: defaultMigrationTimeout,
	})
	if err != nil {
		_ = conn.Close()
		_ = db.Close()
		return autherr.New(autherr.CodeMigrationFailed, "initialize postgres migration driver failed", err)
	}

	var sourceDriver source.Driver
	if isDefaultMigrationsPath(migrationsPath) {
		sourceDriver, err = iofs.New(defaultMigrationsFS, "migrations")
		if err != nil {
			_ = driver.Close()
			_ = db.Close()
			return autherr.New(autherr.CodeMigrationFailed, "init embedded migrations source failed", err)
		}
	} else {
		sourceDriver, err = iofs.New(os.DirFS(migrationsPath), ".")
		if err != nil {
			_ = driver.Close()
			_ = db.Close()
			return autherr.New(autherr.CodeMigrationFailed, "init custom migrations source failed", err)
		}
	}

	m, err := migrate.NewWithInstance("iofs", sourceDriver, "pgx", driver)
	if err != nil {
		_ = sourceDriver.Close()
		_ = driver.Close()
		_ = db.Close()
		return autherr.New(autherr.CodeMigrationFailed, "init migrate instance failed", err)
	}

	defer func() {
		_, _ = m.Close()
		_ = db.Close()
	}()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return autherr.New(autherr.CodeMigrationFailed, "execute migrations failed", err)
	}
	return nil
}

// PrepareMySQLMigrationDSN parses the MySQL DSN and ensures multiStatements=true
// is enabled for migration scripts, while runtime connections keep multiStatements=false.
func PrepareMySQLMigrationDSN(databaseURL string) (string, error) {
	cfg, err := mysqlDriver.ParseDSN(databaseURL)
	if err != nil {
		return "", autherr.New(autherr.CodeDatabaseError, "parse mysql migration dsn failed", err)
	}
	cfg.MultiStatements = true
	return cfg.FormatDSN(), nil
}

// runMySQLMigrations executes database migrations using either embedded migration files
// or a custom filesystem directory for MySQL.
func runMySQLMigrations(databaseURL, migrationsPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultMigrationTimeout)
	defer cancel()

	migrationDSN, err := PrepareMySQLMigrationDSN(databaseURL)
	if err != nil {
		return err
	}

	db, err := sql.Open("mysql", migrationDSN)
	if err != nil {
		return autherr.New(autherr.CodeDatabaseError, "open database connection failed", err)
	}

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return autherr.New(autherr.CodeDatabaseUnavailable, "ping database failed", err)
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return autherr.New(autherr.CodeDatabaseError, "checkout migration connection failed", err)
	}

	driver, err := mysqlmigrate.WithConnection(ctx, conn, &mysqlmigrate.Config{
		MigrationsTable:  "schema_migrations",
		StatementTimeout: defaultMigrationTimeout,
	})
	if err != nil {
		_ = conn.Close()
		_ = db.Close()
		return autherr.New(autherr.CodeMigrationFailed, "initialize mysql migration driver failed", err)
	}

	var sourceDriver source.Driver
	if isDefaultMigrationsPath(migrationsPath) {
		sourceDriver, err = iofs.New(defaultMigrationsFS, "migrations/mysql")
		if err != nil {
			_ = driver.Close()
			_ = db.Close()
			return autherr.New(autherr.CodeMigrationFailed, "init embedded migrations source failed", err)
		}
	} else {
		sourceDriver, err = iofs.New(os.DirFS(migrationsPath), ".")
		if err != nil {
			_ = driver.Close()
			_ = db.Close()
			return autherr.New(autherr.CodeMigrationFailed, "init custom migrations source failed", err)
		}
	}

	m, err := migrate.NewWithInstance("iofs", sourceDriver, "mysql", driver)
	if err != nil {
		_ = sourceDriver.Close()
		_ = driver.Close()
		_ = db.Close()
		return autherr.New(autherr.CodeMigrationFailed, "init migrate instance failed", err)
	}

	defer func() {
		_, _ = m.Close()
		_ = db.Close()
	}()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return autherr.New(autherr.CodeMigrationFailed, "execute migrations failed", err)
	}
	return nil
}

// NormalizeMySQLError maps database driver constraint violations (MySQL and PostgreSQL)
// to domain error sentinels, or returns the original error if unmapped.
func isDuplicateKeyError(err error) bool {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	var myErr *mysqlDriver.MySQLError
	if errors.As(err, &myErr) && myErr.Number == 1062 {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "unique constraint")
}

// NormalizeMySQLError translates database-specific constraint errors to domain error sentinels.
func NormalizeMySQLError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrForeignKeyViolated) {
		return autherr.ErrUserNotFound
	}
	var myErr *mysqlDriver.MySQLError
	if errors.As(err, &myErr) && myErr.Number == 1452 {
		return autherr.ErrUserNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return autherr.ErrUserNotFound
	}

	msg := strings.ToLower(err.Error())

	// Duplicate classification precedes the string foreign-key fallback: a
	// duplicate value can embed the FK codes (1452/23503), so bare numeric
	// substrings must never classify an error. Only structured codes above
	// and anchored duplicate phrases below may mark a duplicate.
	isDup := isDuplicateKeyError(err)
	if !isDup {
		if strings.Contains(msg, "foreign key constraint fails") ||
			strings.Contains(msg, "violates foreign key constraint") ||
			strings.Contains(msg, "foreign key constraint failed") {
			return autherr.ErrUserNotFound
		}
		return err
	}

	// Match the constraint/key token, not the whole message: a duplicate
	// whose value happens to contain another key's table name must still
	// fall through to its own case. The claim key is checked first and must
	// never normalise to ErrEmailAlreadyExists.
	token := duplicateConstraintToken(msg, pgErr)
	subject := token
	if subject == "" {
		subject = msg
	}
	switch {
	case strings.Contains(subject, "claimed_emails"):
		return autherr.ErrEmailClaimed
	case strings.Contains(subject, "idx_users_email") ||
		strings.Contains(subject, "uq_users_email") ||
		strings.Contains(subject, "users_email") ||
		strings.Contains(subject, "users.email"):
		return autherr.ErrEmailAlreadyExists
	case strings.Contains(subject, "totp_used_codes"):
		return autherr.ErrTOTPCodeReplayed
	case strings.Contains(subject, "totp_secrets"):
		return autherr.ErrTOTPAlreadyEnabled
	case strings.Contains(subject, "oauth_accounts"):
		return autherr.ErrOAuthAccountAlreadyLinked
	default:
		return autherr.ErrDuplicateKey
	}
}

// duplicateConstraintToken extracts the violated key/constraint name from a
// duplicate error message (msg already lowercased), or "" if none is present.
func duplicateConstraintToken(msg string, pgErr *pgconn.PgError) string {
	if pgErr != nil && pgErr.ConstraintName != "" {
		return strings.ToLower(pgErr.ConstraintName)
	}
	if i := strings.LastIndex(msg, "for key '"); i >= 0 {
		rest := msg[i+len("for key '"):]
		if j := strings.Index(rest, "'"); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	if i := strings.Index(msg, "violates unique constraint \""); i >= 0 {
		rest := msg[i+len("violates unique constraint \""):]
		if j := strings.Index(rest, "\""); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	if i := strings.Index(msg, "unique constraint failed: "); i >= 0 {
		return strings.TrimSpace(msg[i+len("unique constraint failed: "):])
	}
	return ""
}

// MigrationsFS returns the embedded migration filesystem.
func MigrationsFS() embed.FS {
	return defaultMigrationsFS
}

func isDefaultMigrationsPath(p string) bool {
	clean := filepath.ToSlash(filepath.Clean(p))
	return p == "" || clean == "db/migrations" || clean == "db/migrations/mysql" ||
		clean == "db/gorm/migrations" || clean == "db/gorm/migrations/mysql" ||
		clean == "migrations" || clean == "migrations/mysql"
}
