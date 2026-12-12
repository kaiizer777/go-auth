package gormstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type countingDriver struct {
	base  driver.Driver
	opens *atomic.Int64
}

func (d *countingDriver) Open(name string) (driver.Conn, error) {
	d.opens.Add(1)
	return d.base.Open(name)
}

var (
	registerCountingDriverOnce sync.Once
	countingDriverOpens        atomic.Int64
)

func ensureCountingSQLiteDriver(t *testing.T) string {
	t.Helper()
	const driverName = "counting_sqlite_claim_test"
	registerCountingDriverOnce.Do(func() {
		baseDB, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			panic(err)
		}
		baseDriver := baseDB.Driver()
		_ = baseDB.Close()
		sql.Register(driverName, &countingDriver{
			base:  baseDriver,
			opens: &countingDriverOpens,
		})
	})
	return driverName
}

// customPoolDialector simulates a third-party gorm.Dialector that ignores
// Conn and always allocates a fresh *sql.DB inside Initialize.
type customPoolDialector struct {
	gorm.Dialector
	mu        sync.Mutex
	openedDBs []*sql.DB
}

func (d *customPoolDialector) Initialize(db *gorm.DB) error {
	if err := d.Dialector.Initialize(db); err != nil {
		return err
	}
	if sqlDB, err := db.DB(); err == nil && sqlDB != nil {
		d.mu.Lock()
		d.openedDBs = append(d.openedDBs, sqlDB)
		d.mu.Unlock()
	}
	return nil
}

func TestAutoMigrate_ReusesPoolWithoutLeakingSQLite(t *testing.T) {
	driverName := ensureCountingSQLiteDriver(t)
	dsn := fmt.Sprintf("file:mem_%s?mode=memory&cache=shared", uuid.New().String())
	origDialector := &sqlite.Dialector{
		DriverName: driverName,
		DSN:        dsn,
	}

	database, err := gorm.Open(origDialector, &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("gorm.Open failed: %v", err)
	}
	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("database.DB() failed: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	sqlDB.SetMaxOpenConns(1)

	opensBefore := countingDriverOpens.Load()

	for i := range 3 {
		if err := AutoMigrate(database); err != nil {
			t.Fatalf("AutoMigrate iteration %d failed: %v", i, err)
		}
	}

	if opensAfter := countingDriverOpens.Load(); opensAfter != opensBefore {
		t.Fatalf("AutoMigrate opened %d new driver connection(s), want 0", opensAfter-opensBefore)
	}
	if origDialector.Conn != nil {
		t.Fatal("AutoMigrate mutated original Dialector.Conn")
	}
	if err := sqlDB.PingContext(context.Background()); err != nil {
		t.Fatalf("caller *sql.DB closed or unusable after AutoMigrate: %v", err)
	}
}

func TestIsolatedMigrateDB_FallbackClosesUnknownDialectorPool(t *testing.T) {
	dsn := fmt.Sprintf("file:mem_%s?mode=memory&cache=shared", uuid.New().String())
	custom := &customPoolDialector{
		Dialector: sqlite.Open(dsn),
	}

	database, err := gorm.Open(custom, &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("gorm.Open failed: %v", err)
	}
	origSQLDB, err := database.DB()
	if err != nil {
		t.Fatalf("database.DB() failed: %v", err)
	}
	t.Cleanup(func() { _ = origSQLDB.Close() })

	migrateDB, err := isolatedMigrateDB(database)
	if err != nil {
		t.Fatalf("isolatedMigrateDB failed: %v", err)
	}

	if migrateDB.ConnPool != database.ConnPool {
		t.Fatal("migrateDB.ConnPool does not match database.ConnPool")
	}
	if len(custom.openedDBs) != 2 {
		t.Fatalf("expected 2 opened *sql.DB pools, got %d", len(custom.openedDBs))
	}

	leakedCandidate := custom.openedDBs[1]
	if leakedCandidate == origSQLDB {
		t.Fatal("expected second *sql.DB to be distinct from caller *sql.DB")
	}
	if err := leakedCandidate.Ping(); err == nil || !strings.Contains(err.Error(), "database is closed") {
		t.Fatalf("expected fallback *sql.DB to be closed, got err=%v", err)
	}
	if err := origSQLDB.PingContext(context.Background()); err != nil {
		t.Fatalf("caller *sql.DB should remain open, got err=%v", err)
	}
}

func TestAutoMigrate_PreSetConn_PrepareStmt_Concurrent(t *testing.T) {
	dsn := fmt.Sprintf("file:mem_%s?mode=memory&cache=shared", uuid.New().String())
	origSQLDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = origSQLDB.Close() })
	origSQLDB.SetMaxOpenConns(1)

	database, err := gorm.Open(&sqlite.Dialector{Conn: origSQLDB}, &gorm.Config{
		PrepareStmt: true,
		Logger:      logger.Discard,
	})
	if err != nil {
		t.Fatalf("gorm.Open failed: %v", err)
	}

	if err := AutoMigrate(database); err != nil {
		t.Fatalf("AutoMigrate with pre-set Conn and PrepareStmt failed: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := AutoMigrate(database)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent AutoMigrate failed: %v", err)
		}
	}
	if err := origSQLDB.PingContext(context.Background()); err != nil {
		t.Fatalf("caller *sql.DB closed or unusable after concurrent AutoMigrate: %v", err)
	}
}

func TestCloneDialectorWithConn_GuardsAndCloning(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	t.Run("nil inputs", func(t *testing.T) {
		if got := cloneDialectorWithConn(nil, conn); got != nil {
			t.Fatalf("expected nil, got %v", got)
		}
		d := sqlite.Open(":memory:")
		if got := cloneDialectorWithConn(d, nil); got != d {
			t.Fatalf("expected original dialector when conn is nil")
		}
	})

	t.Run("mysql value and pointer with nil config", func(t *testing.T) {
		if got := cloneDialectorWithConn(mysql.Dialector{}, conn); got == nil {
			t.Fatal("expected non-nil dialector")
		}
		var nilPtr *mysql.Dialector
		if got := cloneDialectorWithConn(nilPtr, conn); got != nilPtr {
			t.Fatal("expected nil pointer preserved")
		}
		if got := cloneDialectorWithConn(&mysql.Dialector{}, conn); got == nil {
			t.Fatal("expected non-nil dialector")
		}
	})

	t.Run("mysql clones config and preserves version", func(t *testing.T) {
		origCfg := &mysql.Config{ServerVersion: "8.0.36"}
		orig := &mysql.Dialector{Config: origCfg}
		cloned, ok := cloneDialectorWithConn(orig, conn).(*mysql.Dialector)
		if !ok {
			t.Fatalf("expected *mysql.Dialector")
		}
		if cloned == orig || cloned.Config == origCfg {
			t.Fatal("expected shallow copy of dialector and config")
		}
		if cloned.Conn != conn || !cloned.SkipInitializeWithVersion {
			t.Fatal("expected Conn set and SkipInitializeWithVersion enabled")
		}
		if origCfg.Conn != nil || origCfg.SkipInitializeWithVersion {
			t.Fatal("original mysql.Config was mutated")
		}
	})

	t.Run("postgres nil config and cloning", func(t *testing.T) {
		if got := cloneDialectorWithConn(postgres.Dialector{}, conn); got == nil {
			t.Fatal("expected non-nil dialector")
		}
		var nilPtr *postgres.Dialector
		if got := cloneDialectorWithConn(nilPtr, conn); got != nilPtr {
			t.Fatal("expected nil pointer preserved")
		}
		origCfg := &postgres.Config{DSN: "postgres://localhost/test"}
		orig := postgres.Dialector{Config: origCfg}
		cloned, ok := cloneDialectorWithConn(orig, conn).(postgres.Dialector)
		if !ok {
			t.Fatalf("expected postgres.Dialector")
		}
		if cloned.Config == origCfg || cloned.Conn != conn {
			t.Fatal("expected cloned postgres.Config with Conn set")
		}
		if origCfg.Conn != nil {
			t.Fatal("original postgres.Config was mutated")
		}
	})

	t.Run("sqlite nil pointer", func(t *testing.T) {
		var nilPtr *sqlite.Dialector
		if got := cloneDialectorWithConn(nilPtr, conn); got != nilPtr {
			t.Fatal("expected nil pointer preserved")
		}
	})
}

func TestApplyDialectColumnTypes_NullableUUID(t *testing.T) {
	tests := []struct {
		name      string
		dialector gorm.Dialector
		wantType  string
	}{
		{
			name:      "sqlite maps *uuid.UUID to varchar(36)",
			dialector: sqlite.Open(":memory:"),
			wantType:  "varchar(36)",
		},
		{
			name:      "mysql maps *uuid.UUID to varchar(36)",
			dialector: mysql.New(mysql.Config{DSN: "user:pass@tcp(localhost:3306)/db", SkipInitializeWithVersion: true}),
			wantType:  "varchar(36)",
		},
		{
			name:      "postgres maps *uuid.UUID to uuid",
			dialector: postgres.New(postgres.Config{DSN: "postgres://localhost/test"}),
			wantType:  "uuid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := gorm.Open(tt.dialector, &gorm.Config{
				DryRun:               true,
				DisableAutomaticPing: true,
				Logger:               logger.Discard,
			})
			if err != nil {
				t.Fatalf("gorm.Open failed: %v", err)
			}
			if err := applyDialectColumnTypes(db, []any{&WebAuthnChallenge{}}); err != nil {
				t.Fatalf("applyDialectColumnTypes failed: %v", err)
			}

			stmt := &gorm.Statement{DB: db}
			if err := stmt.Parse(&WebAuthnChallenge{}); err != nil {
				t.Fatalf("stmt.Parse failed: %v", err)
			}
			field := stmt.Schema.LookUpField("UserID")
			if field == nil {
				t.Fatal("UserID field not found on WebAuthnChallenge")
			}
			if string(field.DataType) != tt.wantType {
				t.Fatalf("UserID DataType = %q, want %q", field.DataType, tt.wantType)
			}
		})
	}
}
