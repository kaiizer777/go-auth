package gormstore

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	gormsqlite "github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kaiizer777/go-auth/db"
)

// wantPageSize mirrors the documented page size (500 rows per page). It is a
// literal so a mutation of claimBackfillBatchSize cannot move the expectation with
// it: the test must fail when paging stops happening.
const wantPageSize = 500

func setupClaimBackfillDB(t *testing.T) *gorm.DB {
	t.Helper()
	database, _ := setupClaimBackfillDBWithCounter(t)
	return database
}

// claimPageCounter counts the keyset page reads the import issues, so a test can
// prove it actually pages instead of loading everything in one query.
type claimPageCounter struct {
	logger.Interface
	mu    sync.Mutex
	pages int
}

func (c *claimPageCounter) LogMode(logger.LogLevel) logger.Interface { return c }

func (c *claimPageCounter) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	if strings.Contains(sql, "ORDER BY id ASC LIMIT") {
		c.mu.Lock()
		c.pages++
		c.mu.Unlock()
	}
}

func (c *claimPageCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pages
}

func setupClaimBackfillDBWithCounter(t *testing.T) (*gorm.DB, *claimPageCounter) {
	t.Helper()
	counter := &claimPageCounter{Interface: logger.Discard}
	database, err := gorm.Open(gormsqlite.Open("file:claim_backfill_"+uuid.New().String()+"?mode=memory&cache=shared"),
		&gorm.Config{Logger: counter})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := database.AutoMigrate(&db.User{}, &db.OAuthAccount{}, &db.ClaimedEmail{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	registerUUIDCallback(database)
	return database, counter
}

// claimTestID returns a UUID whose string form sorts in numeric order, so paging
// by primary key visits the fixtures in the order they were seeded.
func claimTestID(i int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", i))
}

// seedLegacyUser inserts a row without the store, standing in for an address
// written before the claim table existed: its case and padding are whatever the
// caller supplied.
func seedLegacyUser(t *testing.T, database *gorm.DB, id uuid.UUID, email string, verified bool) db.User {
	t.Helper()
	user := db.User{ID: id, Email: email, EmailVerified: verified}
	if err := database.Create(&user).Error; err != nil {
		t.Fatalf("seed user %q: %v", email, err)
	}
	return user
}

// seedLegacyLink inserts a provider row whose address is not its owner's own.
func seedLegacyLink(t *testing.T, database *gorm.DB, id, userID uuid.UUID, email string, verified bool) {
	t.Helper()
	link := db.OAuthAccount{
		ID:             id,
		UserID:         userID,
		ProviderID:     "google",
		ProviderUserID: "sub-" + id.String(),
		Email:          email,
		Verified:       verified,
	}
	if err := database.Create(&link).Error; err != nil {
		t.Fatalf("seed link %q: %v", email, err)
	}
}

func loadClaim(t *testing.T, database *gorm.DB, email string) *db.ClaimedEmail {
	t.Helper()
	var claim db.ClaimedEmail
	if err := database.Where("email = ?", db.NormalizeEmail(email)).First(&claim).Error; err != nil {
		t.Fatalf("load claim %q: %v", email, err)
	}
	return &claim
}

func countClaims(t *testing.T, database *gorm.DB) int64 {
	t.Helper()
	var claims int64
	if err := database.Model(&db.ClaimedEmail{}).Count(&claims).Error; err != nil {
		t.Fatalf("count claims: %v", err)
	}
	return claims
}

// TestBackfillClaimedEmails_WritesTheApplicationKey seeds case- and
// whitespace-variant legacy rows and proves the imported keys are exactly what the
// write paths look up, that the verified flag follows the holders, and that a
// second run changes nothing.
func TestBackfillClaimedEmails_WritesTheApplicationKey(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	alice := seedLegacyUser(t, database, uuid.New(), "  Alice@Example.COM\t", false)
	seedLegacyLink(t, database, uuid.New(), alice.ID, "ALICE@example.com", false)
	bob := seedLegacyUser(t, database, uuid.New(), "bob@example.com", true)
	seedLegacyLink(t, database, uuid.New(), bob.ID, " BOB@Example.com ", true)
	carol := seedLegacyUser(t, database, uuid.New(), "carol@example.com", false)
	seedLegacyLink(t, database, uuid.New(), carol.ID, "", false)

	if _, err := BackfillClaimedEmails(ctx, database); err != nil {
		t.Fatalf("backfill: %v", err)
	}

	for _, tc := range []struct {
		lookup   string
		owner    uuid.UUID
		verified bool
	}{
		{lookup: " alice@example.com", owner: alice.ID, verified: false},
		{lookup: "Bob@Example.Com", owner: bob.ID, verified: true},
		{lookup: "CAROL@example.com", owner: carol.ID, verified: false},
	} {
		claim := loadClaim(t, database, tc.lookup)
		if claim.OwnerUserID != tc.owner || claim.Verified != tc.verified {
			t.Errorf("claim for %q = (%v, %v); want (%v, %v)",
				tc.lookup, claim.OwnerUserID, claim.Verified, tc.owner, tc.verified)
		}
	}
	// The stored key is the application's key, not the raw column value.
	var rows []db.ClaimedEmail
	if err := database.Order("email").Find(&rows).Error; err != nil {
		t.Fatalf("load claims: %v", err)
	}
	got := make([]string, 0, len(rows))
	for _, row := range rows {
		got = append(got, string(row.Email))
	}
	want := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("claim keys = %v; want %v", got, want)
	}

	result, err := BackfillClaimedEmails(ctx, database)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if result.Claims != 0 || result.Promoted != 0 {
		t.Errorf("second run wrote claims=%d promoted=%d; want an idempotent no-op", result.Claims, result.Promoted)
	}
}

// TestBackfillClaimedEmails_PagesAcrossBatches seeds more than twice the page size
// in both sources and proves every address is imported, then that a second run
// changes nothing.
func TestBackfillClaimedEmails_PagesAcrossBatches(t *testing.T) {
	database, counter := setupClaimBackfillDBWithCounter(t)
	ctx := context.Background()

	const rows = 2*wantPageSize + 5
	users := make([]db.User, 0, rows)
	links := make([]db.OAuthAccount, 0, rows)
	for i := 0; i < rows; i++ {
		users = append(users, db.User{
			ID:    claimTestID(i + 1),
			Email: fmt.Sprintf("user%04d@example.com", i),
		})
		links = append(links, db.OAuthAccount{
			ID:             claimTestID(i + 1),
			UserID:         claimTestID(i + 1),
			ProviderID:     "google",
			ProviderUserID: fmt.Sprintf("sub-%04d", i),
			Email:          fmt.Sprintf("alias%04d@example.com", i),
			Verified:       i%2 == 0,
		})
	}
	if err := database.CreateInBatches(&users, 200).Error; err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if err := database.CreateInBatches(&links, 200).Error; err != nil {
		t.Fatalf("seed links: %v", err)
	}

	result, err := BackfillClaimedEmails(ctx, database)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	// Paging is the property under test, not just completion: each source must be
	// read once per batch, so a loader that ignores the limit (or a batch size that
	// swallows the fixtures) fails here.
	wantPages := 2 * ((rows + wantPageSize - 1) / wantPageSize)
	if got := counter.count(); got != wantPages {
		t.Fatalf("page reads = %d; want %d for %d rows at %d per page", got, wantPages, rows, wantPageSize)
	}
	if result.Claims != 2*rows {
		t.Fatalf("claims written = %d; want %d", result.Claims, 2*rows)
	}
	if got := countClaims(t, database); got != int64(2*rows) {
		t.Fatalf("claim rows = %d; want %d", got, 2*rows)
	}
	// A row from the last page of each source is present, so paging reached the end.
	if claim := loadClaim(t, database, fmt.Sprintf("user%04d@example.com", rows-1)); claim.OwnerUserID != claimTestID(rows) {
		t.Fatalf("last user page claim owner = %v", claim.OwnerUserID)
	}
	if claim := loadClaim(t, database, fmt.Sprintf("alias%04d@example.com", rows-1)); claim.OwnerUserID != claimTestID(rows) {
		t.Fatalf("last link page claim owner = %v", claim.OwnerUserID)
	}

	again, err := BackfillClaimedEmails(ctx, database)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if again.Claims != 0 || again.Promoted != 0 {
		t.Errorf("second run wrote claims=%d promoted=%d; want an idempotent no-op", again.Claims, again.Promoted)
	}
	if got := countClaims(t, database); got != int64(2*rows) {
		t.Fatalf("claim rows after second run = %d; want %d", got, 2*rows)
	}
}

// TestBackfillClaimedEmails_MidRunFailureWritesNothingAtTheBatchBoundary pins the
// per-page transaction: pages committed before the failure stay, the failing page
// commits nothing, and a re-run finishes the import.
func TestBackfillClaimedEmails_MidRunFailureWritesNothingAtTheBatchBoundary(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	const rows = 2*wantPageSize + 5
	users := make([]db.User, 0, rows)
	for i := 0; i < rows; i++ {
		users = append(users, db.User{
			ID:    claimTestID(i + 1),
			Email: fmt.Sprintf("user%04d@example.com", i),
		})
	}
	if err := database.CreateInBatches(&users, 200).Error; err != nil {
		t.Fatalf("seed users: %v", err)
	}
	// The rejected key sits in the second page, so the first page is committed
	// before the failure and the second must roll back as a unit.
	const boom = "user0600@example.com"
	if err := database.Exec(`CREATE TRIGGER claim_insert_boom BEFORE INSERT ON claimed_emails
		WHEN NEW.email = '` + boom + `'
		BEGIN
			SELECT RAISE(ABORT, 'injected claim failure');
		END`).Error; err != nil {
		t.Fatalf("install trigger: %v", err)
	}

	if _, err := BackfillClaimedEmails(ctx, database); err == nil {
		t.Fatal("backfill reported success while a claim insert was rejected")
	}
	if got := countClaims(t, database); got != wantPageSize {
		t.Fatalf("claim rows after the failed run = %d; want the first page only (%d)", got, wantPageSize)
	}
	var boomClaims int64
	if err := database.Model(&db.ClaimedEmail{}).Where("email = ?", boom).Count(&boomClaims).Error; err != nil {
		t.Fatalf("count boom claim: %v", err)
	}
	if boomClaims != 0 {
		t.Fatal("the failing page left a claim behind")
	}

	if err := database.Exec(`DROP TRIGGER claim_insert_boom`).Error; err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	result, err := BackfillClaimedEmails(ctx, database)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if result.Claims != rows-wantPageSize {
		t.Fatalf("retry claimed %d addresses; want %d", result.Claims, rows-wantPageSize)
	}
	if got := countClaims(t, database); got != int64(rows) {
		t.Fatalf("claim rows after the retry = %d; want %d", got, rows)
	}
	loadClaim(t, database, boom)
}

// TestBackfillClaimedEmails_AbortsOnCrossAccountConflict pins the policy: a
// cross-account address that already has a claim aborts the page, names both
// accounts, and never overwrites the holder.
func TestBackfillClaimedEmails_AbortsOnCrossAccountConflict(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	dave := seedLegacyUser(t, database, claimTestID(0), "dave@example.com", true)
	rival := seedLegacyUser(t, database, claimTestID(1), "rival@example.com", true)
	seedLegacyLink(t, database, claimTestID(2), rival.ID, " Dave@Example.com", true)

	_, err := BackfillClaimedEmails(ctx, database)
	if err == nil {
		t.Fatal("backfill accepted an address held by two accounts")
	}
	msg := err.Error()
	for _, want := range []string{"backfill aborted", "dave@example.com", dave.ID.String(), rival.ID.String()} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %q", msg, want)
		}
	}
	claim := loadClaim(t, database, "dave@example.com")
	if claim.OwnerUserID != dave.ID {
		t.Fatalf("claim owner = %v; the existing holder %v must not be overwritten", claim.OwnerUserID, dave.ID)
	}
}

// TestBackfillClaimedEmails_AbortsOnInPageOwnerConflict pins the branch that
// decides ownership when two different accounts in the same page claim one
// normalised address: the page must abort before writing, naming both accounts,
// instead of electing whichever row was read first.
func TestBackfillClaimedEmails_AbortsOnInPageOwnerConflict(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	first := seedLegacyUser(t, database, claimTestID(0), "conflict-first@example.com", false)
	second := seedLegacyUser(t, database, claimTestID(1), "conflict-second@example.com", false)
	// Two links of different owners, same address, case- and padding-variant, both
	// inside one links page.
	seedLegacyLink(t, database, claimTestID(2), first.ID, "shared@example.com", true)
	seedLegacyLink(t, database, claimTestID(3), second.ID, " Shared@Example.com ", true)

	_, err := BackfillClaimedEmails(ctx, database)
	if err == nil {
		t.Fatal("backfill accepted one address claimed by two accounts in the same page")
	}
	for _, want := range []string{"backfill aborted", "shared@example.com", first.ID.String(), second.ID.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
	var written int64
	if cerr := database.Model(&db.ClaimedEmail{}).Where("email = ?", "shared@example.com").Count(&written).Error; cerr != nil {
		t.Fatalf("count claims: %v", cerr)
	}
	if written != 0 {
		t.Fatalf("claim rows for the conflicting address = %d; want none", written)
	}
	// Neither holder is overwritten: the users page still owns its own addresses.
	for _, owner := range []db.User{first, second} {
		claim := loadClaim(t, database, owner.Email)
		if claim.OwnerUserID != owner.ID {
			t.Errorf("claim for %q owner = %v; want %v", owner.Email, claim.OwnerUserID, owner.ID)
		}
	}
}

// TestBackfillClaimedEmails_ReportsEveryConflictInThePage proves the page is
// validated before it is written: an error lists all conflicting addresses, not
// just the first one hit.
func TestBackfillClaimedEmails_ReportsEveryConflictInThePage(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	first := seedLegacyUser(t, database, claimTestID(0), "first@example.com", true)
	second := seedLegacyUser(t, database, claimTestID(1), "second@example.com", true)
	holder := seedLegacyUser(t, database, claimTestID(2), "holder@example.com", true)
	if err := ClaimWithin(ctx, database, "first@example.com", holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	if err := ClaimWithin(ctx, database, "second@example.com", holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	_, err := BackfillClaimedEmails(ctx, database)
	if err == nil {
		t.Fatal("backfill accepted two addresses held by another account")
	}
	for _, want := range []string{"first@example.com", "second@example.com", first.ID.String(), second.ID.String(), holder.ID.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
	for _, addr := range []string{"first@example.com", "second@example.com"} {
		if claim := loadClaim(t, database, addr); claim.OwnerUserID != holder.ID {
			t.Errorf("claim %q owner = %v; the existing holder must be left untouched", addr, claim.OwnerUserID)
		}
	}
}

// TestBackfillClaimedEmails_CountsUnclaimableAddresses pins the report for legacy
// rows that are not addresses: they are counted, not silently dropped, and never
// written as a claim key.
func TestBackfillClaimedEmails_CountsUnclaimableAddresses(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	good := seedLegacyUser(t, database, claimTestID(0), "good-legacy@example.com", false)
	seedLegacyUser(t, database, claimTestID(1), "not-an-address", false)

	result, err := BackfillClaimedEmails(ctx, database)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if result.Claims != 1 {
		t.Fatalf("claims written = %d; want 1", result.Claims)
	}
	if result.Skipped != 1 {
		t.Fatalf("skipped = %d; want 1 (the operator must see the unclaimable row)", result.Skipped)
	}
	loadClaim(t, database, good.Email)
	var bad int64
	if err := database.Model(&db.ClaimedEmail{}).Where("email = ?", "not-an-address").Count(&bad).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if bad != 0 {
		t.Fatal("an unclaimable legacy address was written as a claim key")
	}
}

// TestBackfillClaimedEmails_ImportsAddressesAddedAfterASuccessfulRun pins why the
// utility is safe to re-run: a row written after an import completed is picked up
// by the next run instead of staying unclaimed.
func TestBackfillClaimedEmails_ImportsAddressesAddedAfterASuccessfulRun(t *testing.T) {
	database := setupClaimBackfillDB(t)
	ctx := context.Background()

	seedLegacyUser(t, database, claimTestID(0), "early@example.com", false)
	if _, err := BackfillClaimedEmails(ctx, database); err != nil {
		t.Fatalf("first run: %v", err)
	}
	late := seedLegacyUser(t, database, claimTestID(1), "late@example.com", true)

	if _, err := BackfillClaimedEmails(ctx, database); err != nil {
		t.Fatalf("second run: %v", err)
	}
	claim := loadClaim(t, database, late.Email)
	if claim.OwnerUserID != late.ID || !claim.Verified {
		t.Fatalf("claim = %+v; want holder %v, verified", claim, late.ID)
	}
}
