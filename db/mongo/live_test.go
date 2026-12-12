//go:build mongodb

package mongostore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
)

// requireMongoURI returns the live MongoDB DSN. The mongodb build tag opts this
// file in, so an unset URI is a misconfigured run, not a reason to skip.
func requireMongoURI(t *testing.T) string {
	t.Helper()
	uri := os.Getenv("TEST_MONGO_URI")
	if uri == "" {
		t.Fatal("TEST_MONGO_URI is unset: the mongodb build tag requires a live MongoDB DSN")
	}
	return uri
}

// TestEnsureIndexes_ReplacesTenantBlindOAuthIndex pins the index replacement:
// the pre-000011 index survives CreateMany forever unless it is dropped, and it
// keeps rejecting a pairwise subject a second tenant legitimately owns.
func TestEnsureIndexes_ReplacesTenantBlindOAuthIndex(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_ms_tenant_index_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	links := database.Collection("oauth_accounts")

	// Reproduce the tenant-blind schema the migration has to replace.
	if _, err := links.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "provider_id", Value: 1}, {Key: "provider_user_id", Value: 1}},
		Options: options.Index().SetName(legacyOAuthUniqueIndex).SetUnique(true),
	}); err != nil {
		t.Fatalf("seed legacy index: %v", err)
	}

	if err := EnsureIndexes(ctx, database); err != nil {
		t.Fatalf("EnsureIndexes failed: %v", err)
	}

	names := map[string]bool{}
	cursor, err := links.Indexes().List(ctx)
	if err != nil {
		t.Fatalf("list indexes: %v", err)
	}
	for cursor.Next(ctx) {
		var idx struct {
			Name string `bson:"name"`
		}
		if err := cursor.Decode(&idx); err == nil {
			names[idx.Name] = true
		}
	}
	if names[legacyOAuthUniqueIndex] {
		t.Fatal("EnsureIndexes left the tenant-blind unique index in place")
	}
	if !names["uq_oauth_accounts_provider_tenant_uid"] {
		t.Fatal("EnsureIndexes did not create the tenant-qualified unique index")
	}

	// The same pairwise subject in two tenants is two identities, not a conflict.
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		if _, err := links.InsertOne(ctx, bson.M{
			"_id": uuid.New().String(), "user_id": uuid.New().String(), "provider_id": "microsoft",
			"provider_tenant_id": tenant, "provider_user_id": "shared-sub", "email": tenant + "@example.com",
		}); err != nil {
			t.Fatalf("insert link for %s: %v", tenant, err)
		}
	}
}

// TestVerifyOAuthAccountTenantScope pins the Mongo analogue of SQL NOT NULL:
// a document whose tenant is missing or null must refuse startup rather than
// index as null and disappear from tenant-qualified lookups.
func TestVerifyOAuthAccountTenantScope(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_ms_tenant_scope_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	links := database.Collection("oauth_accounts")
	id := uuid.New().String()
	if _, err := links.InsertOne(ctx, bson.M{
		"_id": id, "provider_id": "microsoft", "provider_user_id": "sub-1", "provider_tenant_id": "",
	}); err != nil {
		t.Fatalf("insert link: %v", err)
	}
	if err := verifyOAuthAccountTenantScope(ctx, database); err != nil {
		t.Fatalf("an empty tenant is a valid non-Microsoft scope: %v", err)
	}
	if _, err := links.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$unset": bson.M{"provider_tenant_id": ""}}); err != nil {
		t.Fatalf("unset tenant: %v", err)
	}
	if err := verifyOAuthAccountTenantScope(ctx, database); err == nil {
		t.Fatal("a document without provider_tenant_id must refuse startup")
	}
	if _, err := links.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"provider_tenant_id": nil}}); err != nil {
		t.Fatalf("null tenant: %v", err)
	}
	if err := verifyOAuthAccountTenantScope(ctx, database); err == nil {
		t.Fatal("a null provider_tenant_id must refuse startup")
	}
	if _, err := links.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"provider_tenant_id": []string{"tenant-a"}}}); err != nil {
		t.Fatalf("array tenant: %v", err)
	}
	if err := verifyOAuthAccountTenantScope(ctx, database); err == nil {
		t.Fatal("an array provider_tenant_id must refuse startup")
	}
}

// TestVerifyOAuthAccountTenantScope_RunsOncePerSchemaVersion pins the one-shot
// gate: a successful sweep records its schema_migrations marker and later boots
// skip the scan, while a refused sweep leaves no marker so the next boot
// re-checks.
func TestVerifyOAuthAccountTenantScope_RunsOncePerSchemaVersion(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_ms_tenant_once_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	links := database.Collection("oauth_accounts")
	id := uuid.New().String()
	if _, err := links.InsertOne(ctx, bson.M{
		"_id": id, "provider_id": "microsoft", "provider_user_id": "sub-1",
	}); err != nil {
		t.Fatalf("insert link: %v", err)
	}

	if err := VerifyOAuthAccountTenantScope(ctx, database); err == nil {
		t.Fatal("a document without provider_tenant_id must refuse startup")
	}
	var marker bson.M
	err = database.Collection("schema_migrations").FindOne(ctx, bson.M{"_id": oauthTenantScopeCheckID}).Decode(&marker)
	if !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("a refused sweep must not record its marker: %v", err)
	}

	if _, err := links.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"provider_tenant_id": ""}}); err != nil {
		t.Fatalf("set tenant: %v", err)
	}
	if err := VerifyOAuthAccountTenantScope(ctx, database); err != nil {
		t.Fatalf("a clean collection must pass: %v", err)
	}
	if err := database.Collection("schema_migrations").FindOne(ctx, bson.M{"_id": oauthTenantScopeCheckID}).Decode(&marker); err != nil {
		t.Fatalf("a passing sweep must record its marker: %v", err)
	}

	// The marker is what keeps the unindexable scan off every later boot.
	if _, err := links.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$unset": bson.M{"provider_tenant_id": ""}}); err != nil {
		t.Fatalf("unset tenant: %v", err)
	}
	if err := VerifyOAuthAccountTenantScope(ctx, database); err != nil {
		t.Fatalf("the sweep must not repeat after its marker is written: %v", err)
	}
}

// TestBackfillOAuthAccountVerified pins the MongoDB mirror of SQL migration
// 000009: a legacy document written without the flag is promoted only for a
// locally verified owner, an unverified owner keeps the fail-closed default, and
// the run is idempotent and marked.
func TestBackfillOAuthAccountVerified(t *testing.T) {
	uri := requireMongoURI(t)
	opts := options.Client().ApplyURI(uri)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_backfill_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	verifiedOwner, unverifiedOwner := uuid.New(), uuid.New()
	users := database.Collection("users")
	if _, err := users.InsertMany(ctx, []any{
		bson.M{"_id": verifiedOwner.String(), "email": "verified@example.com", "email_verified": true},
		bson.M{"_id": unverifiedOwner.String(), "email": "unverified@example.com", "email_verified": false},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	links := database.Collection("oauth_accounts")
	legacyVerified, legacyUnverified := uuid.New().String(), uuid.New().String()
	if _, err := links.InsertMany(ctx, []any{
		// Legacy documents carry no verified field at all.
		bson.M{"_id": legacyVerified, "user_id": verifiedOwner.String(), "provider_id": "google",
			"provider_user_id": "sub-legacy-verified", "email": "verified@example.com"},
		bson.M{"_id": legacyUnverified, "user_id": unverifiedOwner.String(), "provider_id": "google",
			"provider_user_id": "sub-legacy-unverified", "email": "unverified@example.com"},
	}); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	readVerified := func(t *testing.T, id string) bool {
		t.Helper()
		var doc OAuthAccountDoc
		if err := links.FindOne(ctx, bson.M{"_id": id}).Decode(&doc); err != nil {
			t.Fatalf("load link %s: %v", id, err)
		}
		return doc.Verified
	}

	for run := 1; run <= 2; run++ {
		if err := BackfillOAuthAccountVerified(ctx, database); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		if !readVerified(t, legacyVerified) {
			t.Fatalf("run %d: link on a verified owner stayed unverified", run)
		}
		if readVerified(t, legacyUnverified) {
			t.Fatalf("run %d: link on an unverified owner must stay unverified", run)
		}
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": oauthVerifiedBackfillID}); err != nil || n != 1 {
		t.Fatalf("migration marker rows = %d (err %v); want 1", n, err)
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": oauthVerifiedProgressID}); err != nil || n != 0 {
		t.Fatalf("progress marker rows = %d; want 0 (cleaned up)", n)
	}
}

// TestBackfillOAuthAccountVerified_ConcurrentRuns pins the startup overlap: two
// connect paths racing the one-shot marker must both succeed, promote exactly the
// verified owner's link, and leave a single marker row.
func TestBackfillOAuthAccountVerified_ConcurrentRuns(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_bf_conc_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	verifiedOwner, unverifiedOwner := uuid.New(), uuid.New()
	if _, err := database.Collection("users").InsertMany(ctx, []any{
		bson.M{"_id": verifiedOwner.String(), "email": "verified@example.com", "email_verified": true},
		bson.M{"_id": unverifiedOwner.String(), "email": "unverified@example.com", "email_verified": false},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	links := database.Collection("oauth_accounts")
	legacyVerified, legacyUnverified := uuid.New().String(), uuid.New().String()
	if _, err := links.InsertMany(ctx, []any{
		bson.M{"_id": legacyVerified, "user_id": verifiedOwner.String(), "provider_id": "google",
			"provider_user_id": "sub-concurrent-verified", "email": "verified@example.com"},
		bson.M{"_id": legacyUnverified, "user_id": unverifiedOwner.String(), "provider_id": "google",
			"provider_user_id": "sub-concurrent-unverified", "email": "unverified@example.com"},
	}); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	const runs = 2
	start := make(chan struct{})
	errs := make(chan error, runs)
	var wg sync.WaitGroup
	for range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- BackfillOAuthAccountVerified(ctx, database)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent run failed: %v", err)
		}
	}

	readVerified := func(id string) bool {
		t.Helper()
		var doc OAuthAccountDoc
		if err := links.FindOne(ctx, bson.M{"_id": id}).Decode(&doc); err != nil {
			t.Fatalf("load link %s: %v", id, err)
		}
		return doc.Verified
	}
	if !readVerified(legacyVerified) {
		t.Fatal("link on a verified owner stayed unverified under concurrent runs")
	}
	if readVerified(legacyUnverified) {
		t.Fatal("link on an unverified owner must stay unverified under concurrent runs")
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": oauthVerifiedBackfillID}); err != nil || n != 1 {
		t.Fatalf("migration marker rows = %d (err %v); want 1", n, err)
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": oauthVerifiedProgressID}); err != nil || n != 0 {
		t.Fatalf("progress marker rows = %d (err %v); want 0", n, err)
	}
}

func TestBackfillOAuthAccountVerified_BatchingAndResumability(t *testing.T) {
	uri := requireMongoURI(t)
	opts := options.Client().ApplyURI(uri)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_backfill_batch_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	oldBatchSize := backfillBatchSize
	backfillBatchSize = 2
	defer func() { backfillBatchSize = oldBatchSize }()

	users := database.Collection("users")
	links := database.Collection("oauth_accounts")
	markers := database.Collection("schema_migrations")

	owners := []string{"u1", "u2", "u3", "u4", "u5"}
	var userDocs []any
	var linkDocs []any
	for _, id := range owners {
		userDocs = append(userDocs, bson.M{"_id": id, "email": id + "@example.com", "email_verified": true})
		linkDocs = append(linkDocs, bson.M{
			"_id":              "link-" + id,
			"user_id":          id,
			"provider_id":      "google",
			"provider_user_id": "sub-" + id,
			"email":            id + "@example.com",
		})
	}
	if _, err := users.InsertMany(ctx, userDocs); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := links.InsertMany(ctx, linkDocs); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	// 1. Simulate a prior truncated run that processed up to u2
	if _, err := markers.InsertOne(ctx, bson.M{
		"_id":          oauthVerifiedProgressID,
		"last_user_id": "u2",
		"updated_at":   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed progress: %v", err)
	}

	// Run the backfill - it should resume from u3 onwards
	if err := BackfillOAuthAccountVerified(ctx, database); err != nil {
		t.Fatalf("BackfillOAuthAccountVerified resume run failed: %v", err)
	}

	// Verify all links from u3 to u5 are now verified
	for _, id := range []string{"u3", "u4", "u5"} {
		var doc OAuthAccountDoc
		if err := links.FindOne(ctx, bson.M{"_id": "link-" + id}).Decode(&doc); err != nil {
			t.Fatalf("find link-%s: %v", id, err)
		}
		if !doc.Verified {
			t.Errorf("expected link-%s to be verified after resume", id)
		}
	}

	// Verify links u1 and u2 were skipped (remain unverified)
	for _, id := range []string{"u1", "u2"} {
		var doc OAuthAccountDoc
		if err := links.FindOne(ctx, bson.M{"_id": "link-" + id}).Decode(&doc); err != nil {
			t.Fatalf("find link-%s: %v", id, err)
		}
		if doc.Verified {
			t.Errorf("expected link-%s to remain unverified (skipped by resume)", id)
		}
	}

	// Verify completion marker exists
	var m bson.M
	if err := markers.FindOne(ctx, bson.M{"_id": oauthVerifiedBackfillID}).Decode(&m); err != nil {
		t.Fatalf("completion marker not found: %v", err)
	}

	// Verify progress marker was cleaned up
	var prog bson.M
	err = markers.FindOne(ctx, bson.M{"_id": oauthVerifiedProgressID}).Decode(&prog)
	if !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("expected progress marker to be deleted, got err: %v", err)
	}

	// Verify email_verified index was created
	cursor, err := users.Indexes().List(ctx)
	if err != nil {
		t.Fatalf("list indexes: %v", err)
	}
	var foundIndex bool
	for cursor.Next(ctx) {
		var idx struct {
			Name string `bson:"name"`
		}
		if err := cursor.Decode(&idx); err == nil && idx.Name == "idx_users_email_verified" {
			foundIndex = true
			break
		}
	}
	if !foundIndex {
		t.Errorf("expected index idx_users_email_verified to be created")
	}
}

func TestBackfillMicrosoftOIDLinks(t *testing.T) {
	uri := requireMongoURI(t)
	opts := options.Client().ApplyURI(uri)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_ms_backfill_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	ownerID := uuid.New().String()
	links := database.Collection("oauth_accounts")
	now := time.Now().UTC()

	// 1. Identity duplicate on (user_id, email): verified beats newer unverified
	olderVerifiedID := uuid.New().String()
	newerUnverifiedID := uuid.New().String()
	sharedEmail := "ms-shared@example.com"

	// 2. Different emails on same user_id: both must survive
	workLinkID := uuid.New().String()
	personalLinkID := uuid.New().String()

	// 3. 3+ duplicate links for same user_id and email: newest verified survives
	tripleEmail := "ms-triple@example.com"
	tripleOldUnverifiedID := uuid.New().String()
	tripleOlderVerifiedID := uuid.New().String()
	tripleNewestVerifiedID := uuid.New().String()

	// 4. Missing created_at handled gracefully
	missingCreatedAtEmail := "ms-missing-created@example.com"
	missingCreatedAtID := uuid.New().String()
	validCreatedAtID := uuid.New().String()

	if _, err := links.InsertMany(ctx, []any{
		// Pair 1
		bson.M{"_id": olderVerifiedID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-oid-1", "email": sharedEmail, "verified": true, "created_at": now.Add(-10 * time.Minute)},
		bson.M{"_id": newerUnverifiedID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-sub-1", "email": sharedEmail, "verified": false, "created_at": now},

		// Pair 2: distinct emails on same user
		bson.M{"_id": workLinkID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-work-uid", "email": "work@example.com", "verified": true, "created_at": now},
		bson.M{"_id": personalLinkID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-personal-uid", "email": "personal@example.com", "verified": true, "created_at": now},

		// Triple group
		bson.M{"_id": tripleOldUnverifiedID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-triple-1", "email": tripleEmail, "verified": false, "created_at": now.Add(-20 * time.Minute)},
		bson.M{"_id": tripleOlderVerifiedID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-triple-2", "email": tripleEmail, "verified": true, "created_at": now.Add(-10 * time.Minute)},
		bson.M{"_id": tripleNewestVerifiedID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-triple-3", "email": tripleEmail, "verified": true, "created_at": now},

		// Missing created_at
		bson.M{"_id": missingCreatedAtID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-nocreated-sub", "email": missingCreatedAtEmail, "verified": false},
		bson.M{"_id": validCreatedAtID, "user_id": ownerID, "provider_id": "microsoft",
			"provider_user_id": "ms-validcreated-sub", "email": missingCreatedAtEmail, "verified": true, "created_at": now},
	}); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	for run := 1; run <= 2; run++ {
		if err := BackfillMicrosoftOIDLinks(ctx, database); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}

		// Check Pair 1: verified survived, unverified deleted
		var doc OAuthAccountDoc
		if err := links.FindOne(ctx, bson.M{"_id": olderVerifiedID}).Decode(&doc); err != nil {
			t.Fatalf("run %d: verified link should survive: %v", run, err)
		}
		if err := links.FindOne(ctx, bson.M{"_id": newerUnverifiedID}).Decode(&doc); !errors.Is(err, mongo.ErrNoDocuments) {
			t.Fatalf("run %d: unverified duplicate should be deleted, err=%v", run, err)
		}

		// Check Pair 2: distinct identities on same user both survived
		if err := links.FindOne(ctx, bson.M{"_id": workLinkID}).Decode(&doc); err != nil {
			t.Fatalf("run %d: work link should survive: %v", run, err)
		}
		if err := links.FindOne(ctx, bson.M{"_id": personalLinkID}).Decode(&doc); err != nil {
			t.Fatalf("run %d: personal link should survive: %v", run, err)
		}

		// Check Triple group: only newest verified survived
		if err := links.FindOne(ctx, bson.M{"_id": tripleNewestVerifiedID}).Decode(&doc); err != nil {
			t.Fatalf("run %d: newest verified triple link should survive: %v", run, err)
		}
		if err := links.FindOne(ctx, bson.M{"_id": tripleOldUnverifiedID}).Decode(&doc); !errors.Is(err, mongo.ErrNoDocuments) {
			t.Fatalf("run %d: old unverified triple duplicate should be deleted, err=%v", run, err)
		}
		if err := links.FindOne(ctx, bson.M{"_id": tripleOlderVerifiedID}).Decode(&doc); !errors.Is(err, mongo.ErrNoDocuments) {
			t.Fatalf("run %d: older verified triple duplicate should be deleted, err=%v", run, err)
		}

		// Check Missing created_at: verified with created_at survived
		if err := links.FindOne(ctx, bson.M{"_id": validCreatedAtID}).Decode(&doc); err != nil {
			t.Fatalf("run %d: valid created_at link should survive: %v", run, err)
		}
		if err := links.FindOne(ctx, bson.M{"_id": missingCreatedAtID}).Decode(&doc); !errors.Is(err, mongo.ErrNoDocuments) {
			t.Fatalf("run %d: duplicate missing created_at should be deleted, err=%v", run, err)
		}
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": microsoftOIDBackfillID}); err != nil || n != 1 {
		t.Fatalf("migration marker rows = %d (err %v); want 1", n, err)
	}
}

// TestBackfillClaimedEmails pins the MongoDB mirror of the claim import: keys are
// db.NormalizeEmail output (not the raw column), the verified flag follows the
// holders, the run is idempotent, and a cross-account collision aborts naming both
// accounts instead of picking a winner.
func TestBackfillClaimedEmails(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_claim_bf_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	alice, bob := uuid.New(), uuid.New()
	if _, err := database.Collection("users").InsertMany(ctx, []any{
		bson.M{"_id": alice.String(), "email": "  Alice@Example.COM\t", "email_verified": false},
		bson.M{"_id": bob.String(), "email": "bob@example.com", "email_verified": true},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := database.Collection("oauth_accounts").InsertMany(ctx, []any{
		bson.M{"_id": uuid.New().String(), "user_id": alice.String(), "provider_id": "google",
			"provider_user_id": "sub-alice", "email": "ALICE@example.com", "verified": false},
		bson.M{"_id": uuid.New().String(), "user_id": bob.String(), "provider_id": "google",
			"provider_user_id": "sub-bob", "email": " BOB@Example.com ", "verified": true},
	}); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	for run := 1; run <= 2; run++ {
		if err := BackfillClaimedEmails(ctx, database); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
	}
	for _, tc := range []struct {
		raw      string
		owner    uuid.UUID
		verified bool
	}{
		{raw: "  Alice@Example.COM\t", owner: alice, verified: false},
		{raw: " BOB@Example.com ", owner: bob, verified: true},
	} {
		var doc ClaimedEmailDoc
		key := db.NormalizeEmail(tc.raw)
		if err := database.Collection("claimed_emails").FindOne(ctx, bson.M{"_id": key}).Decode(&doc); err != nil {
			t.Fatalf("claim %q: %v", key, err)
		}
		if doc.OwnerUserID != tc.owner.String() || doc.Verified != tc.verified {
			t.Errorf("claim %q = (%s, %v); want (%v, %v)", key, doc.OwnerUserID, doc.Verified, tc.owner, tc.verified)
		}
	}
	if n, err := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": claimedEmailsBackfillID}); err != nil || n != 1 {
		t.Fatalf("migration marker rows = %d (err %v); want 1", n, err)
	}

	// No completed-marker gate: an account written after the import must still be
	// picked up, or its address stays unclaimed forever.
	late := uuid.New()
	if _, err := database.Collection("users").InsertOne(ctx, bson.M{
		"_id": late.String(), "email": "Late@Example.com ", "email_verified": true,
	}); err != nil {
		t.Fatalf("seed late user: %v", err)
	}
	if err := BackfillClaimedEmails(ctx, database); err != nil {
		t.Fatalf("run after a late row: %v", err)
	}
	var lateDoc ClaimedEmailDoc
	if err := database.Collection("claimed_emails").FindOne(ctx, bson.M{"_id": "late@example.com"}).Decode(&lateDoc); err != nil {
		t.Fatalf("address added after the import stayed unclaimed: %v", err)
	}
	if lateDoc.OwnerUserID != late.String() || !lateDoc.Verified {
		t.Errorf("late claim = %+v; want holder %v, verified", lateDoc, late)
	}
}

// TestBackfillClaimedEmails_AbortsOnCrossAccountCollision proves the import refuses
// two owners for one address and names both.
func TestBackfillClaimedEmails_AbortsOnCrossAccountCollision(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_claim_bf_conflict_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()

	owner, rival := uuid.New(), uuid.New()
	if _, err := database.Collection("users").InsertMany(ctx, []any{
		bson.M{"_id": owner.String(), "email": "collision@example.com", "email_verified": true},
		bson.M{"_id": rival.String(), "email": "rival@example.com", "email_verified": true},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := database.Collection("oauth_accounts").InsertOne(ctx, bson.M{
		"_id": uuid.New().String(), "user_id": rival.String(), "provider_id": "google",
		"provider_user_id": "sub-collision", "email": "COLLISION@example.com", "verified": true,
	}); err != nil {
		t.Fatalf("seed colliding link: %v", err)
	}

	err = BackfillClaimedEmails(ctx, database)
	if err == nil {
		t.Fatal("backfill accepted an address held by two accounts")
	}
	for _, want := range []string{"backfill aborted", "collision@example.com", owner.String(), rival.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
	if n, cerr := database.Collection("schema_migrations").CountDocuments(ctx, bson.M{"_id": claimedEmailsBackfillID}); cerr != nil || n != 0 {
		t.Fatalf("migration marker rows = %d; want 0 after an aborted run", n)
	}
}

func TestUserStore_Delete_Cascade(t *testing.T) {
	uri := requireMongoURI(t)
	cfg := config.DefaultConfig()
	cfg.DatabaseType = config.DatabaseTypeMongoDB
	cfg.DatabaseURL = uri
	cfg.MongoDB.Database = fmt.Sprintf("goauth_test_cascade_%s", strings.ReplaceAll(uuid.New().String(), "-", ""))

	store, err := Connect(cfg)
	if err != nil {
		t.Fatalf("failed to connect to mongodb: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Database().Drop(context.Background())
		_ = store.Close()
	})

	ctx := context.Background()
	uid := uuid.New()
	user := &db.User{
		ID:            uid,
		Email:         "cascade@example.com",
		PasswordHash:  "dummy_hash",
		EmailVerified: true,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if err := store.Users().Create(ctx, user); err != nil {
		t.Fatalf("Create user failed: %v", err)
	}

	// Seed child documents across collections
	sess := &db.Session{
		ID:                uuid.New(),
		UserID:            uid,
		IDHash:            "id_hash_1",
		SessionType:       db.SessionTypeBearer,
		LastActiveAt:      time.Now().Add(-10 * time.Minute).UTC(),
		AbsoluteExpiresAt: time.Now().Add(time.Hour).UTC(),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, sess); err != nil {
		t.Fatalf("Create session failed: %v", err)
	}

	sess2 := &db.Session{
		ID:                uuid.New(),
		UserID:            uid,
		IDHash:            "id_hash_2",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().Add(time.Hour).UTC(),
		CreatedAt:         time.Now().Add(-1 * time.Hour).UTC(),
	}
	if err := store.Sessions().Create(ctx, sess2); err != nil {
		t.Fatalf("Create session2 failed: %v", err)
	}

	// Verify ListByUserID orders by last_active_at DESC
	activeList, err := store.Sessions().ListByUserID(ctx, uid)
	if err != nil {
		t.Fatalf("ListByUserID failed: %v", err)
	}
	if len(activeList) < 2 {
		t.Fatalf("expected at least 2 sessions, got %d", len(activeList))
	}
	if activeList[0].ID != sess2.ID {
		t.Fatalf("expected sess2 first by last_active_at DESC, got %v", activeList[0].ID)
	}

	tok := &db.VerificationToken{
		TokenHash: []byte("vtok_hash_1"),
		UserID:    uid,
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
		CreatedAt: time.Now().UTC(),
	}
	if err := store.VerificationTokens().Create(ctx, tok); err != nil {
		t.Fatalf("Create verification token failed: %v", err)
	}

	// A claim whose address is not the account's own: the sweep names its owner
	// column owner_user_id, so the user_id child list cannot cover it.
	if err := store.ClaimedEmails().Claim(ctx, "link-only@example.com", uid, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	// Delete user
	if err := store.Users().Delete(ctx, uid); err != nil {
		t.Fatalf("Delete user failed: %v", err)
	}

	// Verify child collections are purged
	sessions, err := store.Sessions().ListByUserID(ctx, uid)
	if err != nil {
		t.Fatalf("ListByUserID failed: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 sessions after cascade delete, got %d", len(sessions))
	}

	_, err = store.VerificationTokens().GetByTokenHash(ctx, []byte("vtok_hash_1"))
	if err == nil || !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after cascade delete, got err = %v", err)
	}

	if _, err := store.ClaimedEmails().Get(ctx, "link-only@example.com"); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("claim survived its owner's deletion, err = %v", err)
	}
}

// TestOAuthAccountStore_SaveOAuthTokens pins both token write paths against a
// live MongoDB: the CAS filter must carry the stored fingerprint, an empty or
// stale expectation must miss without mutating, and a nil expiry must stay nil.
func TestOAuthAccountStore_SaveOAuthTokens(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_ms_oauth_tokens_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	store, err := New(client, database, false)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	oauth := store.OAuthAccounts()
	links := database.Collection("oauth_accounts")

	// A legacy link: the token columns predate this document.
	id := uuid.New()
	if _, err := links.InsertOne(ctx, bson.M{
		"_id": id.String(), "user_id": uuid.New().String(), "provider_id": "github",
		"provider_tenant_id": "", "provider_user_id": "gh-tokens", "email": "tokens@example.com",
	}); err != nil {
		t.Fatalf("insert link: %v", err)
	}
	reload := func() *db.OAuthAccount {
		t.Helper()
		acc, err := oauth.GetByProvider(ctx, "github", "", "gh-tokens")
		if err != nil {
			t.Fatalf("reload link: %v", err)
		}
		return acc
	}

	// A nil expiry stays nil across the write.
	if err := oauth.SaveOAuthTokens(ctx, id, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: strings.Repeat("a", 64),
		TokenScope:              "offline_access",
	}); err != nil {
		t.Fatalf("SaveOAuthTokens failed: %v", err)
	}
	stored := reload()
	if stored.AccessTokenCiphertext != "sealed-access" || stored.RefreshTokenCiphertext != "sealed-refresh" ||
		stored.RefreshTokenFingerprint != strings.Repeat("a", 64) || stored.TokenScope != "offline_access" {
		t.Fatalf("stored tokens = %+v", stored)
	}
	if stored.TokenExpiresAt != nil {
		t.Fatalf("nil expiry stored as %v; want nil", stored.TokenExpiresAt)
	}

	// An empty expectation never matches, even against a non-empty fingerprint.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, id, "", db.OAuthTokenRecord{RefreshTokenCiphertext: "attacker"}); err != nil || won {
		t.Fatalf("empty expectation CAS = (%v, %v); want (false, nil)", won, err)
	}
	// A stale expectation misses without mutating.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, id, strings.Repeat("b", 64), db.OAuthTokenRecord{RefreshTokenCiphertext: "stale"}); err != nil || won {
		t.Fatalf("stale expectation CAS = (%v, %v); want (false, nil)", won, err)
	}
	if got := reload(); got.RefreshTokenCiphertext != "sealed-refresh" {
		t.Fatalf("missed CAS mutated the row: %+v", got)
	}

	// A matching expectation wins and rotates every field.
	expiresAt := time.Now().UTC().Truncate(time.Millisecond)
	winner := strings.Repeat("c", 64)
	if won, err := oauth.SaveOAuthTokensCAS(ctx, id, strings.Repeat("a", 64), db.OAuthTokenRecord{
		AccessTokenCiphertext:   "rotated-access",
		RefreshTokenCiphertext:  "rotated-refresh",
		RefreshTokenFingerprint: winner,
		TokenScope:              "read:user",
		TokenExpiresAt:          &expiresAt,
	}); err != nil || !won {
		t.Fatalf("matching expectation CAS = (%v, %v); want (true, nil)", won, err)
	}
	rotated := reload()
	if rotated.AccessTokenCiphertext != "rotated-access" || rotated.RefreshTokenCiphertext != "rotated-refresh" ||
		rotated.RefreshTokenFingerprint != winner || rotated.TokenScope != "read:user" {
		t.Fatalf("rotated tokens = %+v", rotated)
	}
	if rotated.TokenExpiresAt == nil || !rotated.TokenExpiresAt.Equal(expiresAt) {
		t.Fatalf("rotated expiry = %v; want %v", rotated.TokenExpiresAt, expiresAt)
	}
	// Replaying the losing fingerprint must miss.
	if won, err := oauth.SaveOAuthTokensCAS(ctx, id, strings.Repeat("a", 64), db.OAuthTokenRecord{RefreshTokenFingerprint: "loser"}); err != nil || won {
		t.Fatalf("replayed expectation CAS = (%v, %v); want (false, nil)", won, err)
	}

	// A document that never carried the columns clears them and stays expired-nil.
	if _, err := links.InsertOne(ctx, bson.M{
		"_id": uuid.New().String(), "user_id": uuid.New().String(), "provider_id": "google",
		"provider_tenant_id": "", "provider_user_id": "goog-tokenless", "email": "tokenless@example.com",
	}); err != nil {
		t.Fatalf("insert tokenless link: %v", err)
	}
	tokenless, err := oauth.GetByProvider(ctx, "google", "", "goog-tokenless")
	if err != nil {
		t.Fatalf("load tokenless link: %v", err)
	}
	if won, err := oauth.SaveOAuthTokensCAS(ctx, tokenless.ID, "", db.OAuthTokenRecord{AccessTokenCiphertext: "unproven"}); err != nil || won {
		t.Fatalf("empty expectation against columnless row CAS = (%v, %v); want (false, nil)", won, err)
	}
	if err := oauth.SaveOAuthTokens(ctx, tokenless.ID, db.OAuthTokenRecord{}); err != nil {
		t.Fatalf("clear tokenless link failed: %v", err)
	}
	if got, err := oauth.GetByProvider(ctx, "google", "", "goog-tokenless"); err != nil {
		t.Fatalf("reload cleared link: %v", err)
	} else if got.TokenExpiresAt != nil || got.AccessTokenCiphertext != "" ||
		got.RefreshTokenCiphertext != "" || got.RefreshTokenFingerprint != "" || got.TokenScope != "" {
		t.Fatalf("cleared tokens = %+v", got)
	}

	// Missing accounts: the unconditional path reports not-found, CAS misses.
	if err := oauth.SaveOAuthTokens(ctx, uuid.New(), db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("missing-account SaveOAuthTokens = %v; want ErrRecordNotFound", err)
	}
	if won, err := oauth.SaveOAuthTokensCAS(ctx, uuid.New(), winner, db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); err != nil || won {
		t.Fatalf("missing-account CAS = (%v, %v); want (false, nil)", won, err)
	}

	// The first-grant write wins against a tokenless row.
	firstGrant := db.OAuthTokenRecord{
		AccessTokenCiphertext:   "first-access",
		RefreshTokenCiphertext:  "first-refresh",
		RefreshTokenFingerprint: strings.Repeat("d", 64),
		TokenScope:              "offline_access",
	}
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, tokenless.ID, firstGrant); err != nil || !won {
		t.Fatalf("IfUnset on a tokenless row = (%v, %v); want (true, nil)", won, err)
	}
	if got, err := oauth.GetByProvider(ctx, "google", "", "goog-tokenless"); err != nil {
		t.Fatalf("reload first grant: %v", err)
	} else if got.AccessTokenCiphertext != "first-access" || got.RefreshTokenFingerprint != strings.Repeat("d", 64) {
		t.Fatalf("first grant = %+v", got)
	}

	// A stored grant keeps its place, and a document that never carried the
	// fingerprint field counts as tokenless.
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, tokenless.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext: "late-access", RefreshTokenFingerprint: strings.Repeat("e", 64),
	}); err != nil || won {
		t.Fatalf("IfUnset over a stored grant = (%v, %v); want (false, nil)", won, err)
	}
	legacyID := uuid.New()
	if _, err := links.InsertOne(ctx, bson.M{
		"_id": legacyID.String(), "user_id": uuid.New().String(), "provider_id": "google",
		"provider_tenant_id": "", "provider_user_id": "goog-legacy-unset", "email": "legacy@example.com",
	}); err != nil {
		t.Fatalf("insert legacy link: %v", err)
	}
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, legacyID, firstGrant); err != nil || !won {
		t.Fatalf("IfUnset on a columnless row = (%v, %v); want (true, nil)", won, err)
	}

	// The access-only write leaves the refresh columns exactly as stored.
	accessExpiry := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	if err := oauth.SaveOAuthAccess(ctx, tokenless.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext: "access-only",
		TokenScope:            "read:user",
		TokenExpiresAt:        &accessExpiry,
	}); err != nil {
		t.Fatalf("SaveOAuthAccess failed: %v", err)
	}
	accessOnly, err := oauth.GetByProvider(ctx, "google", "", "goog-tokenless")
	if err != nil {
		t.Fatalf("reload access-only row: %v", err)
	}
	if accessOnly.AccessTokenCiphertext != "access-only" || accessOnly.TokenScope != "read:user" ||
		accessOnly.RefreshTokenCiphertext != "first-refresh" || accessOnly.RefreshTokenFingerprint != strings.Repeat("d", 64) {
		t.Fatalf("access-only tokens = %+v", accessOnly)
	}
	if accessOnly.TokenExpiresAt == nil || !accessOnly.TokenExpiresAt.Equal(accessExpiry) {
		t.Fatalf("access-only expiry = %v; want %v", accessOnly.TokenExpiresAt, accessExpiry)
	}
	if err := oauth.SaveOAuthAccess(ctx, uuid.New(), db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("missing-account SaveOAuthAccess = %v; want ErrRecordNotFound", err)
	}
	if won, err := oauth.SaveOAuthTokensIfUnset(ctx, uuid.New(), db.OAuthTokenRecord{AccessTokenCiphertext: "ghost"}); err != nil || won {
		t.Fatalf("missing-account IfUnset = (%v, %v); want (false, nil)", won, err)
	}
}

// TestTOTPGetSecretByUserIDExclusive_CrossInstanceFencing pins the contract
// that two store instances (the two-process shape) cannot both consume the
// same backup code from one snapshot: the fencing $inc inside
// GetSecretByUserIDExclusive makes one transaction win and the other lose
// (write conflict, then a retry that sees the code already consumed).
func TestTOTPGetSecretByUserIDExclusive_CrossInstanceFencing(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_excl_secret_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = database.Drop(dropCtx)
		cancel()
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = client.Disconnect(disconnectCtx)
		cancel()
	})
	ctx := context.Background()

	storeA, err := New(client, database, false)
	if err != nil {
		t.Fatalf("New A failed: %v", err)
	}

	// B runs on its own client so its command monitor sees only B's commands.
	bFencingStarted := make(chan struct{})
	var bFencingOnce sync.Once
	monitor := &event.CommandMonitor{
		Started: func(_ context.Context, evt *event.CommandStartedEvent) {
			if evt.CommandName != "findAndModify" || evt.DatabaseName != database.Name() {
				return
			}
			collection, err := evt.Command.LookupErr("findAndModify")
			if err != nil {
				return
			}
			name, ok := collection.StringValueOK()
			if !ok || name != "totp_secrets" {
				return
			}
			bFencingOnce.Do(func() { close(bFencingStarted) })
		},
	}
	clientB, err := mongo.Connect(options.Client().ApplyURI(uri).SetMonitor(monitor))
	if err != nil {
		t.Fatalf("mongo.Connect B failed: %v", err)
	}
	t.Cleanup(func() {
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = clientB.Disconnect(disconnectCtx)
	})
	storeB, err := New(clientB, clientB.Database(database.Name()), false)
	if err != nil {
		t.Fatalf("New B failed: %v", err)
	}

	userID := uuid.New()
	if err := storeA.TOTP().CreateSecret(ctx, &db.TOTPSecret{
		ID: uuid.New(), UserID: userID, EncryptedSecret: []byte("sealed"),
		BackupCodes: []byte(`["code-one","code-two"]`), Enabled: true,
	}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	disabledUser := uuid.New()
	if err := storeA.TOTP().CreateSecret(ctx, &db.TOTPSecret{
		ID: uuid.New(), UserID: disabledUser, EncryptedSecret: []byte("sealed"),
		BackupCodes: []byte(`["code-x"]`), Enabled: false,
	}); err != nil {
		t.Fatalf("CreateSecret disabled failed: %v", err)
	}

	// No-session path: in-process lock plus plain read, disabled stays hidden.
	if _, err := storeA.TOTP().GetSecretByUserIDExclusive(ctx, disabledUser); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("disabled secret exclusive = %v; want ErrNotFound", err)
	}
	if sec, err := storeA.TOTP().GetSecretByUserIDExclusive(ctx, userID); err != nil || sec.UserID != userID {
		t.Fatalf("no-session exclusive = (%v, %v); want secret", sec, err)
	}

	// Transactional path fences: the $inc lands on the secret document.
	if err := storeA.Transaction(ctx, func(txStore db.Store) error {
		sec, err := txStore.TOTP().GetSecretByUserIDExclusive(ctx, userID)
		if err != nil {
			return err
		}
		if sec.UserID != userID {
			return fmt.Errorf("secret user = %v; want %v", sec.UserID, userID)
		}
		return nil
	}); err != nil {
		t.Fatalf("transactional exclusive failed: %v", err)
	}
	var fenced struct {
		LockSeq int64 `bson:"_lock_seq"`
	}
	if err := database.Collection("totp_secrets").FindOne(ctx, bson.M{"user_id": userID.String()}).Decode(&fenced); err != nil {
		t.Fatalf("reload fenced secret: %v", err)
	}
	if fenced.LockSeq < 1 {
		t.Fatalf("_lock_seq = %d; want >= 1 after transactional exclusive read", fenced.LockSeq)
	}

	errTestAbort := errors.New("cross-instance fencing test aborted")
	waitGate := func(release, abort <-chan struct{}) error {
		select {
		case <-abort:
			return errTestAbort
		default:
		}
		select {
		case <-abort:
			return errTestAbort
		case <-release:
		}
		select {
		case <-abort:
			return errTestAbort
		default:
			return nil
		}
	}

	consume := func(store *MongoStore, started chan struct{}, release, abort <-chan struct{}) error {
		var once sync.Once
		return store.Transaction(ctx, func(txStore db.Store) error {
			sec, err := txStore.TOTP().GetSecretByUserIDExclusive(ctx, userID)
			if err != nil {
				return err
			}
			once.Do(func() { close(started) })
			if err := waitGate(release, abort); err != nil {
				return err
			}
			var current []string
			if err := json.Unmarshal(sec.BackupCodes, &current); err != nil {
				return err
			}
			updated := make([]string, 0, len(current))
			matched := false
			for _, code := range current {
				if code == "code-one" {
					matched = true
					continue
				}
				updated = append(updated, code)
			}
			if !matched {
				return autherr.ErrBackupCodeInvalid
			}
			ok, err := txStore.TOTP().UpdateBackupCodesCAS(ctx, userID, current, updated)
			if err != nil {
				return err
			}
			if !ok {
				return autherr.ErrBackupCodeInvalid
			}
			return nil
		})
	}

	aStarted, aRelease, aAbort := make(chan struct{}), make(chan struct{}), make(chan struct{})
	bStarted, bRelease, bAbort := make(chan struct{}), make(chan struct{}), make(chan struct{})
	close(bRelease) // B never waits on the test; only A is held open.
	var releaseAOnce, abortOnce sync.Once
	releaseA := func() { releaseAOnce.Do(func() { close(aRelease) }) }
	abort := func() {
		abortOnce.Do(func() {
			close(aAbort)
			close(bAbort)
		})
	}
	var workers sync.WaitGroup
	// Abort on every exit path (including t.Fatal) before cleanup drops the
	// database, so no worker stays parked holding an open transaction.
	defer func() {
		abort()
		done := make(chan struct{})
		go func() {
			workers.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}()
	errs := make(chan error, 2)
	workers.Add(1)
	go func() {
		defer workers.Done()
		errs <- consume(storeA, aStarted, aRelease, aAbort)
	}()
	select {
	case <-aStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("instance A never reached its exclusive read")
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		errs <- consume(storeB, bStarted, bRelease, bAbort)
	}()
	// Release A only once B's fencing findAndModify on totp_secrets has
	// started against A's still-open transaction and B's read has not
	// returned: that overlap is the cross-instance exclusion.
	select {
	case <-bFencingStarted:
		select {
		case <-bStarted:
			t.Fatal("instance B passed its exclusive read while A held the transaction open")
		default:
		}
	case <-bStarted:
		t.Fatal("instance B passed its exclusive read while A held the transaction open")
	case <-time.After(30 * time.Second):
		t.Fatal("instance B never attempted its fencing write")
	}
	releaseA()

	var successes, invalid int
	for range 2 {
		select {
		case err := <-errs:
			if err == nil {
				successes++
			} else if errors.Is(err, autherr.ErrBackupCodeInvalid) {
				invalid++
			} else {
				t.Fatalf("concurrent consume returned unexpected error: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("concurrent consume deadlocked")
		}
	}
	if successes != 1 || invalid != 1 {
		t.Fatalf("successes=%d invalid=%d; want exactly one winner and one loser", successes, invalid)
	}

	final, err := storeA.TOTP().GetSecretByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("reload secret: %v", err)
	}
	var remaining []string
	if err := json.Unmarshal(final.BackupCodes, &remaining); err != nil {
		t.Fatalf("decode final backup codes: %v", err)
	}
	if len(remaining) != 1 || remaining[0] != "code-two" {
		t.Fatalf("final backup codes = %v; want [code-two]", remaining)
	}
}

func TestUserStoreListPagination(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_user_list_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	store, err := New(client, database, false)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	users := store.Users()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const seeded = 105
	ids := make([]uuid.UUID, 0, seeded)
	for i := range seeded {
		u := &db.User{
			ID:        uuid.New(),
			Email:     fmt.Sprintf("page-%d@example.com", i),
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i) * time.Minute),
		}
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user %d: %v", i, err)
		}
		ids = append(ids, u.ID)
	}

	checkLimit := func(limit, want int) {
		t.Helper()
		got, err := users.List(ctx, limit, 0)
		if err != nil {
			t.Fatalf("list limit=%d: %v", limit, err)
		}
		if len(got) != want {
			t.Fatalf("limit=%d got %d rows, want %d", limit, len(got), want)
		}
	}
	checkLimit(0, db.DefaultPaginationLimit)
	checkLimit(-5, db.DefaultPaginationLimit)
	checkLimit(1, 1)
	checkLimit(db.MaxPaginationLimit, db.MaxPaginationLimit)
	checkLimit(db.MaxPaginationLimit+1, db.MaxPaginationLimit)
	checkLimit(1<<20, db.MaxPaginationLimit)

	gotDefault, err := users.List(ctx, 0, 0)
	if err != nil {
		t.Fatalf("list default: %v", err)
	}
	if !gotDefault[0].CreatedAt.After(gotDefault[1].CreatedAt) {
		t.Fatalf("expected descending created_at order")
	}

	negativeOffset, err := users.List(ctx, 10, -1)
	if err != nil {
		t.Fatalf("list negative offset: %v", err)
	}
	zeroOffset, err := users.List(ctx, 10, 0)
	if err != nil {
		t.Fatalf("list zero offset: %v", err)
	}
	if len(negativeOffset) != len(zeroOffset) {
		t.Fatalf("negative offset got %d rows, want %d", len(negativeOffset), len(zeroOffset))
	}
	for i := range zeroOffset {
		if negativeOffset[i].ID != zeroOffset[i].ID {
			t.Fatalf("negative offset row %d = %s, want %s", i, negativeOffset[i].ID, zeroOffset[i].ID)
		}
	}

	pastEnd, err := users.List(ctx, 10, seeded+50)
	if err != nil {
		t.Fatalf("list past end: %v", err)
	}
	if pastEnd == nil || len(pastEnd) != 0 {
		t.Fatalf("want empty non-nil page past end, got %v", pastEnd)
	}

	var union []uuid.UUID
	for offset := 0; offset < seeded; offset += 40 {
		page, err := users.List(ctx, 40, offset)
		if err != nil {
			t.Fatalf("list page offset %d: %v", offset, err)
		}
		for _, u := range page {
			union = append(union, u.ID)
		}
	}
	if len(union) != seeded {
		t.Fatalf("page union got %d rows, want %d", len(union), seeded)
	}
	for i := range union {
		if want := ids[seeded-1-i]; union[i] != want {
			t.Fatalf("page union row %d = %s, want %s", i, union[i], want)
		}
	}

	// Same-instant rows tie-break by id descending.
	tieTime := base.Add(1000 * time.Minute)
	low := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	high := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	for _, id := range []uuid.UUID{low, high} {
		u := &db.User{ID: id, Email: id.String() + "@example.com", CreatedAt: tieTime, UpdatedAt: tieTime}
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create tie user %s: %v", id, err)
		}
	}
	tied, err := users.List(ctx, 2, 0)
	if err != nil {
		t.Fatalf("list tie-break: %v", err)
	}
	if len(tied) != 2 || tied[0].ID != high || tied[1].ID != low {
		t.Fatalf("want id-descending tie-break, got %v", tied)
	}

	emptyDB := client.Database(fmt.Sprintf("goauth_test_user_list_empty_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() { _ = emptyDB.Drop(context.Background()) })
	emptyStore, err := New(client, emptyDB, false)
	if err != nil {
		t.Fatalf("New empty store failed: %v", err)
	}
	empty, err := emptyStore.Users().List(ctx, 10, 0)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty store list = %v, %v; want empty non-nil", empty, err)
	}
}

func TestAuditLogStoreCreateAndList(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_audit_log_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	store, err := New(client, database, false)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	u1, u2 := uuid.New(), uuid.New()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	presetID := uuid.New()
	entries := []*db.AuditLog{
		{ID: presetID, UserID: u1, EventType: "login_success", IPAddress: "127.0.0.1", UserAgent: "agent-a", Metadata: `{"k":1}`, CreatedAt: base},
		{UserID: u1, EventType: "email_updated", IPAddress: "", UserAgent: "", Metadata: "", CreatedAt: base.Add(time.Minute)},
		{UserID: u2, EventType: "login_success", IPAddress: "10.0.0.1", UserAgent: "agent-b", Metadata: "other", CreatedAt: base.Add(2 * time.Minute)},
	}
	for _, e := range entries {
		if err := store.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create audit log: %v", err)
		}
	}
	if entries[0].ID != presetID || entries[0].CreatedAt != base {
		t.Fatalf("preset id/created_at changed: %+v", entries[0])
	}
	if entries[1].ID == uuid.Nil {
		t.Fatal("zero id not auto-filled on caller entry")
	}
	autoFilled := &db.AuditLog{UserID: u2, EventType: "password_changed"}
	if err := store.AuditLogs().Create(ctx, autoFilled); err != nil {
		t.Fatalf("create auto-fill entry: %v", err)
	}
	if autoFilled.ID == uuid.Nil || autoFilled.CreatedAt.IsZero() {
		t.Fatalf("caller entry not auto-filled: %+v", autoFilled)
	}

	uTie := uuid.New()
	tieLow := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	tieHigh := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	tieTime := base.Add(3 * time.Minute)
	for _, id := range []uuid.UUID{tieLow, tieHigh} {
		e := &db.AuditLog{ID: id, UserID: uTie, EventType: "login_success", IPAddress: "192.0.2.1", UserAgent: "agent-tie", Metadata: "tie", CreatedAt: tieTime}
		if err := store.AuditLogs().Create(ctx, e); err != nil {
			t.Fatalf("create tie-break entry: %v", err)
		}
	}

	byUser, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil {
		t.Fatalf("list by user: %v", err)
	}
	if len(byUser) != 2 || byUser[0].EventType != "email_updated" || byUser[1].ID != presetID {
		t.Fatalf("list by user = %+v", byUser)
	}
	if byUser[1].UserID != u1 || byUser[1].EventType != "login_success" || !byUser[1].CreatedAt.Equal(base) || byUser[1].IPAddress != "127.0.0.1" || byUser[1].UserAgent != "agent-a" || byUser[1].Metadata != `{"k":1}` {
		t.Fatalf("round-trip mismatch: %+v", byUser[1])
	}
	if byUser[0].ID != entries[1].ID || byUser[0].UserID != u1 || byUser[0].EventType != "email_updated" || !byUser[0].CreatedAt.Equal(base.Add(time.Minute)) || byUser[0].IPAddress != "" || byUser[0].UserAgent != "" || byUser[0].Metadata != "" {
		t.Fatalf("empty fields did not round-trip: %+v", byUser[0])
	}

	byU2, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u2})
	if err != nil {
		t.Fatalf("list by second user: %v", err)
	}
	if len(byU2) != 2 {
		t.Fatalf("list by second user = %+v; want 2 rows", byU2)
	}
	// Newest first: the auto-filled entry (now), then entries[2] (base+2m).
	// BSON stores millisecond precision, so compare the auto-filled instant
	// truncated to milliseconds.
	if byU2[0].ID != autoFilled.ID || byU2[0].UserID != u2 || byU2[0].EventType != "password_changed" || !byU2[0].CreatedAt.Equal(autoFilled.CreatedAt.Truncate(time.Millisecond)) || byU2[0].IPAddress != "" || byU2[0].UserAgent != "" || byU2[0].Metadata != "" {
		t.Fatalf("auto-filled row round-trip mismatch: %+v", byU2[0])
	}
	if byU2[1].ID != entries[2].ID || byU2[1].UserID != u2 || byU2[1].EventType != "login_success" || !byU2[1].CreatedAt.Equal(base.Add(2*time.Minute)) || byU2[1].IPAddress != "10.0.0.1" || byU2[1].UserAgent != "agent-b" || byU2[1].Metadata != "other" {
		t.Fatalf("second user row round-trip mismatch: %+v", byU2[1])
	}

	tied, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: uTie})
	if err != nil {
		t.Fatalf("list tie-break user: %v", err)
	}
	if len(tied) != 2 || tied[0].ID != tieHigh || tied[1].ID != tieLow {
		t.Fatalf("equal-timestamp list = %+v; want id-descending tie-break", tied)
	}
	for _, row := range tied {
		if row.UserID != uTie || row.EventType != "login_success" || !row.CreatedAt.Equal(tieTime) || row.IPAddress != "192.0.2.1" || row.UserAgent != "agent-tie" || row.Metadata != "tie" {
			t.Fatalf("tie-break row round-trip mismatch: %+v", row)
		}
	}

	combined, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, EventType: "login_success"})
	if err != nil || len(combined) != 1 || combined[0].ID != presetID {
		t.Fatalf("combined filter = %+v, %v", combined, err)
	}
	window, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Limit: 1, Offset: 1})
	if err != nil || len(window) != 1 || window[0].ID != presetID {
		t.Fatalf("offset window = %+v, %v", window, err)
	}
	pastEnd, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1, Offset: 100})
	if err != nil || pastEnd == nil || len(pastEnd) != 0 {
		t.Fatalf("offset past end = %v, %v", pastEnd, err)
	}

	if rows, err := store.AuditLogs().List(ctx, db.AuditLogFilter{EventType: "login_success"}); err == nil || rows != nil {
		t.Fatalf("nil-user list = %v, %v; want error and no rows", rows, err)
	} else {
		var ae *autherr.Error
		if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
			t.Fatalf("nil-user list want validation error, got %v", err)
		}
	}
	if err := store.AuditLogs().Create(ctx, nil); err == nil {
		t.Fatal("nil entry create want error")
	} else {
		var ae *autherr.Error
		if !errors.As(err, &ae) || ae.Code() != autherr.CodeValidationError {
			t.Fatalf("nil entry create want validation error, got %v", err)
		}
	}
	dup := &db.AuditLog{ID: presetID, UserID: u1, EventType: "login_success"}
	if err := store.AuditLogs().Create(ctx, dup); err == nil {
		t.Fatal("duplicate id create want error")
	}
	afterDup, err := store.AuditLogs().List(ctx, db.AuditLogFilter{UserID: u1})
	if err != nil || len(afterDup) != 2 {
		t.Fatalf("after duplicate = %d rows, %v; want 2", len(afterDup), err)
	}
}

func TestEnsureIndexes_AuditLogIndexes(t *testing.T) {
	uri := requireMongoURI(t)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo.Connect failed: %v", err)
	}
	database := client.Database(fmt.Sprintf("goauth_test_audit_idx_%s", strings.ReplaceAll(uuid.New().String(), "-", "")))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	ctx := context.Background()
	if err := EnsureIndexes(ctx, database); err != nil {
		t.Fatalf("EnsureIndexes failed: %v", err)
	}
	cursor, err := database.Collection("audit_logs").Indexes().List(ctx)
	if err != nil {
		t.Fatalf("list audit indexes: %v", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	found := map[string]bson.D{}
	for cursor.Next(ctx) {
		var idx struct {
			Name string `bson:"name"`
			Key  bson.D `bson:"key"`
		}
		if err := cursor.Decode(&idx); err != nil {
			t.Fatalf("decode index: %v", err)
		}
		found[idx.Name] = idx.Key
	}
	if err := cursor.Err(); err != nil {
		t.Fatalf("index cursor: %v", err)
	}
	// Index directions arrive from the server as a numeric BSON type that
	// varies by driver version; compare by value, not dynamic type.
	directionIs := func(v any, want int) bool {
		switch n := v.(type) {
		case int:
			return n == want
		case int32:
			return n == int32(want)
		case int64:
			return n == int64(want)
		case float64:
			return n == float64(want)
		default:
			return false
		}
	}
	comp, ok := found["idx_audit_logs_user_created"]
	if !ok {
		t.Fatalf("missing idx_audit_logs_user_created; have %v", found)
	}
	if len(comp) != 2 || comp[0].Key != "user_id" || !directionIs(comp[0].Value, 1) || comp[1].Key != "created_at" || !directionIs(comp[1].Value, -1) {
		t.Fatalf("composite index keys = %v; want user_id: 1, created_at: -1", comp)
	}
	eventIdx, ok := found["idx_audit_logs_event_type"]
	if !ok {
		t.Fatalf("missing idx_audit_logs_event_type; have %v", found)
	}
	if len(eventIdx) != 1 || eventIdx[0].Key != "event_type" || !directionIs(eventIdx[0].Value, 1) {
		t.Fatalf("event index keys = %v; want event_type: 1", eventIdx)
	}
}
