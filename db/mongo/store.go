package mongostore

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
)

// MongoStore represents a MongoDB-backed implementation of the db capability bundles.
type MongoStore struct {
	client                *mongo.Client
	database              *mongo.Database
	allowNonTransactional bool
	session               *mongo.Session
	userLocks             *userLockMap
	heldLocks             map[uuid.UUID]struct{}

	users              *userStore
	sessions           *sessionStore
	verificationTokens *verificationTokenStore
	passwordReset      *passwordResetTokenStore
	oauthAccounts      *oauthAccountStore
	totp               *totpStore
	claimedEmails      *claimedEmailStore
	auditLogs          *auditLogStore
	webauthn           *webauthnStore
	magicLinkTokens    *magicLinkTokenStore
}

var (
	_ db.Store                   = (*MongoStore)(nil)
	_ db.CoreStore               = (*MongoStore)(nil)
	_ db.OAuthStore              = (*MongoStore)(nil)
	_ db.TwoFactorStore          = (*MongoStore)(nil)
	_ db.AccountStore            = (*MongoStore)(nil)
	_ db.MagicLinkBackingStore   = (*MongoStore)(nil)
	_ db.PasskeyStore            = (*MongoStore)(nil)
	_ db.AuditStore              = (*MongoStore)(nil)
	_ db.UserStore               = (*userStore)(nil)
	_ db.SessionStore            = (*sessionStore)(nil)
	_ db.VerificationTokenStore  = (*verificationTokenStore)(nil)
	_ db.PasswordResetTokenStore = (*passwordResetTokenStore)(nil)
	_ db.MagicLinkTokenStore     = (*magicLinkTokenStore)(nil)
	_ db.OAuthAccountStore       = (*oauthAccountStore)(nil)
	_ db.OAuthLinkStore          = (*oauthAccountStore)(nil)
	_ db.OAuthTokenGrantStore    = (*oauthAccountStore)(nil)
	_ db.TOTPStore               = (*totpStore)(nil)
	_ db.TOTPSecretStore         = (*totpStore)(nil)
	_ db.TOTPBackupCodeStore     = (*totpStore)(nil)
	_ db.TOTPRewrapStore         = (*totpStore)(nil)
	_ db.TOTPReplayStore         = (*totpStore)(nil)
	_ db.TOTPChallengeStore      = (*totpStore)(nil)
	_ db.ClaimedEmailStore       = (*claimedEmailStore)(nil)
)

// New creates a new MongoStore instance wrapping a MongoDB client and database.
func New(client *mongo.Client, database *mongo.Database, allowNonTransactional bool) (*MongoStore, error) {
	if client == nil {
		return nil, autherr.New(autherr.CodeInvalidConfig, "mongo client cannot be nil", autherr.ErrInvalidConfig)
	}
	if database == nil {
		return nil, autherr.New(autherr.CodeInvalidConfig, "mongo database cannot be nil", autherr.ErrInvalidConfig)
	}
	if allowNonTransactional {
		return nil, autherr.New(
			autherr.CodeInvalidConfig,
			"AllowNonTransactionalMongo is not permitted: multi-step transaction atomicity and per-user read-modify-write isolation (session minting, credential version bumps, password reset, email claim) are NOT enforced",
			autherr.ErrInvalidConfig,
		)
	}
	store := &MongoStore{
		client:                client,
		database:              database,
		allowNonTransactional: allowNonTransactional,
		userLocks:             newUserLockMap(),
	}
	store.users = &userStore{store: store}
	store.sessions = &sessionStore{store: store}
	store.verificationTokens = &verificationTokenStore{store: store}
	store.passwordReset = &passwordResetTokenStore{store: store}
	store.magicLinkTokens = &magicLinkTokenStore{store: store}
	store.oauthAccounts = &oauthAccountStore{store: store}
	store.totp = &totpStore{store: store}
	store.claimedEmails = &claimedEmailStore{store: store}
	store.auditLogs = &auditLogStore{store: store}
	store.webauthn = &webauthnStore{store: store}
	return store, nil
}

func (s *MongoStore) withSession(sess *mongo.Session) *MongoStore {
	store := &MongoStore{
		client:                s.client,
		database:              s.database,
		allowNonTransactional: s.allowNonTransactional,
		session:               sess,
		userLocks:             s.userLocks,
		heldLocks:             make(map[uuid.UUID]struct{}),
	}
	store.users = &userStore{store: store}
	store.sessions = &sessionStore{store: store}
	store.verificationTokens = &verificationTokenStore{store: store}
	store.passwordReset = &passwordResetTokenStore{store: store}
	store.magicLinkTokens = &magicLinkTokenStore{store: store}
	store.oauthAccounts = &oauthAccountStore{store: store}
	store.totp = &totpStore{store: store}
	store.claimedEmails = &claimedEmailStore{store: store}
	store.auditLogs = &auditLogStore{store: store}
	store.webauthn = &webauthnStore{store: store}
	return store
}

type userLockEntry struct {
	ch   chan struct{}
	refs int
}

type userLockMap struct {
	mu    sync.Mutex
	locks map[uuid.UUID]*userLockEntry
}

func newUserLockMap() *userLockMap {
	return &userLockMap{locks: make(map[uuid.UUID]*userLockEntry)}
}

func (m *userLockMap) acquire(ctx context.Context, id uuid.UUID) error {
	m.mu.Lock()
	entry, ok := m.locks[id]
	if !ok {
		entry = &userLockEntry{ch: make(chan struct{}, 1)}
		m.locks[id] = entry
	}
	entry.refs++
	m.mu.Unlock()

	select {
	case entry.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		m.releaseRef(id, entry)
		return ctx.Err()
	}
}

func (m *userLockMap) release(id uuid.UUID) {
	m.mu.Lock()
	if entry, ok := m.locks[id]; ok {
		<-entry.ch
		entry.refs--
		if entry.refs == 0 {
			delete(m.locks, id)
		}
	}
	m.mu.Unlock()
}

func (m *userLockMap) releaseRef(id uuid.UUID, entry *userLockEntry) {
	m.mu.Lock()
	if cur, ok := m.locks[id]; ok && cur == entry {
		entry.refs--
		if entry.refs == 0 {
			delete(m.locks, id)
		}
	}
	m.mu.Unlock()
}

func (s *MongoStore) lockUser(ctx context.Context, id uuid.UUID) (func(), error) {
	if s.userLocks == nil {
		return nil, nil
	}
	if s.heldLocks != nil {
		if _, ok := s.heldLocks[id]; ok {
			return nil, nil
		}
		if err := s.userLocks.acquire(ctx, id); err != nil {
			return nil, err
		}
		s.heldLocks[id] = struct{}{}
		return nil, nil
	}
	if err := s.userLocks.acquire(ctx, id); err != nil {
		return nil, err
	}
	return func() { s.userLocks.release(id) }, nil
}

func (s *MongoStore) releaseLocks() {
	if s.userLocks == nil || len(s.heldLocks) == 0 {
		return
	}
	for id := range s.heldLocks {
		s.userLocks.release(id)
		delete(s.heldLocks, id)
	}
}

func (s *MongoStore) resolveCtx(ctx context.Context) context.Context {
	if s.session != nil {
		return mongo.NewSessionContext(ctx, s.session)
	}
	return ctx
}

// Users returns the user store.
func (s *MongoStore) Users() db.UserStore { return s.users }

// Sessions returns the session store.
func (s *MongoStore) Sessions() db.SessionStore { return s.sessions }

// VerificationTokens returns the verification token store.
func (s *MongoStore) VerificationTokens() db.VerificationTokenStore { return s.verificationTokens }

// PasswordResetTokens returns the password reset token store.
func (s *MongoStore) PasswordResetTokens() db.PasswordResetTokenStore { return s.passwordReset }

// MagicLinkTokens returns the magic link token store.
func (s *MongoStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.magicLinkTokens }

// OAuthAccounts returns the OAuth account store.
func (s *MongoStore) OAuthAccounts() db.OAuthAccountStore { return s.oauthAccounts }

// TOTP returns the TOTP store.
func (s *MongoStore) TOTP() db.TOTPStore { return s.totp }

// ClaimedEmails returns the claimed email store.
func (s *MongoStore) ClaimedEmails() db.ClaimedEmailStore { return s.claimedEmails }

// AuditLogs returns the audit log store.
func (s *MongoStore) AuditLogs() db.AuditLogStore { return s.auditLogs }

// WebAuthn returns the WebAuthn store.
func (s *MongoStore) WebAuthn() db.WebAuthnStore { return s.webauthn }

// Client returns the underlying MongoDB client.
func (s *MongoStore) Client() *mongo.Client { return s.client }

// Database returns the underlying MongoDB database.
func (s *MongoStore) Database() *mongo.Database { return s.database }

// Ping verifies connectivity to the MongoDB primary.
func (s *MongoStore) Ping(ctx context.Context) error {
	if s.client == nil {
		return autherr.ErrDatabaseUnsupported
	}
	return s.client.Ping(ctx, readpref.Primary())
}

// Close disconnects the underlying MongoDB client.
func (s *MongoStore) Close() error {
	if s.client == nil {
		return nil
	}
	return s.client.Disconnect(context.Background())
}

// Transaction executes fn within a MongoDB session transaction, or falls back to
// non-transactional execution when configured.
func (s *MongoStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	if s.client == nil {
		return autherr.ErrTransactionUnsupported
	}
	if s.session != nil {
		return fn(s)
	}
	sess, err := s.client.StartSession()
	if err != nil {
		if s.allowNonTransactional {
			slog.Warn("MongoDB StartSession failed; executing non-transactional fallback", "err", err)
			return fn(s)
		}
		return autherr.Wrap(err, autherr.CodeTransactionUnsupported, "transactions are not supported")
	}
	defer sess.EndSession(ctx)

	txStore := s.withSession(sess)
	defer txStore.releaseLocks()

	_, err = sess.WithTransaction(ctx, func(sessCtx context.Context) (any, error) {
		return nil, fn(txStore)
	})
	if err != nil {
		if isStandaloneTransactionError(err) {
			return autherr.Wrap(err, autherr.CodeTransactionUnsupported, "transactions are not supported")
		}
		return NormalizeMongoError(err)
	}
	return nil
}

func isStandaloneTransactionError(err error) bool {
	if err == nil {
		return false
	}
	var srvErr mongo.ServerError
	if errors.As(err, &srvErr) {
		if srvErr.HasErrorCode(115) || srvErr.HasErrorCode(20) {
			return true
		}
	}
	var cmdErr mongo.CommandError
	if errors.As(err, &cmdErr) {
		if cmdErr.Code == 115 || cmdErr.Code == 20 || cmdErr.Name == "CommandNotSupportedOnStandalone" {
			return true
		}
	}
	var cmdErrPtr *mongo.CommandError
	if errors.As(err, &cmdErrPtr) && cmdErrPtr != nil {
		if cmdErrPtr.Code == 115 || cmdErrPtr.Code == 20 || cmdErrPtr.Name == "CommandNotSupportedOnStandalone" {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "transaction numbers are only allowed on a replica set") ||
		strings.Contains(msg, "commandnotsupportedonstandalone") ||
		strings.Contains(msg, "error code 115") ||
		strings.Contains(msg, "error code 20") ||
		strings.Contains(msg, "standalone instance does not support transactions")
}

// Connect establishes a connection to MongoDB, validates connectivity via ping,
// refuses oauth_accounts documents without a string tenant (once per schema
// version), and idempotently provisions native indexes and the
// oauth_accounts.verified data backfill.
func Connect(cfg config.Config) (*MongoStore, error) {
	opts := options.Client().ApplyURI(cfg.DatabaseURL)

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 100
	}
	opts.SetMaxPoolSize(uint64(maxOpen))

	if cfg.MaxIdleConns > 0 {
		opts.SetMinPoolSize(uint64(cfg.MaxIdleConns))
	}
	if cfg.MongoDB.MaxConnIdleTime > 0 {
		opts.SetMaxConnIdleTime(cfg.MongoDB.MaxConnIdleTime)
	}
	connectTimeout := cfg.MongoDB.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}

	if cfg.MongoDB.ConnectTimeout > 0 {
		opts.SetConnectTimeout(cfg.MongoDB.ConnectTimeout)
	}
	if cfg.MongoDB.ServerSelectionTimeout > 0 {
		opts.SetServerSelectionTimeout(cfg.MongoDB.ServerSelectionTimeout)
	}

	opts.SetReadPreference(readpref.Primary())
	opts.SetWriteConcern(writeconcern.Majority())
	opts.SetTimeout(connectTimeout)

	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to connect to mongodb")
	}

	pingCtx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if err := client.Ping(pingCtx, readpref.Primary()); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to ping mongodb")
	}

	dbName := cfg.MongoDB.Database
	database := client.Database(dbName)

	initOp := func(fn func(context.Context, *mongo.Database) error, opName string) error {
		ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
		defer cancel()
		if err := fn(ctx, database); err != nil {
			_ = client.Disconnect(context.Background())
			return autherr.Wrap(err, autherr.CodeDatabaseError, opName)
		}
		return nil
	}

	if err := initOp(VerifyOAuthAccountTenantScope, "failed to verify oauth account tenant scope"); err != nil {
		return nil, err
	}
	if err := initOp(EnsureIndexes, "failed to provision mongodb indexes"); err != nil {
		return nil, err
	}
	if err := initOp(BackfillOAuthAccountVerified, "failed to backfill oauth account verification"); err != nil {
		return nil, err
	}
	if err := initOp(BackfillMicrosoftOIDLinks, "failed to backfill microsoft oid links"); err != nil {
		return nil, err
	}

	store, err := New(client, database, false)
	if err != nil {
		_ = client.Disconnect(context.Background())
		return nil, err
	}
	return store, nil
}

// ==========================================
// UserStore implementation
// ==========================================

type userStore struct {
	store *MongoStore
}

func (s *userStore) collection() *mongo.Collection {
	return s.store.database.Collection("users")
}

func (s *userStore) Create(ctx context.Context, user *db.User) error {
	doc := userDocFromDomain(user)
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *userStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	var doc UserDoc
	err := s.collection().FindOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *userStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	unlock, err := s.store.lockUser(ctx, id)
	if err != nil {
		return nil, err
	}
	if unlock != nil {
		defer unlock()
	}
	if s.store.session != nil {
		var doc UserDoc
		err := s.collection().FindOneAndUpdate(
			s.store.resolveCtx(ctx),
			bson.M{"_id": id.String()},
			bson.M{"$inc": bson.M{"_lock_seq": 1}},
			options.FindOneAndUpdate().SetReturnDocument(options.After),
		).Decode(&doc)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, autherr.ErrNotFound
			}
			return nil, err
		}
		return doc.toDomain(), nil
	}
	return s.GetByID(ctx, id)
}

func (s *userStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" {
		return nil, autherr.ErrNotFound
	}
	filter := bson.D{{Key: "email", Value: trimmed}}
	findOpts := options.FindOne().SetCollation(&options.Collation{
		Locale:   "en",
		Strength: 2,
	})
	var doc UserDoc
	// codeql[go/sql-injection] Safe: trimmed is a strictly-typed Go string serialized as a BSON string literal.
	err := s.collection().FindOne(s.store.resolveCtx(ctx), filter, findOpts).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *userStore) Update(ctx context.Context, user *db.User) error {
	if user == nil {
		return errors.New("mongostore: user is nil")
	}
	update := bson.M{
		"$set": bson.M{
			"email":              user.Email,
			"password_hash":      user.PasswordHash,
			"credential_version": user.CredentialVersion,
			"email_verified":     user.EmailVerified,
			"updated_at":         user.UpdatedAt,
		},
	}
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), bson.M{"_id": user.ID.String()}, update)
	if err != nil {
		return NormalizeMongoError(err)
	}
	if res.MatchedCount == 0 {
		return autherr.New(autherr.CodeUserNotFound, "user not found", autherr.ErrNotFound)
	}
	return nil
}

func (s *userStore) UpdatePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	update := bson.M{
		"$set": bson.M{
			"password_hash": passwordHash,
			"updated_at":    time.Now().UTC(),
		},
	}
	_, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()}, update)
	return err
}

func incrementCredentialVersionFilter(userID uuid.UUID) bson.M {
	return bson.M{
		"_id": userID.String(),
		"$or": bson.A{
			bson.M{"credential_version": bson.M{"$gte": 0, "$lt": math.MaxInt32}},
			bson.M{"credential_version": bson.M{"$exists": false}},
		},
	}
}

func (s *userStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	cCtx := s.store.resolveCtx(ctx)
	filter := incrementCredentialVersionFilter(userID)
	update := bson.M{
		"$inc": bson.M{"credential_version": 1},
		"$set": bson.M{"updated_at": time.Now().UTC()},
	}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var updated UserDoc
	err := s.collection().FindOneAndUpdate(cCtx, filter, update, opts).Decode(&updated)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			count, countErr := s.collection().CountDocuments(cCtx, bson.M{"_id": userID.String()}, options.Count().SetLimit(1))
			if countErr != nil {
				return 0, countErr
			}
			if count == 0 {
				return 0, nil
			}
			return 0, autherr.New(autherr.CodeDatabaseError, "credential version out of range", nil)
		}
		return 0, err
	}
	if updated.CredentialVersion > math.MaxInt32 {
		return 0, autherr.New(autherr.CodeDatabaseError, "credential version out of range", nil)
	}
	return updated.CredentialVersion, nil
}

func (s *userStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	update := bson.M{
		"$set": bson.M{
			"email_verified": verified,
			"updated_at":     time.Now().UTC(),
		},
	}
	_, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()}, update)
	return err
}

func (s *userStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	limit = db.ClampPaginationLimit(limit)
	if offset < 0 {
		offset = 0
	}
	opts := options.Find().
		SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).
		SetLimit(int64(limit)).
		SetSkip(int64(offset))
	cursor, err := s.collection().Find(s.store.resolveCtx(ctx), bson.D{}, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cursor.Close(s.store.resolveCtx(ctx)) }()

	var docs []UserDoc
	if err := cursor.All(s.store.resolveCtx(ctx), &docs); err != nil {
		return nil, err
	}
	out := make([]*db.User, len(docs))
	for i := range docs {
		out[i] = docs[i].toDomain()
	}
	return out, nil
}

func (s *userStore) Delete(ctx context.Context, id uuid.UUID) error {
	uidStr := id.String()
	return s.store.Transaction(ctx, func(txStore db.Store) error {
		mTx, ok := txStore.(*MongoStore)
		if !ok {
			mTx = s.store
		}
		cCtx := mTx.resolveCtx(ctx)
		childCollections := []string{
			"sessions",
			"verification_tokens",
			"password_reset_tokens",
			"oauth_accounts",
			"totp_secrets",
			"totp_used_codes",
			"two_factor_tokens",
		}
		for _, col := range childCollections {
			if _, err := mTx.database.Collection(col).DeleteMany(cCtx, bson.M{"user_id": uidStr}); err != nil {
				return err
			}
		}
		// The claim collection names its owner column owner_user_id, so it is not
		// covered by the user_id sweep above: these rows are what release an
		// address for re-registration after the account is gone.
		if _, err := mTx.database.Collection("claimed_emails").DeleteMany(cCtx, bson.M{"owner_user_id": uidStr}); err != nil {
			return err
		}
		_, err := mTx.database.Collection("users").DeleteOne(cCtx, bson.M{"_id": uidStr})
		return err
	})
}

// ==========================================
// SessionStore implementation
// ==========================================

type sessionStore struct {
	store *MongoStore
}

func (s *sessionStore) collection() *mongo.Collection {
	return s.store.database.Collection("sessions")
}

func (s *sessionStore) Create(ctx context.Context, session *db.Session) error {
	doc := sessionDocFromDomain(session)
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *sessionStore) GetByID(ctx context.Context, id uuid.UUID) (*db.Session, error) {
	var doc SessionDoc
	err := s.collection().FindOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *sessionStore) GetByIDHash(ctx context.Context, idHash string) (*db.Session, error) {
	var doc SessionDoc
	// codeql[go/sql-injection] Safe: idHash is a strictly-typed Go string serialized as a BSON string literal.
	err := s.collection().FindOne(s.store.resolveCtx(ctx), bson.M{"id_hash": idHash}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *sessionStore) ListByUserID(ctx context.Context, userID uuid.UUID) ([]*db.Session, error) {
	opts := options.Find().SetSort(bson.D{{Key: "last_active_at", Value: -1}}).SetLimit(50)
	cursor, err := s.collection().Find(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()}, opts)
	if err != nil {
		return []*db.Session{}, err
	}
	defer func() { _ = cursor.Close(s.store.resolveCtx(ctx)) }()

	var docs []SessionDoc
	if err := cursor.All(s.store.resolveCtx(ctx), &docs); err != nil {
		return []*db.Session{}, err
	}
	sessions := make([]*db.Session, 0, len(docs))
	for i := range docs {
		sessions = append(sessions, docs[i].toDomain())
	}
	return sessions, nil
}

func (s *sessionStore) UpdateLastActive(ctx context.Context, id uuid.UUID, lastActive time.Time) error {
	filter := bson.M{
		"_id":            id.String(),
		"last_active_at": bson.M{"$lt": lastActive.UTC()},
	}
	update := bson.M{
		"$set": bson.M{"last_active_at": lastActive.UTC()},
	}
	_, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), filter, update)
	return err
}

func (s *sessionStore) Delete(ctx context.Context, id uuid.UUID) (int64, error) {
	res, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteByIDHash(ctx context.Context, idHash string) (int64, error) {
	// codeql[go/sql-injection] Safe: idHash is a strictly-typed Go string serialized as a BSON string literal.
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"id_hash": idHash})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteIfStale(ctx context.Context, id uuid.UUID, lastActive time.Time) (int64, error) {
	filter := bson.M{
		"_id":            id.String(),
		"last_active_at": bson.M{"$lte": lastActive.UTC()},
	}
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteIfStaleByIDHash(ctx context.Context, idHash string, lastActive time.Time) (int64, error) {
	filter := bson.M{
		"id_hash":        idHash,
		"last_active_at": bson.M{"$lte": lastActive.UTC()},
	}
	// codeql[go/sql-injection] Safe: idHash is a strictly-typed Go string serialized as a BSON string literal.
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteExpired(ctx context.Context, now time.Time, idleCutoff time.Time) (int64, error) {
	filter := bson.M{
		"$or": []bson.M{
			{"absolute_expires_at": bson.M{"$lte": now.UTC()}},
			{"last_active_at": bson.M{"$lte": idleCutoff.UTC()}},
		},
	}
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *sessionStore) DeleteExpiredByUserID(ctx context.Context, userID uuid.UUID, now time.Time, idleCutoff time.Time) (int64, error) {
	filter := bson.M{
		"user_id": userID.String(),
		"$or": []bson.M{
			{"absolute_expires_at": bson.M{"$lte": now.UTC()}},
			{"last_active_at": bson.M{"$lte": idleCutoff.UTC()}},
		},
	}
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

// ==========================================
// VerificationTokenStore implementation
// ==========================================

type verificationTokenStore struct {
	store *MongoStore
}

func (s *verificationTokenStore) collection() *mongo.Collection {
	return s.store.database.Collection("verification_tokens")
}

func (s *verificationTokenStore) Create(ctx context.Context, token *db.VerificationToken) error {
	doc := verificationTokenDocFromDomain(token)
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *verificationTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.VerificationToken, error) {
	var doc VerificationTokenDoc
	// codeql[go/sql-injection] Safe: tokenHash is a strictly-typed byte slice serialized as a BSON binary literal.
	err := s.collection().FindOne(s.store.resolveCtx(ctx), bson.M{"_id": tokenHash}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *verificationTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	res, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": tokenHash})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *verificationTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *verificationTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"expires_at": bson.M{"$lte": now.UTC()}})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

// ==========================================
// PasswordResetTokenStore implementation
// ==========================================

type passwordResetTokenStore struct {
	store *MongoStore
}

func (s *passwordResetTokenStore) collection() *mongo.Collection {
	return s.store.database.Collection("password_reset_tokens")
}

func (s *passwordResetTokenStore) Create(ctx context.Context, token *db.PasswordResetToken) error {
	doc := passwordResetTokenDocFromDomain(token)
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *passwordResetTokenStore) GetByTokenHash(ctx context.Context, tokenHash []byte) (*db.PasswordResetToken, error) {
	var doc PasswordResetTokenDoc
	// codeql[go/sql-injection] Safe: tokenHash is a strictly-typed byte slice serialized as a BSON binary literal.
	err := s.collection().FindOne(s.store.resolveCtx(ctx), bson.M{"_id": tokenHash}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *passwordResetTokenStore) Delete(ctx context.Context, tokenHash []byte) (int64, error) {
	res, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": tokenHash})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *passwordResetTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *passwordResetTokenStore) ConsumeToken(ctx context.Context, tokenHash []byte, now time.Time) (bool, error) {
	filter := bson.M{
		"_id":        tokenHash,
		"expires_at": bson.M{"$gt": now.UTC()},
	}
	// codeql[go/sql-injection] Safe: tokenHash is a strictly-typed byte slice serialized as a BSON binary literal.
	res, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return false, err
	}
	return res.DeletedCount > 0, nil
}

func (s *passwordResetTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"expires_at": bson.M{"$lte": now.UTC()}})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

// MagicLinkTokenStore implementation

type magicLinkTokenStore struct {
	store *MongoStore
}

func (s *magicLinkTokenStore) collection() *mongo.Collection {
	return s.store.database.Collection("magic_link_tokens")
}

func (s *magicLinkTokenStore) Create(ctx context.Context, token *db.MagicLinkToken) error {
	if token == nil || len(token.TokenHash) == 0 {
		return errors.New("magic link token hash must not be empty")
	}
	doc := magicLinkTokenDocFromDomain(token)
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	if mongo.IsDuplicateKeyError(err) {
		return autherr.ErrDuplicateKey
	}
	return err
}

func (s *magicLinkTokenStore) ConsumeByHash(ctx context.Context, tokenHash []byte, now time.Time) (*db.MagicLinkToken, error) {
	if len(tokenHash) == 0 {
		return nil, autherr.ErrNotFound
	}
	consumedAt := now.UTC()
	filter := bson.M{
		"token_hash":  tokenHash,
		"consumed_at": nil,
		"expires_at":  bson.M{"$gt": consumedAt},
	}
	update := bson.M{
		"$set": bson.M{"consumed_at": consumedAt},
	}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var doc MagicLinkTokenDoc
	err := s.collection().FindOneAndUpdate(s.store.resolveCtx(ctx), filter, update, opts).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *magicLinkTokenStore) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"expires_at": bson.M{"$lte": now.UTC()}})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *magicLinkTokenStore) DeleteByHash(ctx context.Context, tokenHash []byte) error {
	_, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), bson.M{"token_hash": tokenHash})
	return err
}

func (s *magicLinkTokenStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	_, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	return err
}

// ==========================================
// OAuthAccountStore implementation
// ==========================================

type oauthAccountStore struct {
	store *MongoStore
}

func (s *oauthAccountStore) collection() *mongo.Collection {
	return s.store.database.Collection("oauth_accounts")
}

func (s *oauthAccountStore) Create(ctx context.Context, account *db.OAuthAccount) error {
	cCtx := s.store.resolveCtx(ctx)
	// Verify target user exists before inserting link to prevent orphaned links
	var userDoc UserDoc
	err := s.store.database.Collection("users").FindOne(cCtx, bson.M{"_id": account.UserID.String()}).Decode(&userDoc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return autherr.ErrUserNotFound
		}
		return NormalizeMongoError(err)
	}

	doc := oauthAccountDocFromDomain(account)
	_, err = s.collection().InsertOne(cCtx, doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *oauthAccountStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	filter := bson.M{
		"provider_id":        providerID,
		"provider_tenant_id": providerTenantID,
		"provider_user_id":   providerUserID,
	}
	var doc OAuthAccountDoc
	// codeql[go/sql-injection] Safe: providerID, providerTenantID and providerUserID are strictly-typed Go strings serialized as BSON string literals.
	err := s.collection().FindOne(s.store.resolveCtx(ctx), filter).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *oauthAccountStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	// Most recently updated first: a user can hold two links for one provider
	// and the newest is the one a single-row lookup must resolve.
	opts := options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}})
	cursor, err := s.collection().Find(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()}, opts)
	if err != nil {
		return []*db.OAuthAccount{}, err
	}
	defer func() { _ = cursor.Close(s.store.resolveCtx(ctx)) }()

	var docs []OAuthAccountDoc
	if err := cursor.All(s.store.resolveCtx(ctx), &docs); err != nil {
		return []*db.OAuthAccount{}, err
	}
	accounts := make([]*db.OAuthAccount, 0, len(docs))
	for i := range docs {
		accounts = append(accounts, docs[i].toDomain())
	}
	return accounts, nil
}

func (s *oauthAccountStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, providerUserID string) error {
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String()},
		bson.M{"$set": bson.M{"provider_user_id": providerUserID, "updated_at": time.Now().UTC()}},
	)
	if err != nil {
		return NormalizeMongoError(err)
	}
	if res.MatchedCount == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

func (s *oauthAccountStore) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()})
	return err
}

func (s *oauthAccountStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	_, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	return err
}

// oauthAccessSetDoc is the $set payload for an access-only write: the refresh
// fields are absent so a tokenless grant cannot erase them. A nil expiry is
// written as null so the field decodes back to a nil pointer, never a year-1
// time.
func oauthAccessSetDoc(rec db.OAuthTokenRecord) bson.M {
	set := bson.M{
		"access_token_ciphertext": rec.AccessTokenCiphertext,
		"token_scope":             rec.TokenScope,
		"updated_at":              time.Now().UTC(),
	}
	if rec.TokenExpiresAt != nil {
		set["token_expires_at"] = rec.TokenExpiresAt.UTC()
	} else {
		set["token_expires_at"] = nil
	}
	return set
}

// oauthTokenSetDoc is the $set payload both all-column write paths share.
func oauthTokenSetDoc(rec db.OAuthTokenRecord) bson.M {
	set := oauthAccessSetDoc(rec)
	set["refresh_token_ciphertext"] = rec.RefreshTokenCiphertext
	set["refresh_token_fingerprint"] = rec.RefreshTokenFingerprint
	return set
}

func (s *oauthAccountStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String()},
		bson.M{"$set": oauthTokenSetDoc(rec)},
	)
	if err != nil {
		return NormalizeMongoError(err)
	}
	if res.MatchedCount == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

func (s *oauthAccountStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, expectedFingerprint string, rec db.OAuthTokenRecord) (bool, error) {
	// An empty expectation is never proof of the stored token: a link that
	// carries no fingerprint must not be overwritten by a refresh that has
	// nothing to match. Checked before the filter is built.
	if expectedFingerprint == "" {
		return false, nil
	}
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String(), "refresh_token_fingerprint": expectedFingerprint},
		bson.M{"$set": oauthTokenSetDoc(rec)},
	)
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	return res.MatchedCount > 0, nil
}

func (s *oauthAccountStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String(), "$or": oauthAbsentOr("refresh_token_fingerprint")},
		bson.M{"$set": oauthTokenSetDoc(rec)},
	)
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	return res.MatchedCount > 0, nil
}

func (s *oauthAccountStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String()},
		bson.M{"$set": oauthAccessSetDoc(rec)},
	)
	if err != nil {
		return NormalizeMongoError(err)
	}
	if res.MatchedCount == 0 {
		return autherr.ErrNotFound
	}
	return nil
}

// oauthAbsentOr matches a token column that holds no value, counting a document
// written before that column existed as absent: it decodes to the empty string,
// but an equality on "" alone would never match it.
func oauthAbsentOr(field string) []bson.M {
	return []bson.M{
		{field: ""},
		{field: bson.M{"$exists": false}},
	}
}

func (s *oauthAccountStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, expectedCiphertext string, rec db.OAuthTokenRecord) (bool, error) {
	filter := bson.M{"_id": id.String()}
	if expectedCiphertext == "" {
		filter["$or"] = oauthAbsentOr("access_token_ciphertext")
	} else {
		filter["access_token_ciphertext"] = expectedCiphertext
	}
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), filter, bson.M{"$set": oauthAccessSetDoc(rec)})
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	return res.MatchedCount > 0, nil
}

func (s *oauthAccountStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, expectedFingerprint string) (bool, error) {
	if expectedFingerprint == "" {
		return false, nil
	}
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx),
		bson.M{"_id": id.String(), "refresh_token_fingerprint": expectedFingerprint},
		bson.M{"$set": oauthRefreshClearSet()},
	)
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	return res.MatchedCount > 0, nil
}

// oauthRefreshClearSet is the payload for a refresh-only clear: the access
// fields are absent so a discarded refresh grant leaves its envelope in place.
func oauthRefreshClearSet() bson.M {
	return bson.M{
		"refresh_token_ciphertext":  "",
		"refresh_token_fingerprint": "",
		"updated_at":                time.Now().UTC(),
	}
}

// oauthRefreshPairSet is the payload for a rotated pair that owns only the
// refresh columns, leaving the access envelope to its own writers.
func oauthRefreshPairSet(rec db.OAuthTokenRecord) bson.M {
	return bson.M{
		"refresh_token_ciphertext":  rec.RefreshTokenCiphertext,
		"refresh_token_fingerprint": rec.RefreshTokenFingerprint,
		"updated_at":                time.Now().UTC(),
	}
}

// SaveOAuthRefreshIfUnset installs the rotated refresh pair over a row holding
// none, then writes the access columns only while the row still holds no access
// envelope. An update document cannot carry a per-field condition, so the access
// write is its own statement guarded on the column it writes; the refresh pair
// landed first, so a failed second statement leaves a usable grant behind.
func (s *oauthAccountStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	if rec.RefreshTokenFingerprint == "" {
		return false, nil
	}
	filter := bson.M{"_id": id.String(), "$or": oauthAbsentOr("refresh_token_fingerprint")}
	res, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), filter, bson.M{"$set": oauthRefreshPairSet(rec)})
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	if res.MatchedCount == 0 {
		return false, nil
	}
	if rec.AccessTokenCiphertext == "" {
		return true, nil
	}
	accessFilter := bson.M{"_id": id.String(), "$or": oauthAbsentOr("access_token_ciphertext")}
	if _, err := s.collection().UpdateOne(s.store.resolveCtx(ctx), accessFilter,
		bson.M{"$set": oauthAccessSetDoc(rec)},
	); err != nil {
		return true, NormalizeMongoError(err)
	}
	return true, nil
}

// ==========================================
// TOTPStore implementation
// ==========================================

type totpStore struct {
	store *MongoStore
}

func (s *totpStore) secrets() *mongo.Collection {
	return s.store.database.Collection("totp_secrets")
}

func (s *totpStore) usedCodes() *mongo.Collection {
	return s.store.database.Collection("totp_used_codes")
}

func (s *totpStore) twoFactorTokens() *mongo.Collection {
	return s.store.database.Collection("two_factor_tokens")
}

func (s *totpStore) CreateSecret(ctx context.Context, secret *db.TOTPSecret) error {
	doc := totpSecretDocFromDomain(secret)
	_, err := s.secrets().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *totpStore) GetSecretByUserID(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	var doc TOTPSecretDoc
	err := s.secrets().FindOne(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *totpStore) GetSecretByUserIDExclusive(ctx context.Context, userID uuid.UUID) (*db.TOTPSecret, error) {
	unlock, err := s.store.lockUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if unlock != nil {
		defer unlock()
	}
	filter := bson.M{"user_id": userID.String(), "enabled": true}
	if s.store.session != nil {
		// Fencing write, mirroring GetByIDExclusive: inside a transaction the
		// $inc touches the secret document, so concurrent transactions on
		// other instances cannot both commit on the same snapshot.
		var doc TOTPSecretDoc
		err := s.secrets().FindOneAndUpdate(
			s.store.resolveCtx(ctx),
			filter,
			bson.M{"$inc": bson.M{"_lock_seq": 1}},
			options.FindOneAndUpdate().SetReturnDocument(options.After),
		).Decode(&doc)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, autherr.ErrNotFound
			}
			return nil, err
		}
		return doc.toDomain(), nil
	}
	var doc TOTPSecretDoc
	err = s.secrets().FindOne(s.store.resolveCtx(ctx), filter).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

// totpRewrapDoc is the stored shape the sweep reads; secret_kid is bookkeeping
// only and absent on documents written before the sweep first touched them.
type totpRewrapDoc struct {
	ID              string `bson:"_id"`
	UserID          string `bson:"user_id"`
	EncryptedSecret []byte `bson:"encrypted_secret"`
	SecretKid       string `bson:"secret_kid"`
}

func (s *totpStore) ListSecretsForRewrap(ctx context.Context, afterID uuid.UUID, limit int) ([]db.TOTPSecretRewrap, error) {
	if limit <= 0 {
		return nil, nil
	}

	filter := bson.M{}
	if afterID != uuid.Nil {
		filter["_id"] = bson.M{"$gt": afterID.String()}
	}
	opts := options.Find().
		SetSort(bson.D{{Key: "_id", Value: 1}}).
		SetLimit(int64(limit))

	resolveCtx := s.store.resolveCtx(ctx)
	cursor, err := s.secrets().Find(resolveCtx, filter, opts)
	if err != nil {
		return nil, NormalizeMongoError(err)
	}
	defer func() {
		_ = cursor.Close(resolveCtx)
	}()

	var docs []totpRewrapDoc
	if err := cursor.All(resolveCtx, &docs); err != nil {
		return nil, NormalizeMongoError(err)
	}

	secrets := make([]db.TOTPSecretRewrap, 0, len(docs))
	for _, doc := range docs {
		id, err := uuid.Parse(doc.ID)
		if err != nil {
			return nil, autherr.New(autherr.CodeDatabaseError, "totp secret has a malformed id", err)
		}
		userID, err := uuid.Parse(doc.UserID)
		if err != nil {
			return nil, autherr.New(autherr.CodeDatabaseError, "totp secret has a malformed user id", err)
		}
		secrets = append(secrets, db.TOTPSecretRewrap{
			ID:              id,
			UserID:          userID,
			EncryptedSecret: doc.EncryptedSecret,
			SecretKid:       doc.SecretKid,
		})
	}
	return secrets, nil
}

func (s *totpStore) UpdateSecretForRewrap(ctx context.Context, id uuid.UUID, expectedCiphertext, newCiphertext []byte, newKid string) (bool, error) {
	filter := bson.M{
		"_id":              id.String(),
		"encrypted_secret": expectedCiphertext,
	}
	update := bson.M{
		"$set": bson.M{
			"encrypted_secret": newCiphertext,
			"secret_kid":       newKid,
			"updated_at":       time.Now().UTC(),
		},
	}
	res, err := s.secrets().UpdateOne(s.store.resolveCtx(ctx), filter, update)
	if err != nil {
		return false, NormalizeMongoError(err)
	}
	return res.MatchedCount > 0, nil
}

func (s *totpStore) EnableSecret(ctx context.Context, secretID uuid.UUID, backupCodesJSON []byte) error {
	filter := bson.M{
		"_id":     secretID.String(),
		"enabled": false,
	}
	update := bson.M{
		"$set": bson.M{
			"enabled":      true,
			"backup_codes": backupCodesJSON,
			"updated_at":   time.Now().UTC(),
		},
	}
	res, err := s.secrets().UpdateOne(s.store.resolveCtx(ctx), filter, update)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return autherr.ErrTOTPAlreadyEnabled
	}
	return nil
}

func (s *totpStore) UpdateBackupCodesCAS(ctx context.Context, userID uuid.UUID, expectedCodes []string, newCodes []string) (bool, error) {
	expectedJSON, err := json.Marshal(expectedCodes)
	if err != nil {
		return false, err
	}
	newJSON, err := json.Marshal(newCodes)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC()

	filter := bson.M{
		"user_id": userID.String(),
		"enabled": true,
		"$or": []bson.M{
			{"backup_codes": expectedCodes},
			{"backup_codes": expectedJSON},
			{"backup_codes": string(expectedJSON)},
		},
	}
	update := bson.M{
		"$set": bson.M{
			"backup_codes": newJSON,
			"updated_at":   now,
		},
	}
	res, err := s.secrets().UpdateOne(s.store.resolveCtx(ctx), filter, update)
	if err != nil {
		return false, err
	}
	return res.ModifiedCount > 0, nil
}

func (s *totpStore) DeleteSecret(ctx context.Context, userID uuid.UUID) error {
	_, err := s.secrets().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	return err
}

func (s *totpStore) DeleteUnconfirmedSecret(ctx context.Context, userID uuid.UUID) error {
	_, err := s.secrets().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String(), "enabled": false})
	return err
}

func (s *totpStore) IsTOTPEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	count, err := s.secrets().CountDocuments(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String(), "enabled": true})
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *totpStore) HasUsedCode(ctx context.Context, userID uuid.UUID, codeHash []byte, since time.Time) (bool, error) {
	filter := bson.M{
		"user_id":   userID.String(),
		"code_hash": codeHash,
		"used_at":   bson.M{"$gt": since.UTC()},
	}
	count, err := s.usedCodes().CountDocuments(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *totpStore) RecordUsedCode(ctx context.Context, usedCode *db.TOTPUsedCode) error {
	doc := totpUsedCodeDocFromDomain(usedCode)
	_, err := s.usedCodes().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *totpStore) PruneUsedCodes(ctx context.Context, userID uuid.UUID, before time.Time) error {
	_, err := s.usedCodes().DeleteMany(s.store.resolveCtx(ctx), bson.M{
		"user_id": userID.String(),
		"used_at": bson.M{"$lt": before.UTC()},
	})
	return err
}

func (s *totpStore) CreateTwoFactorToken(ctx context.Context, token *db.TwoFactorToken) error {
	doc := twoFactorTokenDocFromDomain(token)
	_, err := s.twoFactorTokens().InsertOne(s.store.resolveCtx(ctx), doc)
	if err != nil {
		return NormalizeMongoError(err)
	}
	return nil
}

func (s *totpStore) GetTwoFactorToken(ctx context.Context, tokenHash []byte) (*db.TwoFactorToken, error) {
	var doc TwoFactorTokenDoc
	// codeql[go/sql-injection] Safe: tokenHash is a strictly-typed byte slice serialized as a BSON binary literal.
	err := s.twoFactorTokens().FindOne(s.store.resolveCtx(ctx), bson.M{"token_hash": tokenHash}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

func (s *totpStore) IncrementTwoFactorAttempts(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (int, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	filter := bson.M{"token_hash": tokenHash}
	update := bson.M{"$inc": bson.M{"attempts": 1}}

	var doc TwoFactorTokenDoc
	// codeql[go/sql-injection] Safe: tokenHash is a strictly-typed byte slice serialized as a BSON binary literal.
	err := s.twoFactorTokens().FindOneAndUpdate(s.store.resolveCtx(ctx), filter, update, opts).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return 0, autherr.ErrTwoFactorTokenInvalid
		}
		return 0, err
	}
	if now.UTC().After(doc.ExpiresAt) {
		_, _ = s.twoFactorTokens().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": doc.ID})
		return 0, autherr.ErrTwoFactorTokenExpired
	}
	if doc.Attempts >= maxAttempts {
		_, _ = s.twoFactorTokens().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": doc.ID})
		return doc.Attempts, autherr.ErrTwoFactorMaxAttemptsExceeded
	}
	return doc.Attempts, nil
}

func (s *totpStore) ConsumeTwoFactorToken(ctx context.Context, tokenHash []byte, maxAttempts int, now time.Time) (bool, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	filter := bson.M{
		"token_hash": tokenHash,
		"expires_at": bson.M{"$gt": now.UTC()},
		"attempts":   bson.M{"$lt": maxAttempts},
	}
	res, err := s.twoFactorTokens().DeleteOne(s.store.resolveCtx(ctx), filter)
	if err != nil {
		return false, err
	}
	return res.DeletedCount > 0, nil
}

func (s *totpStore) DeleteTwoFactorToken(ctx context.Context, id uuid.UUID) (int64, error) {
	res, err := s.twoFactorTokens().DeleteOne(s.store.resolveCtx(ctx), bson.M{"_id": id.String()})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (s *totpStore) DeleteTwoFactorTokensByUserID(ctx context.Context, userID uuid.UUID) error {
	_, err := s.twoFactorTokens().DeleteMany(s.store.resolveCtx(ctx), bson.M{"user_id": userID.String()})
	return err
}

func (s *totpStore) DeleteExpiredTwoFactorTokens(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.twoFactorTokens().DeleteMany(s.store.resolveCtx(ctx), bson.M{"expires_at": bson.M{"$lte": now.UTC()}})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

// ==========================================
// ClaimedEmailStore implementation
// ==========================================

type claimedEmailStore struct {
	store *MongoStore
}

func (s *claimedEmailStore) collection() *mongo.Collection {
	return s.store.database.Collection("claimed_emails")
}

// claimFilter addresses one claim row. It is a typed struct rather than a map
// literal so the query document has exactly one field the driver can serialise,
// and it is only ever constructed from a key db.ClaimKey has validated as a
// normalised ASCII address: the value is data, never a query operator.
type claimFilter struct {
	ID string `bson:"_id"`
}

// claimOwnerFilter scopes a write to the account that holds the claim.
type claimOwnerFilter struct {
	ID      string `bson:"_id"`
	OwnerID string `bson:"owner_user_id"`
}

// Claim mirrors the SQL implementation: an upsert that cannot fail the call on a
// duplicate, followed by a read of the holder. A duplicate-key error aborts a
// MongoDB transaction, so the losing call resolves the winner with a read outside
// it and does not promote: promotion belongs to the winner's own transaction.
func (s *claimedEmailStore) Claim(ctx context.Context, email string, ownerID uuid.UUID, verified bool) error {
	key, kerr := db.ClaimKey(email)
	if kerr != nil {
		return kerr
	}
	if key == "" {
		return nil
	}
	now := time.Now().UTC()
	sessionCtx := s.store.resolveCtx(ctx)
	_, err := s.collection().UpdateOne(sessionCtx,
		claimFilter{ID: key},
		bson.M{"$setOnInsert": bson.M{
			"owner_user_id": ownerID.String(),
			"verified":      verified,
			"created_at":    now,
			"updated_at":    now,
		}},
		options.UpdateOne().SetUpsert(true),
	)
	if err != nil {
		if !mongo.IsDuplicateKeyError(err) {
			return NormalizeMongoError(err)
		}
		// The concurrent winner committed the row this call needs. Read it outside
		// the aborted transaction and do not promote: a write made outside the
		// caller's transaction would survive its rollback.
		var winner ClaimedEmailDoc
		if derr := s.collection().FindOne(ctx, claimFilter{ID: key}).Decode(&winner); derr != nil {
			if errors.Is(derr, mongo.ErrNoDocuments) {
				return autherr.ErrEmailClaimed
			}
			return derr
		}
		if winner.toDomain().OwnerUserID != ownerID {
			return autherr.ErrEmailClaimed
		}
		// Without a session there is no enclosing transaction to abort, so the
		// promotion can be applied here. With a session the transaction is already
		// dead; the winner's own flow (or a later claim) promotes it.
		if s.store.session == nil && verified && !winner.Verified {
			res, uerr := s.collection().UpdateOne(ctx,
				claimOwnerFilter{ID: key, OwnerID: ownerID.String()},
				bson.M{"$set": bson.M{"verified": true, "updated_at": now}},
			)
			if uerr != nil {
				return uerr
			}
			if res.MatchedCount == 0 {
				return autherr.ErrEmailClaimed
			}
			return nil
		}
		return nil
	}
	var doc ClaimedEmailDoc
	if derr := s.collection().FindOne(sessionCtx, claimFilter{ID: key}).Decode(&doc); derr != nil {
		if errors.Is(derr, mongo.ErrNoDocuments) {
			return autherr.ErrEmailClaimed
		}
		return derr
	}
	claim := doc.toDomain()
	if claim.OwnerUserID != ownerID {
		return autherr.ErrEmailClaimed
	}
	if verified && !claim.Verified {
		res, uerr := s.collection().UpdateOne(sessionCtx,
			claimOwnerFilter{ID: key, OwnerID: ownerID.String()},
			bson.M{"$set": bson.M{"verified": true, "updated_at": now}},
		)
		if uerr != nil {
			return uerr
		}
		if res.MatchedCount == 0 {
			// Released or reowned between the read and the promotion: the caller no
			// longer holds the claim and must treat it as a lost race.
			return autherr.ErrEmailClaimed
		}
	}
	return nil
}

func (s *claimedEmailStore) Get(ctx context.Context, email string) (*db.ClaimedEmail, error) {
	key, kerr := db.ClaimKey(email)
	if kerr != nil || key == "" {
		return nil, autherr.ErrNotFound
	}
	var doc ClaimedEmailDoc
	if err := s.collection().FindOne(s.store.resolveCtx(ctx), claimFilter{ID: key}).Decode(&doc); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, autherr.ErrNotFound
		}
		return nil, err
	}
	return doc.toDomain(), nil
}

// Release deletes the holder's claim. It keys on NormalizeEmail rather than
// ClaimKey, so a legacy row stored under an address the current rule would not
// create is still matched and removed; a value that matches no row is a no-op.
// The filter is still a typed struct, so the value is data only.
func (s *claimedEmailStore) Release(ctx context.Context, email string, ownerID uuid.UUID) error {
	key := db.NormalizeEmail(email)
	if key == "" {
		return nil
	}
	_, err := s.collection().DeleteOne(s.store.resolveCtx(ctx), claimOwnerFilter{ID: key, OwnerID: ownerID.String()})
	return err
}

func (s *claimedEmailStore) ReleaseByUserID(ctx context.Context, ownerID uuid.UUID) error {
	_, err := s.collection().DeleteMany(s.store.resolveCtx(ctx), bson.M{"owner_user_id": ownerID.String()})
	return err
}

// --- AuditLogStore ---

type auditLogStore struct{ store *MongoStore }

func (s *auditLogStore) collection() *mongo.Collection {
	return s.store.database.Collection("audit_logs")
}

func (s *auditLogStore) Create(ctx context.Context, entry *db.AuditLog) error {
	if entry == nil {
		return autherr.New(autherr.CodeValidationError, "audit log entry is required", nil)
	}
	doc := auditLogFromDomain(entry)
	if entry.ID == uuid.Nil {
		id, _ := uuid.Parse(doc.ID)
		entry.ID = id
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = doc.CreatedAt
	}
	_, err := s.collection().InsertOne(s.store.resolveCtx(ctx), doc)
	return err
}

func (s *auditLogStore) List(ctx context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	if filter.UserID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	limit := db.ClampPaginationLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	q := bson.D{{Key: "user_id", Value: filter.UserID.String()}}
	if filter.EventType != "" {
		q = append(q, bson.E{Key: "event_type", Value: filter.EventType})
	}

	opts := options.Find().
		SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).
		SetLimit(int64(limit)).
		SetSkip(int64(offset))
	cursor, err := s.collection().Find(s.store.resolveCtx(ctx), q, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cursor.Close(s.store.resolveCtx(ctx)) }()

	var docs []AuditLogDoc
	if err := cursor.All(s.store.resolveCtx(ctx), &docs); err != nil {
		return nil, err
	}
	out := make([]*db.AuditLog, len(docs))
	for i := range docs {
		out[i] = docs[i].toDomain()
	}
	return out, nil
}
