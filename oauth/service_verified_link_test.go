package oauth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/session"
)

// loginViaGoogle runs one full initiate/callback cycle and returns the session.
func loginViaGoogle(t *testing.T, svc Service, cfg *config.Config) (*session.Session, error) {
	t.Helper()
	state, cookie := mustInitiate(t, svc, cfg, "google")
	rec, req := callbackRequest(state, cookie)
	sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
	return sess, err
}

// signupPassword runs the real password signup for addr. It binds a password
// only when no row exists yet; against an existing account it is a silent no-op.
func signupPassword(t *testing.T, store *memstore.Store, cfg *config.Config, addr, password string) {
	t.Helper()
	authSvc, err := auth.NewWithStore(*cfg, store, nil)
	if err != nil {
		t.Fatalf("auth.NewWithStore: %v", err)
	}
	if _, err := authSvc.Signup(context.Background(), auth.SignupRequest{Email: addr, Password: password}); err != nil {
		t.Fatalf("password signup: %v", err)
	}
}

// signupPasswordVerified runs the real password signup for addr, captures the
// verification token it dispatches, and consumes it: the flow that turns a
// caller-supplied password into a locally proven address. addr must not have a
// user row yet, because signup against an existing account dispatches nothing.
func signupPasswordVerified(t *testing.T, store *memstore.Store, cfg *config.Config, addr, password string) {
	t.Helper()
	tokens := make(chan string, 1)
	authSvc, err := auth.NewWithStore(*cfg, store, email.NewAsyncDispatcher(email.DispatcherConfig{
		DisableAsyncEmailDispatch: true,
		SendVerificationEmail: func(_ context.Context, payload email.VerificationEmailPayload) error {
			if payload.To == addr {
				select {
				case tokens <- payload.Token:
				default:
				}
			}
			return nil
		},
	}, nil))
	if err != nil {
		t.Fatalf("auth.NewWithStore: %v", err)
	}
	ctx := context.Background()
	if _, err := authSvc.Signup(ctx, auth.SignupRequest{Email: addr, Password: password}); err != nil {
		t.Fatalf("password signup: %v", err)
	}
	select {
	case raw := <-tokens:
		if _, err := authSvc.VerifyEmail(ctx, auth.VerifyEmailRequest{Token: raw}); err != nil {
			t.Fatalf("VerifyEmail: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the verification email")
	}
}

// TestPasswordSquatLosesAccountToProviderProof is the pre-hijacking handover end
// to end: an attacker binds a password to an address it does not own, and the
// identity that proves the mailbox takes the account back. The account and its
// rows stay, while the squatter's sessions are deleted and its provider grants are
// revoked in place; no second account appears.
func TestPasswordSquatLosesAccountToProviderProof(t *testing.T) {
	const addr = "squatted@example.test"
	const squatterPassword = "CorrectHorseBattery9!"
	database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-squat",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()

	signupPassword(t, database, cfg, addr, squatterPassword)
	squatter, err := database.Users().GetByEmail(ctx, addr)
	if err != nil {
		t.Fatalf("load squatted account: %v", err)
	}
	if squatter.EmailVerified || squatter.PasswordHash == "" {
		t.Fatalf("squatted account verified=%v hasPassword=%v; want an unverified password row",
			squatter.EmailVerified, squatter.PasswordHash != "")
	}
	sessSvc := mustNewSessionService(t, database, cfg)
	_, squatterSession, err := sessSvc.CreateSession(ctx, squatter.ID, squatter.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	// A link the squatter planted earlier must not survive as a usable grant.
	planted := db.OAuthAccount{ID: uuid.New(), UserID: squatter.ID, ProviderID: "github",
		ProviderUserID: "sub-planted", Email: addr}
	if err := database.OAuthAccounts().Create(ctx, &planted); err != nil {
		t.Fatalf("seed planted link: %v", err)
	}
	if err := database.OAuthAccounts().SaveOAuthTokens(ctx, planted.ID, db.OAuthTokenRecord{
		AccessTokenCiphertext:   "sealed-access",
		RefreshTokenCiphertext:  "sealed-refresh",
		RefreshTokenFingerprint: "fp",
	}); err != nil {
		t.Fatalf("seed planted grant: %v", err)
	}

	sess, err := linkIdentity(t, svc, cfg, "google", squatterSession)
	if err != nil {
		t.Fatalf("provider-proven link = %v; want the account handed over", err)
	}
	if sess == nil || sess.UserID != squatter.ID {
		t.Fatalf("session user = %v; want the proved account %v", sess, squatter.ID)
	}

	after, err := database.Users().GetByID(ctx, squatter.ID)
	if err != nil {
		t.Fatalf("reload account: %v", err)
	}
	if after.PasswordHash != "" {
		t.Error("the squatter's password hash must be cleared")
	}
	if !after.EmailVerified {
		t.Error("the proved account must end up verified")
	}
	if after.CredentialVersion <= squatter.CredentialVersion {
		t.Errorf("credential version = %d; want it bumped past %d", after.CredentialVersion, squatter.CredentialVersion)
	}
	authSvc, aerr := auth.NewWithStore(*cfg, database, nil)
	if aerr != nil {
		t.Fatalf("auth.NewWithStore: %v", aerr)
	}
	if _, lerr := authSvc.Login(ctx, auth.LoginRequest{Email: addr, Password: squatterPassword}); lerr == nil {
		t.Fatal("the squatter's password still authenticates")
	}
	// Row level, not just usability: the only session left belongs to the callback
	// that proved the mailbox; the squatter's rows are gone, not merely stale.
	if liveSessions := database.CountUserSessions(squatter.ID); liveSessions != 1 {
		t.Errorf("session rows = %d; want only the proving callback's", liveSessions)
	}
	if _, serr := sessSvc.GetSession(ctx, squatterSession); serr == nil {
		t.Fatal("the squatter's session survived the handover")
	}
	plantedAfter, err := database.GetOAuthAccountByID(planted.ID)
	if err != nil {
		t.Fatalf("reload planted link: %v", err)
	}
	if plantedAfter.RefreshTokenCiphertext != "" || plantedAfter.AccessTokenCiphertext != "" || plantedAfter.RefreshTokenFingerprint != "" {
		t.Error("the squatter's provider grants must be revoked in place")
	}

	claim, cerr := svc.(*service).store.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != squatter.ID || !claim.Verified {
		t.Fatalf("claim = %+v; want it proved and held by %v", claim, squatter.ID)
	}
	// One account and the identity that proved it; the squatter's session and
	// grants are revoked, but no account or link row is removed.
	requireIdentityRows(t, database, 1, 2, 1)
}

// signIn mints a cookie session for the account owning addr, standing in for
// the login that precedes an explicit link.
func signIn(t *testing.T, store *memstore.Store, cfg *config.Config, addr string) (db.User, string) {
	t.Helper()
	user, err := store.Users().GetByEmail(context.Background(), addr)
	if err != nil {
		t.Fatalf("load %s: %v", addr, err)
	}
	_, raw, err := mustNewSessionService(t, store, cfg).
		CreateSession(context.Background(), user.ID, user.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session for %s: %v", addr, err)
	}
	return *user, raw
}

// linkIdentity completes one explicit ?link=true callback for the signed-in owner.
func linkIdentity(t *testing.T, svc Service, cfg *config.Config, providerID, rawSession string) (*session.Session, error) {
	t.Helper()
	state, cookie := initiateLinked(t, svc, cfg, providerID, rawSession)
	rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
	sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, providerID, "code-1", state, db.SessionTypeCookie)
	return sess, err
}

// TestLinkEmailOwnershipRejectsForeignAddress is the #89 scenario: a provider
// account reporting an address another local account already owns must not be
// linkable, and the address's owner must keep the identity available.
func TestLinkEmailOwnershipRejectsForeignAddress(t *testing.T) {
	const (
		victimAddr   = "address-owner@example.test"
		attackerAddr = "attacker@example.test"
		sub          = "sub-squatted-identity"
	)
	for _, tc := range []struct{ name, providerEmail string }{
		{name: "exact address", providerEmail: victimAddr},
		{name: "case variant address", providerEmail: "ADDRESS-OWNER@example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
				ProviderID: "google", ProviderUserID: sub,
				Email: tc.providerEmail, EmailVerified: true,
			})
			signupPasswordVerified(t, database, cfg, victimAddr, "AddressOwner#2026!")
			signupPasswordVerified(t, database, cfg, attackerAddr, "Attacker#2026!")
			_, attackerSession := signIn(t, database, cfg, attackerAddr)

			sess, err := linkIdentity(t, svc, cfg, "google", attackerSession)
			if sess != nil {
				t.Fatalf("session minted for %v; the rejection must not authorize the link", sess.UserID)
			}
			requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
			requireIdentityRows(t, database, 2, 0, 1)

			owner, ownerSession := signIn(t, database, cfg, victimAddr)
			sess, err = linkIdentity(t, svc, cfg, "google", ownerSession)
			if err != nil {
				t.Fatalf("owner link = %v; want the rejected identity to stay available", err)
			}
			if sess.UserID != owner.ID {
				t.Fatalf("session user = %v; want %v", sess.UserID, owner.ID)
			}
			requireIdentityRows(t, database, 2, 1, 3)
			link, err := database.OAuthAccounts().GetByProvider(context.Background(), "google", "", sub)
			if err != nil {
				t.Fatalf("load link: %v", err)
			}
			if link.UserID != owner.ID {
				t.Fatalf("link owner = %v; want %v", link.UserID, owner.ID)
			}
		})
	}
}

// TestLinkEmailOwnershipAllowsOwnAddress pins the accept side: the owner's own
// address links, and the same address may be linked again through a second
// provider because oauth_accounts.email carries no unique constraint.
func TestLinkEmailOwnershipAllowsOwnAddress(t *testing.T) {
	const addr = "self-owned@example.test"
	database := serviceTestStore(t)
	cfg := serviceTestConfig()
	svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg), map[string]Provider{
		"google": &stubProvider{id: "google", info: &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-self-google", Email: addr, EmailVerified: true}},
		"facebook": &stubProvider{id: "facebook", info: &OAuthUser{
			ProviderID: "facebook", ProviderUserID: "sub-self-facebook", Email: addr, EmailVerified: true}},
	}, cfg)

	signupPasswordVerified(t, database, cfg, addr, "SelfOwned#2026!")
	owner, rawSession := signIn(t, database, cfg, addr)
	for _, providerID := range []string{"google", "facebook"} {
		sess, err := linkIdentity(t, svc, cfg, providerID, rawSession)
		if err != nil {
			t.Fatalf("%s link = %v; want the owner's own address accepted", providerID, err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("%s session user = %v; want %v", providerID, sess.UserID, owner.ID)
		}
	}
	links := database.ListOAuthAccounts()
	if len(links) != 2 {
		t.Fatalf("links = %d; want one per provider", len(links))
	}
	for _, link := range links {
		if link.UserID != owner.ID {
			t.Fatalf("%s link owner = %v; want %v", link.ProviderID, link.UserID, owner.ID)
		}
		if link.Email != addr {
			t.Fatalf("%s link email = %q; want %q", link.ProviderID, link.Email, addr)
		}
	}
}

// TestLinkEmailOwnershipAllowsSubjectOnlyIdentity pins that an identity with no
// address gains no ownership query and keeps the trusted empty-address link.
func TestLinkEmailOwnershipAllowsSubjectOnlyIdentity(t *testing.T) {
	const addr = "subject-only-owner@example.test"
	database := serviceTestStore(t)
	cfg := serviceTestConfig()
	svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg), map[string]Provider{
		"apple": &stubProvider{id: "apple", info: &OAuthUser{
			ProviderID: "apple", ProviderUserID: "sub-subject-apple"}},
		"x": &stubProvider{id: "x", info: &OAuthUser{
			ProviderID: "x", ProviderUserID: "sub-subject-x"}},
	}, cfg)

	signupPasswordVerified(t, database, cfg, addr, "SubjectOnly#2026!")
	owner, rawSession := signIn(t, database, cfg, addr)
	for _, providerID := range []string{"apple", "x"} {
		sess, err := linkIdentity(t, svc, cfg, providerID, rawSession)
		if err != nil {
			t.Fatalf("%s link = %v; want a subject-only identity accepted", providerID, err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("%s session user = %v; want %v", providerID, sess.UserID, owner.ID)
		}
	}
	links := database.ListOAuthAccounts()
	if len(links) != 2 {
		t.Fatalf("links = %d; want one per provider", len(links))
	}
	for _, link := range links {
		if link.Email != "" {
			t.Fatalf("%s link email = %q; want empty", link.ProviderID, link.Email)
		}
		if !link.Verified {
			t.Fatalf("%s link verified = false; want the explicit attach to stay trusted", link.ProviderID)
		}
	}
}

// TestLinkEmailOwnershipRelinkIsIdempotent pins the returning-user step: the
// same provider identity attached to the same owner again inserts nothing.
func TestLinkEmailOwnershipRelinkIsIdempotent(t *testing.T) {
	const addr = "relinked@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-relink",
		Email: addr, EmailVerified: true,
	})
	signupPasswordVerified(t, database, cfg, addr, "Relinked#2026!")
	owner, rawSession := signIn(t, database, cfg, addr)
	if _, err := linkIdentity(t, rawSvc, cfg, "google", rawSession); err != nil {
		t.Fatalf("first link = %v", err)
	}

	user, linked, created, err := rawSvc.(*service).linkOrCreate(
		context.Background(), "google", stub.info, owner.ID.String(), nil)
	if err != nil {
		t.Fatalf("relink = %v", err)
	}
	if linked || created {
		t.Fatalf("relink linked=%v created=%v; want both false", linked, created)
	}
	if user.ID != owner.ID {
		t.Fatalf("relink user = %v; want %v", user.ID, owner.ID)
	}
	if n := database.CountOAuthAccounts(); n != 1 {
		t.Fatalf("oauth_accounts = %d; want 1", n)
	}
}

// TestLinkEmailOwnershipNewUserCallback pins the unclaimed-address first
// login: an unauthenticated callback creates the account and its link.
func TestLinkEmailOwnershipNewUserCallback(t *testing.T) {
	const addr = "fresh-user@example.test"
	database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-fresh",
		Email: addr, EmailVerified: true,
	})
	runCallback(t, svc, cfg)
	requireIdentityRows(t, database, 1, 1, 1)

	links := database.ListOAuthAccounts()
	if len(links) != 1 {
		t.Fatalf("load links: got %d, want 1", len(links))
	}
	link := links[0]
	if link.Email != addr || !link.Verified {
		t.Fatalf("link email=%q verified=%v; want %q and true", link.Email, link.Verified, addr)
	}
}

// storeEmailFault injects a GetByEmail failure into both store views: the
// service reads the address through the transaction it opens, so the tx view
// must observe the same fault as the root view.
type storeEmailFault struct {
	Store db.Store
	err   error
}

var _ db.Store = (*storeEmailFault)(nil)

func (s *storeEmailFault) Users() db.UserStore {
	return &faultEmailUserStore{UserStore: s.Store.Users(), err: s.err}
}
func (s *storeEmailFault) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *storeEmailFault) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *storeEmailFault) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *storeEmailFault) OAuthAccounts() db.OAuthAccountStore     { return s.Store.OAuthAccounts() }
func (s *storeEmailFault) TOTP() db.TOTPStore                      { return s.Store.TOTP() }
func (s *storeEmailFault) ClaimedEmails() db.ClaimedEmailStore     { return s.Store.ClaimedEmails() }
func (s *storeEmailFault) AuditLogs() db.AuditLogStore             { return s.Store.AuditLogs() }
func (s *storeEmailFault) WebAuthn() db.WebAuthnStore              { return s.Store.WebAuthn() }
func (s *storeEmailFault) MagicLinkTokens() db.MagicLinkTokenStore { return s.Store.MagicLinkTokens() }
func (s *storeEmailFault) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&wrappedTxStore{Store: tx, users: &faultEmailUserStore{UserStore: tx.Users(), err: s.err}})
	})
}
func (s *storeEmailFault) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *storeEmailFault) Close() error                   { return s.Store.Close() }

type faultEmailUserStore struct {
	UserStore db.UserStore
	err       error
}

var _ db.UserStore = (*faultEmailUserStore)(nil)

func (u *faultEmailUserStore) Create(ctx context.Context, user *db.User) error {
	return u.UserStore.Create(ctx, user)
}
func (u *faultEmailUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.UserStore.GetByID(ctx, id)
}
func (u *faultEmailUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return u.UserStore.List(ctx, limit, offset)
}
func (u *faultEmailUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return u.UserStore.GetByIDExclusive(ctx, id)
}
func (u *faultEmailUserStore) GetByEmail(context.Context, string) (*db.User, error) {
	return nil, u.err
}
func (u *faultEmailUserStore) Update(ctx context.Context, user *db.User) error {
	return u.UserStore.Update(ctx, user)
}
func (u *faultEmailUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return u.UserStore.UpdatePassword(ctx, id, hash)
}
func (u *faultEmailUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return u.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (u *faultEmailUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return u.UserStore.SetEmailVerified(ctx, id, verified)
}
func (u *faultEmailUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return u.UserStore.Delete(ctx, id)
}

// TestLinkEmailOwnershipStoreFaults pins the miss/failure contract of the
// ownership probe. An email collision can never raise a unique violation:
// oauth_accounts has no unique index on email, so this rejection is enforced in
// the service alone. The identity-column 23505 keeps converging on the winning
// row through relinkExisting.
func TestLinkEmailOwnershipStoreFaults(t *testing.T) {
	const addr = "store-fault@example.test"
	for _, tc := range []struct {
		name      string
		storeErr  error
		wantCode  autherr.Code
		wantLinks int
	}{
		{name: "store failure is internal", storeErr: errors.New("store failure"), wantCode: autherr.CodeInternalError},
		{name: "record not found is a miss", storeErr: autherr.ErrNotFound, wantLinks: 1},
		{name: "user not found is a miss", storeErr: autherr.ErrUserNotFound, wantLinks: 1},
		{name: "nil owner without error is a miss", wantLinks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
				ProviderID: "google", ProviderUserID: "sub-store-fault",
				Email: addr, EmailVerified: true,
			})
			signupPasswordVerified(t, database, cfg, addr, "StoreFault#2026!")
			_, rawSession := signIn(t, database, cfg, addr)
			base := rawSvc.(*service).store
			svc := mustNewServiceWithProviders(t,
				&storeEmailFault{Store: base, err: tc.storeErr},
				mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

			sess, err := linkIdentity(t, svc, cfg, "google", rawSession)
			if tc.wantCode != "" {
				if sess != nil {
					t.Fatalf("session minted for %v on a store failure", sess.UserID)
				}
				requireCode(t, err, tc.wantCode, http.StatusInternalServerError)
			} else if err != nil {
				t.Fatalf("link = %v; want the probe treated as a miss", err)
			}
			if n := database.CountOAuthAccounts(); n != tc.wantLinks {
				t.Fatalf("oauth_accounts = %d; want %d", n, tc.wantLinks)
			}
		})
	}
}

func TestUnverifiedLinkAuthenticatesItsOwner(t *testing.T) {
	const addr = "unverified-owner@example.test"
	unverified := func(sub string) *OAuthUser {
		return &OAuthUser{ProviderID: "google", ProviderUserID: sub, Email: addr}
	}

	t.Run("repeat login reuses the unverified link", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified("sub-repeat"))
		first, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("first login = %v", err)
		}
		second, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("second login = %v; want the persisted unverified link to sign in", err)
		}
		if second.UserID != first.UserID {
			t.Fatalf("second login user = %v; want %v", second.UserID, first.UserID)
		}
		link, err := database.OAuthAccounts().GetByProvider(context.Background(), "google", "", "sub-repeat")
		if err != nil {
			t.Fatalf("load link: %v", err)
		}
		if link.Verified {
			t.Fatal("link for an unverified provider email must persist verified=false")
		}
		requireIdentityRows(t, database, 1, 1, 2)
	})

	t.Run("link resolves the owner ahead of the email path", func(t *testing.T) {
		// The owner's address and the provider's address differ, and no user
		// holds the provider address: only the link can resolve this callback.
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-owner-mismatch",
			Email: "provider-side@example.test",
		})
		owner := db.User{ID: uuid.New(), Email: "local-owner@example.test", PasswordHash: "", EmailVerified: false}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed owner: %v", err)
		}
		link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
			ProviderUserID: "sub-owner-mismatch", Email: "provider-side@example.test"}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("seed link: %v", err)
		}
		sess, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("login = %v", err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("session user = %v; want the link owner %v", sess.UserID, owner.ID)
		}
		requireIdentityRows(t, database, 1, 1, 1)
	})
}

// TestUnverifiedLinkTakeoverDefense pins the invariant that makes the trust
// flag safe: an unverified link signs in only the account it was created on, and
// only while that owner is unclaimed. Local proof of the address — a consumed
// verification token or a consumed password reset token — claims it, so the link
// is spent and can never grant access to the account afterwards.
func TestUnverifiedLinkTakeoverDefense(t *testing.T) {
	const addr = "victim@example.test"
	unverified := func() *OAuthUser {
		return &OAuthUser{ProviderID: "google", ProviderUserID: "sub-takeover", Email: addr}
	}
	requireLinkGone := func(t *testing.T, store *memstore.Store) {
		t.Helper()
		if n := store.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0 (spent link must be invalidated)", n)
		}
	}

	// A password signup neither proves the address nor spends the link, because
	// it is a no-op on an existing account.
	t.Run("password-only signup leaves the unverified link in place", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		first, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("unverified login = %v", err)
		}
		signupPassword(t, database, cfg, addr, "CorrectHorseBattery9!")

		owner, err := database.Users().GetByID(context.Background(), first.UserID)
		if err != nil {
			t.Fatalf("load owner: %v", err)
		}
		if owner.PasswordHash != "" {
			t.Fatalf("password-only signup bound a password to the pending row: %q", owner.PasswordHash)
		}
		if owner.EmailVerified {
			t.Fatal("password signup must not mark the address verified")
		}
		sess, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("unverified login after a password-only signup = %v", err)
		}
		if sess.UserID != first.UserID {
			t.Fatalf("session user = %v; want %v", sess.UserID, first.UserID)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want the unverified link to survive", n)
		}
	})

	// Preservation guard for the frozen proof path: VerifyEmail still claims the
	// address and purges the unverified link. The token is seeded because signup
	// no longer issues one for an existing account.
	t.Run("verification claims the address and purges the link", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		if _, err := loginViaGoogle(t, svc, cfg); err != nil {
			t.Fatalf("unverified login = %v", err)
		}
		// A password signup is a no-op on this existing row, so the mailbox proof
		// is seeded directly: a token whose hash is what a dispatched mail carries.
		owner, err := database.Users().GetByEmail(context.Background(), addr)
		if err != nil {
			t.Fatalf("load owner: %v", err)
		}
		rawToken, tokenHash, err := crypto.GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken: %v", err)
		}
		now := time.Now().UTC()
		if err := database.VerificationTokens().Create(context.Background(), &db.VerificationToken{
			TokenHash: tokenHash[:],
			UserID:    owner.ID,
			ExpiresAt: now.Add(cfg.Password.VerificationTokenExpiry),
			CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed verification token: %v", err)
		}
		authSvc, err := auth.NewWithStore(*cfg, database, nil)
		if err != nil {
			t.Fatalf("auth.NewWithStore: %v", err)
		}
		verified, err := authSvc.VerifyEmail(context.Background(), auth.VerifyEmailRequest{Token: rawToken})
		if err != nil {
			t.Fatalf("VerifyEmail: %v", err)
		}
		if !verified.EmailVerified {
			t.Fatal("verification must mark the address")
		}
		// The account is claimed and the unverified link is gone before its next callback.
		requireLinkGone(t, database)

		sess, err := loginViaGoogle(t, svc, cfg)
		if sess != nil {
			t.Fatalf("session minted for %v after verification claimed the address", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireLinkGone(t, database)
	})

	t.Run("password reset claims the address and purges the link", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		if _, err := loginViaGoogle(t, svc, cfg); err != nil {
			t.Fatalf("unverified login = %v", err)
		}
		var rawToken string
		authSvc, err := auth.NewWithStore(*cfg, database, email.NewAsyncDispatcher(email.DispatcherConfig{
			DisableAsyncEmailDispatch: true,
			SendPasswordResetEmail: func(_ context.Context, payload email.PasswordResetEmailPayload) error {
				rawToken = payload.Token
				return nil
			},
		}, nil))
		if err != nil {
			t.Fatalf("auth.NewWithStore: %v", err)
		}
		if err := authSvc.RequestPasswordReset(context.Background(), auth.PasswordResetRequest{Email: addr}); err != nil {
			t.Fatalf("RequestPasswordReset: %v", err)
		}
		resetUser, err := authSvc.ResetPassword(context.Background(), auth.PasswordResetConfirmRequest{
			Token: rawToken, NewPassword: "CorrectHorseBattery9!",
		})
		if err != nil {
			t.Fatalf("ResetPassword: %v", err)
		}
		if !resetUser.EmailVerified {
			t.Fatal("password reset must mark the address verified")
		}
		requireLinkGone(t, database)

		sess, err := loginViaGoogle(t, svc, cfg)
		if sess != nil {
			t.Fatalf("session minted for %v after recovery claimed the address", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireLinkGone(t, database)
	})

	t.Run("oauth into an occupied address never binds", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		signupPassword(t, database, cfg, addr, "CorrectHorseBattery9!")
		sess, err := loginViaGoogle(t, svc, cfg)
		if sess != nil {
			t.Fatalf("session minted for %v; want none", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 0, 0)
	})

	t.Run("concurrent unverified links converge on one identity", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		inner := rawSvc.(*service)
		type outcome struct {
			user db.User
			err  error
		}
		outs := make([]outcome, 2)
		var wg sync.WaitGroup
		for i := range outs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				u, _, _, err := inner.linkOrCreate(context.Background(), "google", unverified(), "", nil)
				outs[i] = outcome{user: u, err: err}
			}(i)
		}
		wg.Wait()
		for i, o := range outs {
			if o.err != nil {
				t.Fatalf("goroutine %d: %v; want convergence", i, o.err)
			}
		}
		if outs[0].user.ID != outs[1].user.ID {
			t.Fatalf("converged users differ: %v vs %v", outs[0].user.ID, outs[1].user.ID)
		}
		requireIdentityRows(t, database, 1, 1, 0)
		links := database.ListOAuthAccounts()
		if len(links) != 1 {
			t.Fatalf("load links: got %d, want 1", len(links))
		}
		if links[0].Verified {
			t.Fatal("raced unverified links must stay unverified")
		}
	})
}

// TestUnverifiedLinkScope pins where an unverified link stops counting: it
// never merges by its email, never resolves a different provider's identity,
// and never backs an explicit ?link=true attach.
func TestUnverifiedLinkScope(t *testing.T) {
	t.Run("link email never merges into another account", func(t *testing.T) {
		const victim = "scoped-victim@example.test"
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-scoped", Email: victim,
		})
		// A verified local account owns the address; an unrelated unclaimed
		// account owns an unverified link that claims it.
		verifiedOwner := db.User{ID: uuid.New(), Email: victim, PasswordHash: "hash", EmailVerified: true}
		stale := db.User{ID: uuid.New(), Email: "stale@example.test", PasswordHash: "", EmailVerified: false}
		for _, u := range []db.User{verifiedOwner, stale} {
			if err := database.Users().Create(context.Background(), &u); err != nil {
				t.Fatalf("seed user: %v", err)
			}
		}
		link := db.OAuthAccount{ID: uuid.New(), UserID: stale.ID, ProviderID: "google",
			ProviderUserID: "sub-scoped", Email: victim}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("seed link: %v", err)
		}

		sess, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("login = %v", err)
		}
		if sess.UserID != stale.ID {
			t.Fatalf("session user = %v; want the link owner %v, never the verified %v", sess.UserID, stale.ID, verifiedOwner.ID)
		}
		owner, err := database.Users().GetByID(context.Background(), verifiedOwner.ID)
		if err != nil {
			t.Fatalf("load verified owner: %v", err)
		}
		if owner.PasswordHash != "hash" {
			t.Fatal("verified owner row was mutated by an unverified link")
		}
		requireIdentityRows(t, database, 2, 1, 1)
	})

	t.Run("link never resolves another provider's identity", func(t *testing.T) {
		const addr = "cross-provider@example.test"
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		google := &stubProvider{id: "google", info: &OAuthUser{ProviderID: "google", ProviderUserID: "shared-sub", Email: addr}}
		facebook := &stubProvider{id: "facebook", info: &OAuthUser{ProviderID: "facebook", ProviderUserID: "shared-sub", Email: addr}}
		svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg),
			map[string]Provider{"google": google, "facebook": facebook}, cfg)

		owner := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
			ProviderUserID: "shared-sub", Email: addr}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("seed link: %v", err)
		}

		state, cookie := mustInitiate(t, svc, cfg, "facebook")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "facebook", "code-1", state, db.SessionTypeCookie)
		if sess != nil {
			t.Fatalf("session minted for %v through the google link", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 1, 0)
	})

	t.Run("link intent rejects an unverified provider email", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-link-intent", Email: "attacker@example.test",
		})
		owner := db.User{ID: uuid.New(), Email: "signed-in@example.test", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawSession, err := mustNewSessionService(t, database, cfg).
			CreateSession(context.Background(), owner.ID, owner.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
		rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if sess != nil {
			t.Fatalf("session minted for %v; want rejection", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 0, 1)
	})

	t.Run("link intent rejects an unstorable provider email", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-link-invalid", Email: "not-an-address",
			EmailVerified: true,
		})
		owner := db.User{ID: uuid.New(), Email: "signed-in@example.test", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawSession, err := mustNewSessionService(t, database, cfg).
			CreateSession(context.Background(), owner.ID, owner.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
		rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
		if _, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie); err == nil {
			t.Fatal("expected an unstorable provider email to be rejected")
		}
		requireIdentityRows(t, database, 1, 0, 1)
	})
}
