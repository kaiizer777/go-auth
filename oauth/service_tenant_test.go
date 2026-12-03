package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/session"
)

// loginMicrosoft drives one callback through the real linking decision tree with
// the given Microsoft identity and returns the minted session.
func loginMicrosoft(t *testing.T, store db.Store, cfg *config.Config, info *OAuthUser) *session.Session {
	t.Helper()
	svc := mustNewServiceWithProviders(t, store, mustNewSessionService(t, store, cfg),
		map[string]Provider{"microsoft": &stubProvider{id: "microsoft", info: info}}, cfg)
	state, cookie := mustInitiate(t, svc, cfg, "microsoft")
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
	req.AddCookie(cookie)

	sess, _, _, err := svc.HandleCallback(context.Background(), httptest.NewRecorder(), req, "microsoft", "code", state, db.SessionTypeCookie)
	if err != nil {
		t.Fatalf("HandleCallback for tenant %q: %v", info.ProviderTenantID, err)
	}
	if sess == nil {
		t.Fatalf("no session for tenant %q", info.ProviderTenantID)
	}
	return sess
}

// TestLinkOrCreateQualifiesIdentityByTenant is the regression test for #72: a
// Microsoft sub is pairwise, so the same sub presented by two tenants must
// resolve to two distinct accounts and never cross over.
func TestLinkOrCreateQualifiesIdentityByTenant(t *testing.T) {
	t.Parallel()
	store := serviceTestStore(t)
	cfg := serviceTestConfig()

	const sharedSub = "pairwise-shared-sub"
	tenants := []struct {
		tenant string
		email  string
	}{
		{tenant: "tenant-a", email: "tenant-a@example.com"},
		{tenant: "tenant-b", email: "tenant-b@example.com"},
	}

	owners := make(map[string]uuid.UUID, len(tenants))
	for _, tt := range tenants {
		sess := loginMicrosoft(t, store, cfg, &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: tt.tenant,
			ProviderUserID:   sharedSub,
			Email:            tt.email,
			EmailVerified:    true,
		})
		owners[tt.tenant] = sess.UserID
	}
	if owners["tenant-a"] == owners["tenant-b"] {
		t.Fatalf("two tenants presenting sub %q resolved the same account %s", sharedSub, owners["tenant-a"])
	}

	if n := store.CountOAuthAccounts(); n != 2 {
		t.Fatalf("oauth links = %d; want one per tenant", n)
	}
	for _, tt := range tenants {
		link, err := store.OAuthAccounts().GetByProvider(context.Background(), "microsoft", tt.tenant, sharedSub)
		if err != nil {
			t.Fatalf("load link for %q: %v", tt.tenant, err)
		}
		if link.UserID != owners[tt.tenant] {
			t.Fatalf("link %q owner = %s; want %s", tt.tenant, link.UserID, owners[tt.tenant])
		}
	}

	// A repeat login must resolve its own tenant's account, not the neighbour's.
	for _, tt := range tenants {
		sess := loginMicrosoft(t, store, cfg, &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: tt.tenant,
			ProviderUserID:   sharedSub,
			Email:            tt.email,
			EmailVerified:    true,
		})
		if sess.UserID != owners[tt.tenant] {
			t.Fatalf("repeat login in %s resolved %s; want %s", tt.tenant, sess.UserID, owners[tt.tenant])
		}
	}
	if n := store.CountOAuthAccounts(); n != 2 {
		t.Fatalf("oauth links after repeat logins = %d; want 2", n)
	}
}

// TestOIDFallbackIsTenantScoped pins the legacy fallback: a row keyed by oid in
// one tenant must not be reachable, migrated, or signed in from another.
func TestOIDFallbackIsTenantScoped(t *testing.T) {
	t.Parallel()
	store := serviceTestStore(t)
	cfg := serviceTestConfig()
	ctx := context.Background()

	const sharedOID = "shared-directory-oid"
	owner := db.User{ID: uuid.New(), Email: "tenant-a@example.com", EmailVerified: true}
	if err := store.Users().Create(ctx, &owner); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	legacy := db.OAuthAccount{
		ID:               uuid.New(),
		UserID:           owner.ID,
		ProviderID:       "microsoft",
		ProviderTenantID: "tenant-a",
		ProviderUserID:   sharedOID,
		Email:            owner.Email,
		Verified:         true,
	}
	if err := store.OAuthAccounts().Create(ctx, &legacy); err != nil {
		t.Fatalf("create legacy link: %v", err)
	}

	sess := loginMicrosoft(t, store, cfg, &OAuthUser{
		ProviderID:       "microsoft",
		ProviderTenantID: "tenant-b",
		ProviderUserID:   "tenant-b-sub",
		Email:            "tenant-b@example.com",
		EmailVerified:    true,
		RawClaims:        map[string]any{"sub": "tenant-b-sub", "oid": sharedOID},
	})
	if sess.UserID == owner.ID {
		t.Fatal("tenant B resolved tenant A's account through the oid fallback")
	}

	preserved, err := store.GetOAuthAccountByID(legacy.ID)
	if err != nil {
		t.Fatalf("load legacy link: %v", err)
	}
	if preserved.ProviderUserID != sharedOID || preserved.UserID != owner.ID {
		t.Fatalf("legacy link mutated to (%q, %s); want (%q, %s)", preserved.ProviderUserID, preserved.UserID, sharedOID, owner.ID)
	}

	if _, err := store.OAuthAccounts().GetByProvider(ctx, "microsoft", "tenant-b", "tenant-b-sub"); err != nil {
		t.Fatalf("tenant B link missing (%v); want its own identity", err)
	}
}

// TestUntrustedTenantEvictionIsTenantScoped pins the #75 gate under the new key:
// the row deleted for an untrusted tenant is the one that tenant owns, never a
// same-subject row belonging to another tenant.
func TestUntrustedTenantEvictionIsTenantScoped(t *testing.T) {
	t.Parallel()
	store := serviceTestStore(t)
	cfg := serviceTestConfig()
	ctx := context.Background()

	const sharedSub = "pairwise-shared-sub"
	owner := db.User{ID: uuid.New(), Email: "tenant-a@example.com", EmailVerified: true}
	if err := store.Users().Create(ctx, &owner); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	trusted := db.OAuthAccount{
		ID:               uuid.New(),
		UserID:           owner.ID,
		ProviderID:       "microsoft",
		ProviderTenantID: "tenant-a",
		ProviderUserID:   sharedSub,
		Email:            owner.Email,
		Verified:         true,
	}
	if err := store.OAuthAccounts().Create(ctx, &trusted); err != nil {
		t.Fatalf("create link: %v", err)
	}
	tenantBOwner := db.User{ID: uuid.New(), Email: "tenant-b@example.com", EmailVerified: true}
	if err := store.Users().Create(ctx, &tenantBOwner); err != nil {
		t.Fatalf("create tenant B owner: %v", err)
	}
	untrustedRow := db.OAuthAccount{
		ID:               uuid.New(),
		UserID:           tenantBOwner.ID,
		ProviderID:       "microsoft",
		ProviderTenantID: "tenant-b",
		ProviderUserID:   sharedSub,
		Email:            tenantBOwner.Email,
		Verified:         true,
	}
	if err := store.OAuthAccounts().Create(ctx, &untrustedRow); err != nil {
		t.Fatalf("create tenant B link: %v", err)
	}

	svc := mustNewServiceWithProviders(t, store, mustNewSessionService(t, store, cfg), map[string]Provider{"microsoft": &stubProvider{
		id: "microsoft",
		info: &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-b",
			ProviderUserID:   sharedSub,
			Email:            owner.Email,
			EmailVerified:    true,
			RawClaims:        map[string]any{"untrusted_tenant": true},
		},
	}}, cfg)
	state, cookie := mustInitiate(t, svc, cfg, "microsoft")
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
	req.AddCookie(cookie)

	sess, _, _, err := svc.HandleCallback(ctx, httptest.NewRecorder(), req, "microsoft", "code", state, db.SessionTypeCookie)
	if sess != nil {
		t.Fatalf("session issued for an untrusted tenant: %+v", sess)
	}
	if !errors.Is(err, autherr.ErrOAuthTenantInvalid) {
		t.Fatalf("expected ErrOAuthTenantInvalid, got %v", err)
	}

	if _, err := store.OAuthAccounts().GetByProvider(ctx, "microsoft", "tenant-b", sharedSub); err == nil {
		t.Fatal("tenant B link still exists; an untrusted tenant must lose the row it owns")
	}

	if _, err := store.OAuthAccounts().GetByProvider(ctx, "microsoft", "tenant-a", sharedSub); err != nil {
		t.Fatalf("tenant A link missing (%v); an untrusted tenant must not delete another tenant's row", err)
	}
}
