package passkey

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/memstore"
)

func testWebAuthnConfig() config.WebAuthnConfig {
	return config.WebAuthnConfig{
		Enabled:          true,
		RPID:             "localhost",
		RPDisplayName:    "Test App",
		RPOrigins:        []string{"http://localhost:8080"},
		ChallengeTTL:     5 * time.Minute,
		UserVerification: "preferred",
	}
}

func newTestService(t *testing.T, h *hooks.Hooks) (*Service, db.Store, *db.User) {
	t.Helper()
	store := memstore.New()
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	var dispatcher *hooks.Dispatcher
	if h != nil {
		dispatcher = hooks.NewDispatcher(*h, hooks.ModeBlocking, time.Second, nil)
	}
	svc, err := NewService(testWebAuthnConfig(), store, dispatcher, h, auditSvc)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	user := &db.User{
		ID:        uuid.New(),
		Email:     "alice@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("Users().Create: %v", err)
	}
	return svc, store, user
}

func TestNewService_Validation(t *testing.T) {
	t.Parallel()
	if _, err := NewService(testWebAuthnConfig(), nil, nil, nil, nil); err == nil {
		t.Fatal("expected error for nil store")
	}
	badCfg := testWebAuthnConfig()
	badCfg.RPID = ""
	if _, err := NewService(badCfg, memstore.New(), nil, nil, nil); err == nil {
		t.Fatal("expected error for empty RPID")
	}
}

func TestBeginRegistration(t *testing.T) {
	t.Parallel()
	svc, _, user := newTestService(t, nil)
	ctx := context.Background()

	if _, err := svc.BeginRegistration(ctx, uuid.Nil); err == nil {
		t.Fatal("expected error for nil userID")
	}

	opts, err := svc.BeginRegistration(ctx, user.ID)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if opts == nil || opts.Response.Challenge == nil {
		t.Fatal("expected non-nil credential creation options with challenge")
	}
	if opts.Response.RelyingParty.ID != "localhost" {
		t.Fatalf("unexpected RPID: %s", opts.Response.RelyingParty.ID)
	}
}

func TestBeginLogin_NoEnumeration(t *testing.T) {
	t.Parallel()
	svc, _, _ := newTestService(t, nil)
	ctx := context.Background()

	optsUnknown, err := svc.BeginLogin(ctx, "nobody@example.com")
	if err != nil {
		t.Fatalf("BeginLogin unknown email: %v", err)
	}
	if optsUnknown == nil || optsUnknown.Response.Challenge == nil {
		t.Fatal("expected challenge for unknown email")
	}

	optsDiscoverable, err := svc.BeginLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginLogin discoverable: %v", err)
	}
	if optsDiscoverable == nil || optsDiscoverable.Response.Challenge == nil {
		t.Fatal("expected challenge for discoverable login")
	}
}

func TestListAndDeleteCredentials(t *testing.T) {
	t.Parallel()
	var deletedCalled bool
	h := &hooks.Hooks{
		OnPasskeyDeleted: func(_ context.Context, ev hooks.Event) error {
			deletedCalled = true
			if ev.Provider != "passkey" {
				t.Errorf("unexpected provider: %s", ev.Provider)
			}
			return nil
		},
	}
	svc, store, user := newTestService(t, h)
	ctx := context.Background()

	cred := &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("cred-1"),
		PublicKey:    []byte("pk-1"),
		Name:         "MacBook",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := store.WebAuthn().CreateCredential(ctx, cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	list, err := svc.ListCredentials(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(list) != 1 || list[0].Name != "MacBook" {
		t.Fatalf("unexpected credentials list: %+v", list)
	}

	req := httptest.NewRequest(http.MethodDelete, "/auth/passkeys/"+cred.ID.String(), nil)
	if err := svc.DeleteCredential(ctx, user.ID, cred.ID, req); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if !deletedCalled {
		t.Fatal("expected OnPasskeyDeleted hook to fire")
	}

	listAfter, err := svc.ListCredentials(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListCredentials after delete: %v", err)
	}
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 credentials, got %d", len(listAfter))
	}
}

func TestFinishInvalidPayloads(t *testing.T) {
	t.Parallel()
	svc, _, user := newTestService(t, nil)
	ctx := context.Background()

	reqReg := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/finish", bytes.NewBufferString(`{}`))
	if _, err := svc.FinishRegistration(ctx, user.ID, "key", reqReg); err == nil {
		t.Fatal("expected error for invalid registration payload")
	}

	reqLogin := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/finish", bytes.NewBufferString(`{}`))
	if _, err := svc.FinishLogin(ctx, reqLogin); err == nil {
		t.Fatal("expected error for invalid login payload")
	}
}

func TestChallengeReplayAndExpiry(t *testing.T) {
	t.Parallel()
	_, store, user := newTestService(t, nil)
	ctx := context.Background()

	now := time.Now().UTC()
	ch := &db.WebAuthnChallenge{
		ID:          uuid.New(),
		Challenge:   "test-challenge-replay",
		UserID:      &user.ID,
		Ceremony:    ceremonyRegistration,
		SessionData: []byte(`{}`),
		ExpiresAt:   now.Add(5 * time.Minute),
		CreatedAt:   now,
	}
	if err := store.WebAuthn().CreateChallenge(ctx, ch); err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	if _, err := store.WebAuthn().ConsumeChallenge(ctx, "test-challenge-replay", ceremonyRegistration, now); err != nil {
		t.Fatalf("first ConsumeChallenge: %v", err)
	}
	if _, err := store.WebAuthn().ConsumeChallenge(ctx, "test-challenge-replay", ceremonyRegistration, now); err == nil {
		t.Fatal("expected replay error on second ConsumeChallenge")
	}

	expired := &db.WebAuthnChallenge{
		ID:          uuid.New(),
		Challenge:   "test-challenge-expired",
		UserID:      &user.ID,
		Ceremony:    ceremonyLogin,
		SessionData: []byte(`{}`),
		ExpiresAt:   now.Add(-1 * time.Minute),
		CreatedAt:   now.Add(-6 * time.Minute),
	}
	if err := store.WebAuthn().CreateChallenge(ctx, expired); err != nil {
		t.Fatalf("CreateChallenge expired: %v", err)
	}
	if _, err := store.WebAuthn().ConsumeChallenge(ctx, "test-challenge-expired", ceremonyLogin, now); err == nil {
		t.Fatal("expected error for expired challenge")
	}
}

func TestDeleteCredential_CrossUserIsolation(t *testing.T) {
	t.Parallel()
	svc, store, userA := newTestService(t, nil)
	ctx := context.Background()

	userB := &db.User{
		ID:        uuid.New(),
		Email:     "bob@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(ctx, userB); err != nil {
		t.Fatalf("Users().Create userB: %v", err)
	}

	credA := &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       userA.ID,
		CredentialID: []byte("cred-a"),
		PublicKey:    []byte("pk-a"),
		Name:         "Alice Key",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := store.WebAuthn().CreateCredential(ctx, credA); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/auth/passkeys/"+credA.ID.String(), nil)
	if err := svc.DeleteCredential(ctx, userB.ID, credA.ID, req); err == nil {
		t.Fatal("expected error when userB deletes userA credential")
	}

	listA, err := svc.ListCredentials(ctx, userA.ID)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(listA) != 1 {
		t.Fatalf("expected userA credential to remain, got %d", len(listA))
	}
}

func TestUpdateSignCount_CloneWarning(t *testing.T) {
	t.Parallel()
	_, store, user := newTestService(t, nil)
	ctx := context.Background()

	cred := &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("cred-clone"),
		PublicKey:    []byte("pk-clone"),
		SignCount:    5,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := store.WebAuthn().CreateCredential(ctx, cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if err := store.WebAuthn().UpdateSignCount(ctx, cred.CredentialID, 3, true); err != nil {
		t.Fatalf("UpdateSignCount: %v", err)
	}
	creds, err := store.WebAuthn().ListCredentialsByUserID(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListCredentialsByUserID: %v", err)
	}
	if len(creds) != 1 || !creds[0].CloneWarning {
		t.Fatalf("expected CloneWarning=true, got %+v", creds)
	}
}

func TestBeginLogin_IndistinguishableOptions(t *testing.T) {
	store := memstore.New()
	svc, err := NewService(testWebAuthnConfig(), store, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()

	user := &db.User{ID: uuid.New(), Email: "known@example.com"}
	if err := store.Users().Create(ctx, user); err != nil {
		t.Fatalf("Users.Create: %v", err)
	}
	if err := store.WebAuthn().CreateCredential(ctx, &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("cred-known"),
		PublicKey:    []byte("pk"),
	}); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	knownOpts, err := svc.BeginLogin(ctx, "known@example.com")
	if err != nil {
		t.Fatalf("BeginLogin(known): %v", err)
	}
	unknownOpts, err := svc.BeginLogin(ctx, "unknown@example.com")
	if err != nil {
		t.Fatalf("BeginLogin(unknown): %v", err)
	}
	if len(knownOpts.Response.AllowedCredentials) != 0 || len(unknownOpts.Response.AllowedCredentials) != 0 {
		t.Fatalf("expected empty AllowedCredentials for both, got known=%d unknown=%d",
			len(knownOpts.Response.AllowedCredentials), len(unknownOpts.Response.AllowedCredentials))
	}
}

func TestFinishRegistration_RejectsLongNameBeforeChallenge(t *testing.T) {
	store := memstore.New()
	svc, err := NewService(testWebAuthnConfig(), store, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	longName := string(bytes.Repeat([]byte("a"), 129))
	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/finish", bytes.NewBufferString(`{}`))
	_, err = svc.FinishRegistration(context.Background(), uuid.New(), longName, req)
	if err == nil {
		t.Fatal("expected error for long passkey name")
	}
}
