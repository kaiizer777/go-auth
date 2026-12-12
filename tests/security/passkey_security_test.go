package security_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/handler"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/session"
)

func setupPasskeySecurityApp(t *testing.T) (*handler.Handler, db.Store, *db.User, string) {
	t.Helper()
	store := memstore.New()
	cfg := config.DefaultConfig()
	cfg.WebAuthn = config.WebAuthnConfig{
		Enabled:          true,
		RPID:             "localhost",
		RPDisplayName:    "Test App",
		RPOrigins:        []string{"http://localhost:8080"},
		ChallengeTTL:     5 * time.Minute,
		UserVerification: "preferred",
	}
	auditSvc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	pkSvc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
	if err != nil {
		t.Fatalf("passkey.NewService: %v", err)
	}
	h := handler.New(
		cfg,
		nil,
		handler.WithStore(store),
		handler.WithSessionService(sessSvc),
		handler.WithSessionHandler(handler.NewSessionHandler(sessSvc, &cfg)),
		handler.WithPasskeyService(pkSvc),
	)
	user := &db.User{
		ID:        uuid.New(),
		Email:     "sec-passkey@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("Users().Create: %v", err)
	}
	_, token, err := sessSvc.CreateSession(context.Background(), user.ID, user.CredentialVersion, db.SessionTypeBearer, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return h, store, user, token
}

func TestSecurityPasskeyLogZeroLeak(t *testing.T) {
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(sink, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h, store, user, token := setupPasskeySecurityApp(t)

	cred := &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("super-secret-cred-id"),
		PublicKey:    []byte("super-secret-public-key-bytes"),
		Name:         "YubiKey",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := store.WebAuthn().CreateCredential(context.Background(), cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	reqBegin := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/begin", nil)
	reqBegin.Header.Set("Authorization", "Bearer "+token)
	recBegin := httptest.NewRecorder()
	h.ServeHTTP(recBegin, reqBegin)
	if recBegin.Code != http.StatusOK {
		t.Fatalf("register/begin: %d", recBegin.Code)
	}

	reqDel := httptest.NewRequest(http.MethodDelete, "/auth/passkeys/"+cred.ID.String(), nil)
	reqDel.Header.Set("Authorization", "Bearer "+token)
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("delete passkey: %d", recDel.Code)
	}

	logs := sink.String()
	for _, forbidden := range []string{
		token,
		"super-secret-cred-id",
		"super-secret-public-key-bytes",
		"sec-passkey@example.com",
	} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("sensitive value %q leaked in slog output", forbidden)
		}
	}
}

func TestSecurityPasskeyAuthAndAntiEnumeration(t *testing.T) {
	t.Parallel()
	h, _, _, _ := setupPasskeySecurityApp(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/auth/passkeys/register/begin"},
		{http.MethodPost, "/auth/passkeys/register/finish"},
		{http.MethodGet, "/auth/passkeys"},
		{http.MethodDelete, "/auth/passkeys/" + uuid.New().String()},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: expected 401/403 without auth, got %d", tc.method, tc.path, rec.Code)
		}
	}

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.GetCSRFToken(csrfRec, csrfReq)
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)

	for _, email := range []string{"sec-passkey@example.com", "nonexistent@example.com"} {
		req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", bytes.NewBufferString(`{"email":"`+email+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
		for _, c := range csrfRec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login/begin for %s: expected 200, got %d", email, rec.Code)
		}
	}
}
