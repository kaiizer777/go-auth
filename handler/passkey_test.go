package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/passkey"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

func setupPasskeyHandlerTest(t *testing.T) (*Handler, db.Store, *db.User, string) {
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
	h := New(
		cfg,
		nil,
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
		WithPasskeyService(pkSvc),
	)
	user := &db.User{
		ID:        uuid.New(),
		Email:     "bob@example.com",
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

func TestPreAuthSharedRoutes_MagicLinkAndPasskeyWithNilAuth(t *testing.T) {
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
	pkSvc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
	if err != nil {
		t.Fatalf("passkey.NewService: %v", err)
	}

	// New panics on a duplicate ServeMux pattern, so construction is the assertion.
	h := New(cfg, nil,
		WithMagicLinkService(&stubMagicLinkService{}),
		WithPasskeyService(pkSvc),
	)

	for _, path := range []string{"/auth/csrf", "/auth/email-link.js"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
	}
}

func TestPasskeyRoutes_AuthAndCSRF(t *testing.T) {
	t.Parallel()
	h, _, _, token := setupPasskeyHandlerTest(t)

	// Unauthenticated BeginRegistration must be rejected.
	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 for unauthenticated register/begin, got %d", rec.Code)
	}

	// Authenticated BeginRegistration with bearer token succeeds and sets Cache-Control: no-store.
	reqAuth := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/begin", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+token)
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated register/begin, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	if got := recAuth.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
}

func TestPasskeyRoutes_ListAndDelete(t *testing.T) {
	t.Parallel()
	h, store, user, token := setupPasskeyHandlerTest(t)

	cred := &db.WebAuthnCredential{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("cred-http-1"),
		PublicKey:    []byte("pk-http-1"),
		Name:         "YubiKey",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := store.WebAuthn().CreateCredential(context.Background(), cred); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	reqList := httptest.NewRequest(http.MethodGet, "/auth/passkeys", nil)
	reqList.Header.Set("Authorization", "Bearer "+token)
	recList := httptest.NewRecorder()
	h.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /auth/passkeys, got %d", recList.Code)
	}
	if got := recList.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("200 Cache-Control = %q, want no-store", got)
	}
	var body struct {
		Credentials []passkeyCredentialResponse `json:"credentials"`
	}
	if err := json.NewDecoder(recList.Body).Decode(&body); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(body.Credentials) != 1 || body.Credentials[0].Name != "YubiKey" {
		t.Fatalf("unexpected credentials: %+v", body.Credentials)
	}

	reqDel := httptest.NewRequest(http.MethodDelete, "/auth/passkeys/"+cred.ID.String(), nil)
	reqDel.Header.Set("Authorization", "Bearer "+token)
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for DELETE /auth/passkeys/{id}, got %d", recDel.Code)
	}
}

func TestPasskeyRoutes_LoginBegin(t *testing.T) {
	t.Parallel()
	h, _, _, _ := setupPasskeyHandlerTest(t)

	// Acquire pre-auth CSRF token.
	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.GetCSRFToken(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/csrf: %d", csrfRec.Code)
	}
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)

	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", bytes.NewBufferString(`{"email":"bob@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
	for _, c := range csrfRec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for login/begin, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
}

func TestPasskeyRoutes_BeginLogin_NoEnumeration(t *testing.T) {
	t.Parallel()
	h, _, _, _ := setupPasskeyHandlerTest(t)

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.GetCSRFToken(csrfRec, csrfReq)
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)

	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", bytes.NewBufferString(`{"email":"unknown@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
	for _, c := range csrfRec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for unknown email login/begin, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
}

func TestPasskeyRoutes_BeginLogin_BodyHardening(t *testing.T) {
	t.Parallel()
	h, _, _, _ := setupPasskeyHandlerTest(t)

	newBeginLoginReq := func(t *testing.T, body *bytes.Buffer) *http.Request {
		t.Helper()
		csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
		csrfRec := httptest.NewRecorder()
		h.GetCSRFToken(csrfRec, csrfReq)
		var csrfBody struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)

		var req *http.Request
		if body == nil {
			req = httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", nil)
		} else {
			req = httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", body)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
		for _, c := range csrfRec.Result().Cookies() {
			req.AddCookie(c)
		}
		return req
	}

	t.Run("unknown field rejected", func(t *testing.T) {
		req := newBeginLoginReq(t, bytes.NewBufferString(`{"email":"bob@example.com","role":"admin"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for unknown field, got %d: %s", rec.Code, rec.Body.String())
		}
		errResp := decodeResponseBody[autherr.Response](t, rec)
		if errResp.Code != autherr.CodeValidationError {
			t.Fatalf("expected CodeValidationError, got %s", errResp.Code)
		}
	})

	t.Run("empty body reaches service", func(t *testing.T) {
		req := newBeginLoginReq(t, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for empty-body login/begin, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestPasskeyRoutes_FinishInvalidPayloads(t *testing.T) {
	t.Parallel()
	h, _, _, token := setupPasskeyHandlerTest(t)

	reqReg := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register/finish", bytes.NewBufferString(`{}`))
	reqReg.Header.Set("Authorization", "Bearer "+token)
	reqReg.Header.Set("Content-Type", "application/json")
	recReg := httptest.NewRecorder()
	h.ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid register/finish, got %d: %s", recReg.Code, recReg.Body.String())
	}

	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.GetCSRFToken(csrfRec, csrfReq)
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)

	reqLogin := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/finish", bytes.NewBufferString(`{}`))
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
	for _, c := range csrfRec.Result().Cookies() {
		reqLogin.AddCookie(c)
	}
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid login/finish, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
}

func TestPasskeyHandler_CheckIPLimitNilResolver(t *testing.T) {
	limiter := ratelimit.NewLimiter(time.Minute, 1)
	defer limiter.Close()
	ph := NewPasskeyHandler(nil, nil, &config.Config{}, limiter, nil)

	req1 := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", nil)
	req1.RemoteAddr = "192.0.2.1:1234"
	rec1 := httptest.NewRecorder()
	if !ph.checkIPLimit(rec1, req1, "passkey_login_begin_ip:") {
		t.Fatal("expected first request to pass")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", nil)
	req2.RemoteAddr = "192.0.2.1:1234"
	rec2 := httptest.NewRecorder()
	if ph.checkIPLimit(rec2, req2, "passkey_login_begin_ip:") {
		t.Fatal("expected second request to be rate-limited even when ipResolver is nil")
	}
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/finish", nil)
	req3.RemoteAddr = "192.0.2.1:1234"
	rec3 := httptest.NewRecorder()
	if !ph.checkIPLimit(rec3, req3, "passkey_login_finish_ip:") {
		t.Fatal("expected a distinct step prefix to have its own quota")
	}
}

func TestPasskeyHandler_CheckIPLimitNilLimiter(t *testing.T) {
	ph := NewPasskeyHandler(nil, nil, &config.Config{}, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin", nil)
	if !ph.checkIPLimit(httptest.NewRecorder(), req, "passkey_login_begin_ip:") {
		t.Fatal("nil limiter must leave the endpoint unthrottled")
	}
}

type fakePasskeyService struct {
	beginLoginCalls int
	beginLoginEmail string
}

var _ passkey.Service = (*fakePasskeyService)(nil)

func (f *fakePasskeyService) BeginRegistration(context.Context, uuid.UUID) (*protocol.CredentialCreation, error) {
	return nil, nil
}

func (f *fakePasskeyService) FinishRegistration(context.Context, uuid.UUID, string, *http.Request) (*db.WebAuthnCredential, error) {
	return nil, nil
}

func (f *fakePasskeyService) BeginLogin(_ context.Context, email string) (*protocol.CredentialAssertion, error) {
	f.beginLoginCalls++
	f.beginLoginEmail = email
	return nil, autherr.New(autherr.CodeValidationError, "fake begin login failure", nil)
}

func (f *fakePasskeyService) FinishLogin(context.Context, *http.Request) (*db.User, error) {
	return nil, nil
}

func (f *fakePasskeyService) ListCredentials(context.Context, uuid.UUID) ([]*db.WebAuthnCredential, error) {
	return nil, nil
}

func (f *fakePasskeyService) DeleteCredential(context.Context, uuid.UUID, uuid.UUID, *http.Request) error {
	return nil
}

func TestPasskeyHandler_AcceptsServiceInterface(t *testing.T) {
	fake := &fakePasskeyService{}
	h := &Handler{}
	WithPasskeyService(fake)(h)
	if h.passkeySvc == nil {
		t.Fatal("WithPasskeyService must accept an interface implementation")
	}

	var typedNil *fakePasskeyService
	nilH := &Handler{}
	WithPasskeyService(typedNil)(nilH)
	if nilH.passkeySvc != nil {
		t.Fatal("WithPasskeyService must reject a typed-nil implementation")
	}

	ph := NewPasskeyHandler(fake, nil, &config.Config{}, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/login/begin",
		bytes.NewBufferString(`{"email":"user@example.com"}`))
	ph.BeginLogin(rec, req)
	if fake.beginLoginCalls != 1 {
		t.Fatalf("BeginLogin calls = %d; want 1", fake.beginLoginCalls)
	}
	if fake.beginLoginEmail != "user@example.com" {
		t.Fatalf("BeginLogin email = %q; want user@example.com", fake.beginLoginEmail)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("BeginLogin status = %d; want 400", rec.Code)
	}
}

func passkeyReqWithUser(
	method, path string, userID uuid.UUID,
) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
	return req.WithContext(ctx)
}

func newDirectPasskeyHandler(
	t *testing.T, opts ...PasskeyOption,
) (*PasskeyHandler, uuid.UUID, uuid.UUID) {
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
	pkSvc, err := passkey.NewService(cfg.WebAuthn, store, nil, nil, auditSvc)
	if err != nil {
		t.Fatalf("passkey.NewService: %v", err)
	}
	userID := uuid.New()
	user := &db.User{
		ID:        userID,
		Email:     "direct@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), user); err != nil {
		t.Fatalf("Users().Create: %v", err)
	}
	secondUserID := uuid.New()
	secondUser := &db.User{
		ID:        secondUserID,
		Email:     "direct2@example.com",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.Users().Create(context.Background(), secondUser); err != nil {
		t.Fatalf("Users().Create second: %v", err)
	}
	ph := NewPasskeyHandler(
		pkSvc, nil, &cfg, nil, nil, opts...)
	return ph, userID, secondUserID
}

func TestPasskeyHandler_BeginRegistration_ExhaustedIPLimiter(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req1.RemoteAddr = "192.0.2.10:4000"
	rec1 := httptest.NewRecorder()
	ph.BeginRegistration(rec1, req1)
	if rec1.Code == http.StatusTooManyRequests {
		t.Fatal("first request must pass the IP tier")
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req2.RemoteAddr = "192.0.2.10:4000"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_BeginRegistration_IPLimiterDifferentPortNilResolver(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req1.RemoteAddr = "192.0.2.55:4000"
	rec1 := httptest.NewRecorder()
	ph.BeginRegistration(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf(
			"first request must pass, got %d: %s",
			rec1.Code, rec1.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req2.RemoteAddr = "192.0.2.55:4001"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_FinishRegistration_ExhaustedUserLimiter(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/finish", userID)
	req1.RemoteAddr = "192.0.2.20:4000"
	rec1 := httptest.NewRecorder()
	ph.FinishRegistration(rec1, req1)
	if rec1.Code == http.StatusTooManyRequests {
		t.Fatal("first request must pass the user tier")
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/finish", userID)
	req2.RemoteAddr = "192.0.2.20:4000"
	rec2 := httptest.NewRecorder()
	ph.FinishRegistration(rec2, req2)
	// 429 (not the service's invalid-payload error) proves the
	// service was not reached on the denied request.
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
}

func TestPasskeyHandler_RegistrationCeremony_LimitersMaxOne(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter, PasskeyRegisterIP: ipLimiter}))

	unauthReq := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/register/finish", nil)
	unauthReq.RemoteAddr = "192.0.2.60:4000"
	unauthRec := httptest.NewRecorder()
	ph.FinishRegistration(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated finish = %d, want 401", unauthRec.Code)
	}

	beginReq := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	beginReq.RemoteAddr = "192.0.2.60:4000"
	beginRec := httptest.NewRecorder()
	ph.BeginRegistration(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf(
			"first begin = %d, want 200: %s",
			beginRec.Code, beginRec.Body.String())
	}

	finishReq := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/finish", userID)
	finishReq.RemoteAddr = "192.0.2.60:4000"
	finishRec := httptest.NewRecorder()
	ph.FinishRegistration(finishRec, finishReq)
	if finishRec.Code == http.StatusTooManyRequests {
		t.Fatal("finish after begin must not be rate-limited")
	}

	finish2Req := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/finish", userID)
	finish2Req.RemoteAddr = "192.0.2.60:4000"
	finish2Rec := httptest.NewRecorder()
	ph.FinishRegistration(finish2Rec, finish2Req)
	if finish2Rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second finish = %d, want 429", finish2Rec.Code)
	}
	if got := finish2Rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("second finish Cache-Control = %q, want no-store", got)
	}

	begin2Req := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	begin2Req.RemoteAddr = "192.0.2.60:4000"
	begin2Rec := httptest.NewRecorder()
	ph.BeginRegistration(begin2Rec, begin2Req)
	if begin2Rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second begin = %d, want 429", begin2Rec.Code)
	}
	if got := begin2Rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("second begin Cache-Control = %q, want no-store", got)
	}
}

func TestPasskeyHandler_LoginCeremony_LimitersMaxOne(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, _, _ := newDirectPasskeyHandler(t)
	ph.ipLimiter = ipLimiter

	beginReq := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/login/begin", nil)
	beginReq.RemoteAddr = "192.0.2.70:4000"
	beginRec := httptest.NewRecorder()
	ph.BeginLogin(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("first begin = %d, want 200: %s",
			beginRec.Code, beginRec.Body.String())
	}

	finishReq := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/login/finish",
		bytes.NewBufferString(`{}`))
	finishReq.RemoteAddr = "192.0.2.70:4000"
	finishRec := httptest.NewRecorder()
	ph.FinishLogin(finishRec, finishReq)
	if finishRec.Code == http.StatusTooManyRequests {
		t.Fatal("finish after begin must not be rate-limited")
	}

	finish2Req := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/login/finish",
		bytes.NewBufferString(`{}`))
	finish2Req.RemoteAddr = "192.0.2.70:4000"
	finish2Rec := httptest.NewRecorder()
	ph.FinishLogin(finish2Rec, finish2Req)
	if finish2Rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second finish = %d, want 429", finish2Rec.Code)
	}

	begin2Req := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/login/begin", nil)
	begin2Req.RemoteAddr = "192.0.2.70:4000"
	begin2Rec := httptest.NewRecorder()
	ph.BeginLogin(begin2Rec, begin2Req)
	if begin2Rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second begin = %d, want 429", begin2Rec.Code)
	}
}

func TestPasskeyHandler_BeginRegistration_IPLimiterKeyedByIP(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, secondUserID := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req1.RemoteAddr = "192.0.2.50:4000"
	rec1 := httptest.NewRecorder()
	ph.BeginRegistration(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf(
			"first request must pass, got %d: %s",
			rec1.Code, rec1.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", secondUserID)
	req2.RemoteAddr = "192.0.2.50:4000"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_BeginRegistration_IPLimiterAllowsNewIP(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req1.RemoteAddr = "192.0.2.51:4000"
	rec1 := httptest.NewRecorder()
	ph.BeginRegistration(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf(
			"first request must pass, got %d: %s",
			rec1.Code, rec1.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req2.RemoteAddr = "192.0.2.52:4000"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf(
			"new IP must pass, got %d: %s",
			rec2.Code, rec2.Body.String())
	}
}

func TestPasskeyHandler_BeginRegistration_UserLimiterKeyedByUser(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ph, userID, secondUserID := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req1.RemoteAddr = "192.0.2.53:4000"
	rec1 := httptest.NewRecorder()
	ph.BeginRegistration(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf(
			"first request must pass, got %d: %s",
			rec1.Code, rec1.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", secondUserID)
	req2.RemoteAddr = "192.0.2.53:4000"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf(
			"different user must pass, got %d: %s",
			rec2.Code, rec2.Body.String())
	}

	req3 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req3.RemoteAddr = "192.0.2.54:4000"
	rec3 := httptest.NewRecorder()
	ph.BeginRegistration(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", rec3.Code, rec3.Body.String())
	}
	if got := rec3.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec3.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_ListCredentialsNoStore(t *testing.T) {
	ph := NewPasskeyHandler(nil, nil, &config.Config{}, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/auth/passkeys", nil)
	rec := httptest.NewRecorder()
	ph.ListCredentials(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("401 Cache-Control = %q, want no-store", got)
	}
}

func TestPasskeyHandler_RegisterUnauthenticatedConsumesNoQuota(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter, PasskeyRegisterIP: ipLimiter}))

	req := httptest.NewRequest(
		http.MethodPost, "/auth/passkeys/register/begin", nil)
	req.RemoteAddr = "192.0.2.30:4000"
	rec := httptest.NewRecorder()
	ph.BeginRegistration(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	req2 := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	req2.RemoteAddr = "192.0.2.30:4000"
	rec2 := httptest.NewRecorder()
	ph.BeginRegistration(rec2, req2)
	if rec2.Code == http.StatusTooManyRequests {
		t.Fatal("unauthenticated request must consume no quota")
	}
}

func passkeyDeleteReqWithUser(
	userID uuid.UUID, id string,
) *http.Request {
	req := passkeyReqWithUser(
		http.MethodDelete, "/auth/passkeys/"+id, userID)
	req.SetPathValue("id", id)
	return req
}

func TestPasskeyHandler_ListCredentials_ExhaustedIPLimiter(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	req1.RemoteAddr = "192.0.2.80:4000"
	rec1 := httptest.NewRecorder()
	ph.ListCredentials(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first list = %d, want 200: %s",
			rec1.Code, rec1.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	req2.RemoteAddr = "192.0.2.80:4000"
	rec2 := httptest.NewRecorder()
	ph.ListCredentials(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s",
			rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_ListCredentials_ExhaustedUserLimiter(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ph, userID, secondUserID := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter}))

	req1 := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	req1.RemoteAddr = "192.0.2.81:4000"
	rec1 := httptest.NewRecorder()
	ph.ListCredentials(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first list = %d, want 200: %s",
			rec1.Code, rec1.Body.String())
	}

	otherReq := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", secondUserID)
	otherReq.RemoteAddr = "192.0.2.81:4000"
	otherRec := httptest.NewRecorder()
	ph.ListCredentials(otherRec, otherReq)
	if otherRec.Code != http.StatusOK {
		t.Fatalf("other user list = %d, want 200: %s",
			otherRec.Code, otherRec.Body.String())
	}

	req2 := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	req2.RemoteAddr = "192.0.2.81:4001"
	rec2 := httptest.NewRecorder()
	ph.ListCredentials(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s",
			rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_DeleteCredential_ExhaustedIPLimiter(t *testing.T) {
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegisterIP: ipLimiter}))

	req1 := passkeyDeleteReqWithUser(userID, uuid.NewString())
	req1.RemoteAddr = "192.0.2.82:4000"
	rec1 := httptest.NewRecorder()
	ph.DeleteCredential(rec1, req1)
	if rec1.Code == http.StatusTooManyRequests ||
		rec1.Code == http.StatusUnauthorized {
		t.Fatalf("first delete = %d, want limiter pass",
			rec1.Code)
	}

	req2 := passkeyDeleteReqWithUser(userID, "not-a-uuid")
	req2.RemoteAddr = "192.0.2.82:4000"
	rec2 := httptest.NewRecorder()
	ph.DeleteCredential(rec2, req2)
	// 429 instead of 400 proves the limiter runs before UUID parsing.
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s",
			rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_DeleteCredential_ExhaustedUserLimiter(t *testing.T) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ph, userID, secondUserID := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter}))

	req1 := passkeyDeleteReqWithUser(userID, uuid.NewString())
	req1.RemoteAddr = "192.0.2.83:4000"
	rec1 := httptest.NewRecorder()
	ph.DeleteCredential(rec1, req1)
	if rec1.Code == http.StatusTooManyRequests ||
		rec1.Code == http.StatusUnauthorized {
		t.Fatalf("first delete = %d, want limiter pass",
			rec1.Code)
	}

	otherReq := passkeyDeleteReqWithUser(
		secondUserID, uuid.NewString())
	otherReq.RemoteAddr = "192.0.2.83:4000"
	otherRec := httptest.NewRecorder()
	ph.DeleteCredential(otherRec, otherReq)
	if otherRec.Code == http.StatusTooManyRequests {
		t.Fatal("different user must have its own quota")
	}

	req2 := passkeyDeleteReqWithUser(userID, uuid.NewString())
	req2.RemoteAddr = "192.0.2.84:4000"
	rec2 := httptest.NewRecorder()
	ph.DeleteCredential(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s",
			rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}
	if got := rec2.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestPasskeyHandler_ListDeleteUnauthenticatedConsumesNoQuota(
	t *testing.T,
) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter, PasskeyRegisterIP: ipLimiter}))

	unauthList := httptest.NewRequest(
		http.MethodGet, "/auth/passkeys", nil)
	unauthList.RemoteAddr = "192.0.2.85:4000"
	unauthListRec := httptest.NewRecorder()
	ph.ListCredentials(unauthListRec, unauthList)
	if unauthListRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d, want 401",
			unauthListRec.Code)
	}

	unauthDelete := httptest.NewRequest(
		http.MethodDelete, "/auth/passkeys/"+uuid.NewString(), nil)
	unauthDelete.RemoteAddr = "192.0.2.85:4000"
	unauthDeleteRec := httptest.NewRecorder()
	ph.DeleteCredential(unauthDeleteRec, unauthDelete)
	if unauthDeleteRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated delete = %d, want 401",
			unauthDeleteRec.Code)
	}
	if got := unauthDeleteRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("401 Cache-Control = %q, want no-store", got)
	}

	listReq := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	listReq.RemoteAddr = "192.0.2.85:4000"
	listRec := httptest.NewRecorder()
	ph.ListCredentials(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("authenticated list after unauth = %d, want 200: %s",
			listRec.Code, listRec.Body.String())
	}

	deleteReq := passkeyDeleteReqWithUser(
		userID, uuid.NewString())
	deleteReq.RemoteAddr = "192.0.2.85:4000"
	deleteRec := httptest.NewRecorder()
	ph.DeleteCredential(deleteRec, deleteReq)
	if deleteRec.Code == http.StatusTooManyRequests {
		t.Fatal("unauthenticated requests must consume no quota")
	}
}

func TestPasskeyHandler_ListDeleteQuotasIndependentFromRegister(
	t *testing.T,
) {
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer userLimiter.Close()
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer ipLimiter.Close()
	ph, userID, _ := newDirectPasskeyHandler(t,
		WithPasskeyHandlerRateLimiters(ratelimit.RateLimiters{PasskeyRegister: userLimiter, PasskeyRegisterIP: ipLimiter}))

	beginReq := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	beginReq.RemoteAddr = "192.0.2.86:4000"
	beginRec := httptest.NewRecorder()
	ph.BeginRegistration(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("register begin = %d, want 200: %s",
			beginRec.Code, beginRec.Body.String())
	}

	listReq := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	listReq.RemoteAddr = "192.0.2.86:4000"
	listRec := httptest.NewRecorder()
	ph.ListCredentials(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list after register = %d, want 200: %s",
			listRec.Code, listRec.Body.String())
	}

	deleteReq := passkeyDeleteReqWithUser(
		userID, uuid.NewString())
	deleteReq.RemoteAddr = "192.0.2.86:4000"
	deleteRec := httptest.NewRecorder()
	ph.DeleteCredential(deleteRec, deleteReq)
	if deleteRec.Code == http.StatusTooManyRequests ||
		deleteRec.Code == http.StatusUnauthorized {
		t.Fatalf("delete after register/list = %d, want limiter pass",
			deleteRec.Code)
	}

	secondBegin := passkeyReqWithUser(
		http.MethodPost, "/auth/passkeys/register/begin", userID)
	secondBegin.RemoteAddr = "192.0.2.86:4000"
	secondBeginRec := httptest.NewRecorder()
	ph.BeginRegistration(secondBeginRec, secondBegin)
	if secondBeginRec.Code != http.StatusTooManyRequests {
		t.Fatalf("second register begin = %d, want 429",
			secondBeginRec.Code)
	}

	secondList := passkeyReqWithUser(
		http.MethodGet, "/auth/passkeys", userID)
	secondList.RemoteAddr = "192.0.2.86:4000"
	secondListRec := httptest.NewRecorder()
	ph.ListCredentials(secondListRec, secondList)
	if secondListRec.Code != http.StatusTooManyRequests {
		t.Fatalf("second list = %d, want 429",
			secondListRec.Code)
	}

	secondDelete := passkeyDeleteReqWithUser(
		userID, uuid.NewString())
	secondDelete.RemoteAddr = "192.0.2.86:4000"
	secondDeleteRec := httptest.NewRecorder()
	ph.DeleteCredential(secondDeleteRec, secondDelete)
	if secondDeleteRec.Code != http.StatusTooManyRequests {
		t.Fatalf("second delete = %d, want 429",
			secondDeleteRec.Code)
	}
}

func TestPasskeyHandler_ListDeleteNilLimitersUnthrottled(
	t *testing.T,
) {
	ph, userID, _ := newDirectPasskeyHandler(t)

	for range 2 {
		req := passkeyReqWithUser(
			http.MethodGet, "/auth/passkeys", userID)
		req.RemoteAddr = "192.0.2.87:4000"
		rec := httptest.NewRecorder()
		ph.ListCredentials(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d, want 200: %s",
				rec.Code, rec.Body.String())
		}
	}

	for range 2 {
		req := passkeyDeleteReqWithUser(
			userID, uuid.NewString())
		req.RemoteAddr = "192.0.2.87:4000"
		rec := httptest.NewRecorder()
		ph.DeleteCredential(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatal("nil limiters must leave delete unthrottled")
		}
	}
}
