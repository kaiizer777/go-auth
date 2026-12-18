package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

type emailCapture struct {
	verificationTokens chan string
	resetTokens        chan string
	verificationErr    error
	passwordResetErr   error
}

func newEmailCapture() *emailCapture {
	return &emailCapture{
		verificationTokens: make(chan string, 100),
		resetTokens:        make(chan string, 100),
	}
}

func (c *emailCapture) DispatchVerification(_ context.Context, payload email.VerificationEmailPayload) error {
	if c.verificationErr != nil {
		return c.verificationErr
	}
	c.verificationTokens <- payload.Token
	return nil
}

func (c *emailCapture) DispatchPasswordReset(_ context.Context, payload email.PasswordResetEmailPayload) error {
	if c.passwordResetErr != nil {
		return c.passwordResetErr
	}
	c.resetTokens <- payload.Token
	return nil
}

func (c *emailCapture) nextVerificationToken(t *testing.T) string {
	t.Helper()
	select {
	case tok := <-c.verificationTokens:
		return tok
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for verification token")
		return ""
	}
}

func (c *emailCapture) nextResetToken(t *testing.T) string {
	t.Helper()
	select {
	case tok := <-c.resetTokens:
		return tok
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reset token")
		return ""
	}
}

func testConfig() config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://test:test@localhost:5432/test"
	cfg.BaseURL = "http://localhost:8080"
	cfg.Argon2 = config.Argon2Config{
		Memory:      19456, // Fast RFC 9106 test floor
		Time:        2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	cfg.Password.MinLength = 8
	cfg.Password.MaxLength = 128
	cfg.Password.VerificationTokenExpiry = 30 * time.Minute
	cfg.Password.ResetTokenExpiry = 30 * time.Minute
	// Handler flows sign up and then log in without verifying; opt out of the
	// shipped default explicitly. Tests that need the gate set it to false.
	cfg.Password.DisableEmailVerification = true
	return cfg
}

func setupTestStore(t *testing.T) *memstore.Store {
	t.Helper()
	return memstore.New()
}

func setupTestEnv(t *testing.T, modifyCfg ...func(*config.Config)) (*memstore.Store, auth.Service, http.Handler, *emailCapture) {
	t.Helper()
	store := setupTestStore(t)
	cfg := testConfig()
	for _, fn := range modifyCfg {
		fn(&cfg)
	}
	capture := newEmailCapture()
	svc, err := auth.NewWithStore(cfg, store, capture)
	if err != nil {
		t.Fatalf("failed to create auth.Service: %v", err)
	}
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("failed to create session.Service: %v", err)
	}
	h := New(cfg, svc,
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
	)
	return store, svc, h, capture
}

func executeRequest(t *testing.T, h http.Handler, method, path string, body any, csrfHeader ...string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			bodyReader = bytes.NewReader(v)
		case string:
			bodyReader = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("failed to marshal request body: %v", err)
			}
			bodyReader = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions && method != http.MethodTrace {
		attachCSRFForTest(t, h, req, csrfHeader...)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// attachCSRFForTest fetches a CSRF pair via GET /auth/csrf and attaches it.
// Tests asserting CSRF rejection must build raw requests instead of using executeRequest.
// Pass the handler cfg's CSRFHeaderName when it differs from DefaultConfig.
func attachCSRFForTest(t *testing.T, h http.Handler, req *http.Request, csrfHeader ...string) {
	t.Helper()
	tokenReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	tokenRec := httptest.NewRecorder()
	h.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusOK {
		return
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(tokenRec.Body.Bytes(), &body); err != nil || body.CSRFToken == "" {
		return
	}
	headerName := config.DefaultConfig().CSRF.HeaderName
	if len(csrfHeader) > 0 && csrfHeader[0] != "" {
		headerName = csrfHeader[0]
	}
	for _, c := range tokenRec.Result().Cookies() {
		if c.Value == body.CSRFToken {
			req.AddCookie(c)
			req.Header.Set(headerName, body.CSRFToken)
			return
		}
	}
}

func decodeResponseBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var target T
	if err := json.NewDecoder(rec.Body).Decode(&target); err != nil {
		t.Fatalf("failed to decode response body %q: %v", rec.Body.String(), err)
	}
	return target
}

// Test 1: Password Min Length (< 8 runes -> 400 CodePasswordTooShort)
func TestPasswordMinLength(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	// 7 characters password
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "shortpass@example.com",
		Password: "short12",
	})

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}
	errResp := decodeResponseBody[autherr.Response](t, rec)
	if errResp.Code != autherr.CodePasswordTooShort {
		t.Errorf("expected code %s, got %s", autherr.CodePasswordTooShort, errResp.Code)
	}
}

// Test 2: Password Max Length (> 128 runes -> 400 CodePasswordTooLong)
func TestPasswordMaxLength(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	longPass := strings.Repeat("a", 129)
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "longpass@example.com",
		Password: longPass,
	})

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}
	errResp := decodeResponseBody[autherr.Response](t, rec)
	if errResp.Code != autherr.CodePasswordTooLong {
		t.Errorf("expected code %s, got %s", autherr.CodePasswordTooLong, errResp.Code)
	}
}

// Test 3: Unicode Code Points (8 emoji password -> accepted 200 OK)
func TestPasswordUnicodeCodePoints(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "emoji@example.com",
		Password: "😀😁😂😃😄😅😆😇",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d; body: %s", rec.Code, rec.Body.String())
	}
	resp := decodeResponseBody[MessageResponse](t, rec)
	wantMsg := "if this email is new, a verification link has been sent"
	if resp.Message != wantMsg {
		t.Errorf("expected message %q, got %q", wantMsg, resp.Message)
	}
}

// Test 4: Blocklist ("password" / "12345678" -> 400 CodePasswordTooCommon)
func TestPasswordBlocklist(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	for _, pass := range []string{"password", "12345678"} {
		rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
			Email:    fmt.Sprintf("blocklist_%s@example.com", pass),
			Password: pass,
		})

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("password %q: expected status 400, got %d", pass, rec.Code)
		}
		errResp := decodeResponseBody[autherr.Response](t, rec)
		if errResp.Code != autherr.CodePasswordTooCommon {
			t.Errorf("password %q: expected code %s, got %s", pass, autherr.CodePasswordTooCommon, errResp.Code)
		}
	}
}

// Test 5: No Forced Complexity (purely lowercase password -> accepted 200 OK)
func TestNoForcedComplexity(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "lowercase@example.com",
		Password: "purelylowercasepass",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

// Test 6: Email Format (invalid email -> 400 CodeInvalidEmail)
func TestEmailValidation(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	invalidEmails := []string{
		"notanemail",
		"user@nodot",
		"user @domain.com",
		"",
	}

	for _, badEmail := range invalidEmails {
		// Test on Signup
		recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
			Email:    badEmail,
			Password: "validpassword123",
		})
		if recSignup.Code != http.StatusBadRequest {
			t.Fatalf("email %q signup: expected status 400, got %d", badEmail, recSignup.Code)
		}
		errResp := decodeResponseBody[autherr.Response](t, recSignup)
		if errResp.Code != autherr.CodeInvalidEmail {
			t.Errorf("email %q signup: expected code %s, got %s", badEmail, autherr.CodeInvalidEmail, errResp.Code)
		}

		// Test on Login
		recLogin := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
			Email:    badEmail,
			Password: "validpassword123",
		})
		if recLogin.Code != http.StatusBadRequest {
			t.Fatalf("email %q login: expected status 400, got %d", badEmail, recLogin.Code)
		}
		errResp = decodeResponseBody[autherr.Response](t, recLogin)
		if errResp.Code != autherr.CodeInvalidEmail {
			t.Errorf("email %q login: expected code %s, got %s", badEmail, autherr.CodeInvalidEmail, errResp.Code)
		}

		// Test on Password Reset Request
		recReset := executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
			Email: badEmail,
		})
		if recReset.Code != http.StatusBadRequest {
			t.Fatalf("email %q reset-request: expected status 400, got %d", badEmail, recReset.Code)
		}
		errResp = decodeResponseBody[autherr.Response](t, recReset)
		if errResp.Code != autherr.CodeInvalidEmail {
			t.Errorf("email %q reset-request: expected code %s, got %s", badEmail, autherr.CodeInvalidEmail, errResp.Code)
		}
	}
}

// Test 7: Anti-Enumeration Signup (existing unverified, existing verified, and
// never-registered addresses return byte-identical 200s; signup against an
// existing account mutates nothing and re-sends no mail)
func TestAntiEnumeration_Signup(t *testing.T) {
	store, svc, h, capture := setupTestEnv(t)
	ctx := context.Background()

	const (
		unverifiedAddr = "duplicate@example.com"
		verifiedAddr   = "verified-duplicate@example.com"
		freshAddr      = "fresh@example.com"
		originalPass   = "originalpassword123"
		attemptedPass  = "secondpassword456"
	)

	signup := func(addr string) *httptest.ResponseRecorder {
		t.Helper()
		rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: addr, Password: originalPass})
		if rec.Code != http.StatusOK {
			t.Fatalf("signup %s: expected 200, got %d (%s)", addr, rec.Code, rec.Body.String())
		}
		return rec
	}
	loadUser := func(addr string) db.User {
		t.Helper()
		user, err := store.Users().GetByEmail(ctx, addr)
		if err != nil {
			t.Fatalf("load %s: %v", addr, err)
		}
		return *user
	}

	// Existing unverified account, with one live session and one unverified link
	// seeded to prove the no-op touches neither.
	signup(unverifiedAddr)
	unverifiedToken := capture.nextVerificationToken(t)
	unverifiedBefore := loadUser(unverifiedAddr)
	unverifiedTokenHash, err := crypto.HashToken(unverifiedToken)
	if err != nil {
		t.Fatalf("hash verification token: %v", err)
	}
	session := db.Session{
		ID:                uuid.New(),
		UserID:            unverifiedBefore.ID,
		IDHash:            "session_hash_signup_parity_4444444444444444444444444444444444444444",
		SessionType:       db.SessionTypeCookie,
		LastActiveAt:      time.Now().UTC(),
		AbsoluteExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}
	if err := store.Sessions().Create(ctx, &session); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	link := db.OAuthAccount{
		ID:             uuid.New(),
		UserID:         unverifiedBefore.ID,
		ProviderID:     "google",
		ProviderUserID: "signup-parity-uid",
		Email:          unverifiedAddr,
		Verified:       false,
		CreatedAt:      time.Now().UTC(),
	}
	if err := store.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed oauth link: %v", err)
	}

	// Existing verified account.
	signup(verifiedAddr)
	verifiedToken := capture.nextVerificationToken(t)
	if _, err := svc.VerifyEmail(ctx, auth.VerifyEmailRequest{Token: verifiedToken}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	verifiedBefore := loadUser(verifiedAddr)

	unverifiedResp := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: unverifiedAddr, Password: attemptedPass})
	verifiedResp := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: verifiedAddr, Password: attemptedPass})
	freshResp := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: freshAddr, Password: originalPass})

	freshBody := freshResp.Body.String()
	freshContentType := freshResp.Header().Get("Content-Type")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"existing unverified": unverifiedResp,
		"existing verified":   verifiedResp,
		"never registered":    freshResp,
	} {
		if rec.Code != http.StatusOK {
			t.Fatalf("%s signup: expected 200, got %d (%s)", name, rec.Code, rec.Body.String())
		}
		if rec.Body.String() != freshBody {
			t.Fatalf("%s signup body %q; want %q", name, rec.Body.String(), freshBody)
		}
		if rec.Header().Get("Content-Type") != freshContentType {
			t.Fatalf("%s signup content type %q; want %q", name, rec.Header().Get("Content-Type"), freshContentType)
		}
	}

	// Validation precedes any lookup, so a rejected password is indistinguishable too.
	shortUnverified := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: unverifiedAddr, Password: "short"})
	shortFresh := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: "short@example.com", Password: "short"})
	shortBody := shortFresh.Body.String()
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"existing unverified": shortUnverified,
		"never registered":    shortFresh,
	} {
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s short password: expected 400, got %d", name, rec.Code)
		}
		if rec.Body.String() != shortBody {
			t.Fatalf("%s short password body %q; want %q", name, rec.Body.String(), shortBody)
		}
		if resp := decodeResponseBody[autherr.Response](t, rec); resp.Code != autherr.CodePasswordTooShort {
			t.Fatalf("%s short password code = %q; want %q", name, resp.Code, autherr.CodePasswordTooShort)
		}
	}

	// The no-op leaves the unverified account byte-for-byte unchanged.
	unverifiedAfter := loadUser(unverifiedAddr)
	if unverifiedAfter.PasswordHash != unverifiedBefore.PasswordHash {
		t.Fatal("signup rewrote the password hash")
	}
	if match, _ := crypto.VerifyPassword(originalPass, unverifiedAfter.PasswordHash); !match {
		t.Fatal("original password stopped working")
	}
	if match, _ := crypto.VerifyPassword(attemptedPass, unverifiedAfter.PasswordHash); match {
		t.Fatal("attempted password was bound to the account")
	}
	if unverifiedAfter.CredentialVersion != unverifiedBefore.CredentialVersion {
		t.Fatalf("credential version changed from %d to %d", unverifiedBefore.CredentialVersion, unverifiedAfter.CredentialVersion)
	}
	if unverifiedAfter.EmailVerified {
		t.Fatal("signup marked the address verified")
	}
	if got := store.CountVerificationTokensByUserID(unverifiedBefore.ID); got != 1 {
		t.Fatalf("verification token count = %d; want 1", got)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, unverifiedTokenHash[:]); err != nil {
		t.Fatalf("original verification token no longer present: %v", err)
	}
	if got := store.CountUserSessions(unverifiedBefore.ID); got != 1 {
		t.Fatalf("session count = %d; want 1", got)
	}
	if got := len(store.ListOAuthAccounts()); got != 1 {
		t.Fatalf("oauth link count = %d; want 1", got)
	}

	verifiedAfter := loadUser(verifiedAddr)
	if verifiedAfter.PasswordHash != verifiedBefore.PasswordHash {
		t.Fatal("signup rewrote the verified account's password hash")
	}
	if !verifiedAfter.EmailVerified {
		t.Fatal("signup cleared the verified flag")
	}

	// Exactly one verification mail: the new address got it, the existing ones did not.
	select {
	case <-capture.verificationTokens:
		select {
		case tok := <-capture.verificationTokens:
			t.Fatalf("expected one verification email, got a second with token %q", tok)
		default:
		}
	default:
		t.Fatal("new-address signup dispatched no verification email")
	}
}

// ResendVerification: verified, nonexistent, and unverified addresses return
// byte-identical 200s; only the unverified address rotates its token and gets
// mail. Recovers the dispatch-failure stranding (new mail verifies the account).
func TestResendVerification_EnumerationAndRecovery(t *testing.T) {
	store, svc, h, capture := setupTestEnv(t)
	ctx := context.Background()

	const (
		unverifiedAddr = "resend-target@example.com"
		verifiedAddr   = "resend-verified@example.com"
		unknownAddr    = "resend-unknown@example.com"
		password       = "originalpassword123"
	)

	signup := func(addr string) {
		t.Helper()
		rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{Email: addr, Password: password})
		if rec.Code != http.StatusOK {
			t.Fatalf("signup %s: expected 200, got %d (%s)", addr, rec.Code, rec.Body.String())
		}
	}
	signup(unverifiedAddr)
	originalToken := capture.nextVerificationToken(t)
	originalHash, err := crypto.HashToken(originalToken)
	if err != nil {
		t.Fatalf("hash original token: %v", err)
	}
	signup(verifiedAddr)
	verifiedToken := capture.nextVerificationToken(t)
	if _, err := svc.VerifyEmail(ctx, auth.VerifyEmailRequest{Token: verifiedToken}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	unverifiedUser, err := store.Users().GetByEmail(ctx, unverifiedAddr)
	if err != nil {
		t.Fatalf("load unverified user: %v", err)
	}

	resend := func(addr string) *httptest.ResponseRecorder {
		t.Helper()
		return executeRequest(t, h, http.MethodPost, "/auth/verify/resend", auth.ResendVerificationRequest{Email: addr})
	}
	unverifiedResp := resend(unverifiedAddr)
	verifiedResp := resend(verifiedAddr)
	unknownResp := resend(unknownAddr)

	wantBody := unverifiedResp.Body.String()
	wantContentType := unverifiedResp.Header().Get("Content-Type")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"unverified": unverifiedResp,
		"verified":   verifiedResp,
		"unknown":    unknownResp,
	} {
		if rec.Code != http.StatusOK {
			t.Fatalf("%s resend: expected 200, got %d (%s)", name, rec.Code, rec.Body.String())
		}
		if rec.Body.String() != wantBody {
			t.Fatalf("%s resend body %q; want %q", name, rec.Body.String(), wantBody)
		}
		if rec.Header().Get("Content-Type") != wantContentType {
			t.Fatalf("%s resend content type %q; want %q", name, rec.Header().Get("Content-Type"), wantContentType)
		}
	}

	// The unverified address rotated exactly one token and got exactly one mail.
	if got := store.CountVerificationTokensByUserID(unverifiedUser.ID); got != 1 {
		t.Fatalf("token count = %d; want 1", got)
	}
	if _, err := store.VerificationTokens().GetByTokenHash(ctx, originalHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("original token still live: %v", err)
	}
	rotated := capture.nextVerificationToken(t)
	if rotated == originalToken {
		t.Fatal("resend re-sent the original token instead of rotating")
	}
	select {
	case tok := <-capture.verificationTokens:
		t.Fatalf("expected one resend email, got a second with token %q", tok)
	default:
	}

	// Verified and unknown addresses caused zero writes and zero mail, and the
	// recovered token actually verifies the stranded account.
	verifiedUser, err := store.Users().GetByEmail(ctx, verifiedAddr)
	if err != nil {
		t.Fatalf("load verified user: %v", err)
	}
	if got := store.CountVerificationTokensByUserID(verifiedUser.ID); got != 0 {
		t.Fatalf("verified token count = %d; want 0", got)
	}
	if _, err := svc.VerifyEmail(ctx, auth.VerifyEmailRequest{Token: rotated}); err != nil {
		t.Fatalf("rotated token does not verify: %v", err)
	}

	// Validation precedes lookup for unknown and unverified alike.
	badUnverified := executeRequest(t, h, http.MethodPost, "/auth/verify/resend", auth.ResendVerificationRequest{Email: "not-an-email"})
	badUnknown := executeRequest(t, h, http.MethodPost, "/auth/verify/resend", auth.ResendVerificationRequest{Email: "also-bad"})
	if badUnverified.Code != http.StatusBadRequest || badUnknown.Code != http.StatusBadRequest {
		t.Fatalf("invalid email codes = %d/%d; want 400/400", badUnverified.Code, badUnknown.Code)
	}
	if badUnverified.Body.String() != badUnknown.Body.String() {
		t.Fatalf("invalid email bodies differ: %q vs %q", badUnverified.Body.String(), badUnknown.Body.String())
	}
}

func TestAuthHandler_ResendVerification_RateLimits(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Resend: ratelimit.NewLimiter(15*time.Minute, 1), ResendIP: ratelimit.NewLimiter(15*time.Minute, 2)}),
	)
	post := func(addr, remote string) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(auth.ResendVerificationRequest{Email: addr})
		req := httptest.NewRequest(http.MethodPost, "/auth/verify/resend", bytes.NewReader(b))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		authH.ResendVerification(rec, req)
		return rec
	}

	if rec := post("rl-one@example.com", "192.168.20.1:12345"); rec.Code != http.StatusOK {
		t.Fatalf("attempt 1: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Same account from another IP still hits the account tier.
	if rec := post("rl-one@example.com", "192.168.20.2:12345"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("account tier: expected 429, got %d", rec.Code)
	}
	if rec := post("rl-two@example.com", "192.168.20.1:12345"); rec.Code != http.StatusOK {
		t.Fatalf("different account: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Third request from the first IP hits the IP tier.
	if rec := post("rl-three@example.com", "192.168.20.1:12345"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("IP tier: expected 429, got %d", rec.Code)
	} else if retryAfter := rec.Header().Get("Retry-After"); retryAfter == "" {
		t.Error("expected Retry-After header on 429 response")
	}
}

func TestAuthHandler_DispatchFailureMatchesGenericSuccess(t *testing.T) {
	store := setupTestStore(t)
	cfg := testConfig()
	capture := newEmailCapture()
	svc, err := auth.NewWithStore(cfg, store, capture)
	if err != nil {
		t.Fatalf("failed to create auth.Service: %v", err)
	}
	authH := NewAuthHandler(svc, WithAuthConfig(&cfg))
	ctx := context.Background()

	const seedAddr = "dispatch-seed@example.com"
	if _, err := svc.Signup(ctx, auth.SignupRequest{Email: seedAddr, Password: "SecurePassword#2026!"}); err != nil {
		t.Fatalf("seed signup failed: %v", err)
	}

	capture.verificationErr = autherr.New(autherr.CodeEmailDispatchFailed, "queue overflow", nil)
	capture.passwordResetErr = autherr.New(autherr.CodeEmailDispatchTimeout, "saturated", nil)
	defer func() {
		capture.verificationErr = nil
		capture.passwordResetErr = nil
	}()

	post := func(path string, body any, call func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.RemoteAddr = "192.168.30.1:12345"
		rec := httptest.NewRecorder()
		call(rec, req)
		return rec
	}
	assertSame := func(name string, a, b *httptest.ResponseRecorder) {
		t.Helper()
		if a.Code != http.StatusOK {
			t.Fatalf("%s: dispatch-failure status = %d (%s); want 200", name, a.Code, a.Body.String())
		}
		if a.Code != b.Code || a.Body.String() != b.Body.String() {
			t.Fatalf("%s: dispatch failure (%d, %q) differs from generic success (%d, %q)",
				name, a.Code, a.Body.String(), b.Code, b.Body.String())
		}
	}

	const newAddr = "dispatch-new@example.com"
	signupFailed := post("/auth/signup", auth.SignupRequest{Email: newAddr, Password: "SecurePassword#2026!"}, authH.Signup)
	signupGeneric := post("/auth/signup", auth.SignupRequest{Email: newAddr, Password: "SecurePassword#2026!"}, authH.Signup)
	assertSame("signup", signupFailed, signupGeneric)

	resetFailed := post("/auth/password/reset/request", auth.PasswordResetRequest{Email: seedAddr}, authH.RequestPasswordReset)
	resetGeneric := post("/auth/password/reset/request", auth.PasswordResetRequest{Email: "dispatch-unknown@example.com"}, authH.RequestPasswordReset)
	assertSame("password reset", resetFailed, resetGeneric)

	resendFailed := post("/auth/verify/resend", auth.ResendVerificationRequest{Email: seedAddr}, authH.ResendVerification)
	resendGeneric := post("/auth/verify/resend", auth.ResendVerificationRequest{Email: "dispatch-unknown@example.com"}, authH.ResendVerification)
	assertSame("resend verification", resendFailed, resendGeneric)
}

// Test 8: Anti-Enumeration Login (wrong password vs non-existent email -> both return 401 CodeInvalidCredentials)
func TestAntiEnumeration_Login(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	// Create user
	recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "existing@example.com",
		Password: "correctpassword123",
	})
	if recSignup.Code != http.StatusOK {
		t.Fatalf("signup failed: %d", recSignup.Code)
	}

	// Case A: Non-existent email
	recNonExistent := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    "nonexistent@example.com",
		Password: "somepassword123",
	})
	if recNonExistent.Code != http.StatusUnauthorized {
		t.Fatalf("non-existent email: expected 401, got %d", recNonExistent.Code)
	}
	errNonExistent := decodeResponseBody[autherr.Response](t, recNonExistent)

	// Case B: Existing user with wrong password
	recWrongPass := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    "existing@example.com",
		Password: "wrongpassword123",
	})
	if recWrongPass.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: expected 401, got %d", recWrongPass.Code)
	}
	errWrongPass := decodeResponseBody[autherr.Response](t, recWrongPass)

	if errNonExistent.Code != autherr.CodeInvalidCredentials || errWrongPass.Code != autherr.CodeInvalidCredentials {
		t.Errorf("expected CodeInvalidCredentials, got %s and %s", errNonExistent.Code, errWrongPass.Code)
	}
	if errNonExistent.Message != errWrongPass.Message {
		t.Errorf("expected identical error messages, got %q vs %q", errNonExistent.Message, errWrongPass.Message)
	}
	if recNonExistent.Body.String() != recWrongPass.Body.String() {
		t.Errorf("expected identical response bodies, got %q vs %q", recNonExistent.Body.String(), recWrongPass.Body.String())
	}
}

// Test 9: Anti-Enumeration Reset (unknown email reset request -> returns 200 OK with identical generic message, zero token rows)
func TestAntiEnumeration_Reset(t *testing.T) {
	store, _, h, capture := setupTestEnv(t)

	rec := executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: "unknown@example.com",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decodeResponseBody[MessageResponse](t, rec)
	wantMsg := "if an account with that email exists, a password reset link has been sent"
	if resp.Message != wantMsg {
		t.Errorf("expected message %q, got %q", wantMsg, resp.Message)
	}
	if got := store.CountPasswordResetTokens(); got != 0 {
		t.Errorf("expected 0 password reset tokens, got %d", got)
	}
	if got := len(capture.resetTokens); got != 0 {
		t.Errorf("expected 0 reset emails dispatched, got %d", got)
	}
}

// Test 10: Email Verification Gate (unverified login returns 401 CodeInvalidCredentials; verification enables 200 OK login)
func TestEmailVerificationGate(t *testing.T) {
	_, _, h, capture := setupTestEnv(t, func(c *config.Config) {
		c.Password.DisableEmailVerification = false
	})

	recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "verifytest@example.com",
		Password: "testpassword123",
	})
	if recSignup.Code != http.StatusOK {
		t.Fatalf("signup failed: %d", recSignup.Code)
	}

	token := capture.nextVerificationToken(t)
	if len(token) != 64 {
		t.Fatalf("expected 64 char token, got %q", token)
	}

	// Attempt login prior to verification -> 401 INVALID_CREDENTIALS
	recLoginPre := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    "verifytest@example.com",
		Password: "testpassword123",
	})
	if recLoginPre.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", recLoginPre.Code)
	}
	errResp := decodeResponseBody[autherr.Response](t, recLoginPre)
	if errResp.Code != autherr.CodeInvalidCredentials {
		t.Errorf("expected code %s, got %s", autherr.CodeInvalidCredentials, errResp.Code)
	}

	// Verify email
	recVerify := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{
		Token: token,
	})
	if recVerify.Code != http.StatusOK {
		t.Fatalf("verify failed: %d; body: %s", recVerify.Code, recVerify.Body.String())
	}
	verifyResp := decodeResponseBody[MessageResponse](t, recVerify)
	if verifyResp.Message != "email verified" {
		t.Errorf("expected message 'email verified', got %q", verifyResp.Message)
	}

	// Attempt login post-verification -> 200 OK
	recLoginPost := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    "verifytest@example.com",
		Password: "testpassword123",
	})
	if recLoginPost.Code != http.StatusOK {
		t.Fatalf("post-verify login failed: %d; body: %s", recLoginPost.Code, recLoginPost.Body.String())
	}
	loginResp := decodeResponseBody[LoginResponse](t, recLoginPost)
	if loginResp.UserID == uuid.Nil {
		t.Errorf("expected non-nil user ID")
	}
}

// Test 11: Token Single-Use Replay (replaying verify or reset token returns 400 CodeInvalidToken)
func TestTokenSingleUseReplay(t *testing.T) {
	_, _, h, capture := setupTestEnv(t, func(c *config.Config) {
		c.Password.DisableEmailVerification = false
	})

	// Part A: Verification token replay
	_ = executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "replay_verify@example.com",
		Password: "validpassword123",
	})
	verifyToken := capture.nextVerificationToken(t)

	recVerify1 := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{
		Token: verifyToken,
	})
	if recVerify1.Code != http.StatusOK {
		t.Fatalf("first verify failed: %d", recVerify1.Code)
	}

	// Replay verification token
	recVerify2 := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{
		Token: verifyToken,
	})
	if recVerify2.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for replayed verification token, got %d", recVerify2.Code)
	}
	errVerify := decodeResponseBody[autherr.Response](t, recVerify2)
	if errVerify.Code != autherr.CodeInvalidToken {
		t.Errorf("expected code %s, got %s", autherr.CodeInvalidToken, errVerify.Code)
	}

	// Part B: Password reset token replay
	_ = executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: "replay_verify@example.com",
	})
	resetToken := capture.nextResetToken(t)

	recReset1 := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       resetToken,
		NewPassword: "newpassword123",
	})
	if recReset1.Code != http.StatusOK {
		t.Fatalf("first password reset failed: %d", recReset1.Code)
	}

	// Replay password reset token
	recReset2 := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       resetToken,
		NewPassword: "anotherpassword123",
	})
	if recReset2.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for replayed reset token, got %d", recReset2.Code)
	}
	errReset := decodeResponseBody[autherr.Response](t, recReset2)
	if errReset.Code != autherr.CodeInvalidToken {
		t.Errorf("expected code %s, got %s", autherr.CodeInvalidToken, errReset.Code)
	}
}

// Test 12: Token Expiry (expired token returns 400 CodeTokenExpired and is deleted)
func TestTokenExpiry(t *testing.T) {
	store, _, h, _ := setupTestEnv(t)

	// Create user for foreign keys / logic
	recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "expiry@example.com",
		Password: "validpassword123",
	})
	if recSignup.Code != http.StatusOK {
		t.Fatalf("signup failed: %d", recSignup.Code)
	}

	user, err := store.Users().GetByEmail(context.Background(), "expiry@example.com")
	if err != nil {
		t.Fatalf("failed to query user: %v", err)
	}

	// Part A: Expired verification token
	rawVerifyToken, verifyHash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	expiredVerification := db.VerificationToken{
		TokenHash: verifyHash[:],
		UserID:    user.ID,
		ExpiresAt: time.Now().UTC().Add(-10 * time.Minute),
		CreatedAt: time.Now().UTC().Add(-20 * time.Minute),
	}
	if err := store.VerificationTokens().Create(context.Background(), &expiredVerification); err != nil {
		t.Fatalf("failed to create expired verification token: %v", err)
	}

	recVerify := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{
		Token: rawVerifyToken,
	})
	if recVerify.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for expired verification token, got %d", recVerify.Code)
	}
	errVerify := decodeResponseBody[autherr.Response](t, recVerify)
	if errVerify.Code != autherr.CodeTokenExpired {
		t.Errorf("expected code %s, got %s", autherr.CodeTokenExpired, errVerify.Code)
	}

	// Verify token row was deleted
	if _, err := store.VerificationTokens().GetByTokenHash(context.Background(), verifyHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Errorf("expected expired verification token to be deleted, got err: %v", err)
	}

	// Part B: Expired reset token
	rawResetToken, resetHash, err := crypto.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	expiredReset := db.PasswordResetToken{
		TokenHash: resetHash[:],
		UserID:    user.ID,
		ExpiresAt: time.Now().UTC().Add(-10 * time.Minute),
		CreatedAt: time.Now().UTC().Add(-20 * time.Minute),
	}
	if err := store.PasswordResetTokens().Create(context.Background(), &expiredReset); err != nil {
		t.Fatalf("failed to create expired reset token: %v", err)
	}

	recReset := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       rawResetToken,
		NewPassword: "newsecurepass123",
	})
	if recReset.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for expired reset token, got %d", recReset.Code)
	}
	errReset := decodeResponseBody[autherr.Response](t, recReset)
	if errReset.Code != autherr.CodeTokenExpired {
		t.Errorf("expected code %s, got %s", autherr.CodeTokenExpired, errReset.Code)
	}

	// Verify reset token row was deleted
	if _, err := store.PasswordResetTokens().GetByTokenHash(context.Background(), resetHash[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Errorf("expected expired reset token to be deleted, got err: %v", err)
	}
}

// Test 13: Password Reset Purge (successful reset purges all active reset tokens for that user)
func TestPasswordResetPurge(t *testing.T) {
	store, _, h, capture := setupTestEnv(t)

	email := "purge@example.com"
	recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    email,
		Password: "initialpassword123",
	})
	if recSignup.Code != http.StatusOK {
		t.Fatalf("signup failed: %d", recSignup.Code)
	}

	// Request reset token 1
	_ = executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: email,
	})
	tok1 := capture.nextResetToken(t)

	// Request reset token 2
	_ = executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: email,
	})
	tok2 := capture.nextResetToken(t)

	h1, _ := crypto.HashToken(tok1)
	if _, err := store.PasswordResetTokens().GetByTokenHash(context.Background(), h1[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected tok1 to be invalidated, got err: %v", err)
	}
	h2, _ := crypto.HashToken(tok2)
	if _, err := store.PasswordResetTokens().GetByTokenHash(context.Background(), h2[:]); err != nil {
		t.Fatalf("expected tok2 to be active, got err: %v", err)
	}

	// Consume token 2
	recReset := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       tok2,
		NewPassword: "brandnewpassword123",
	})
	if recReset.Code != http.StatusOK {
		t.Fatalf("password reset failed: %d", recReset.Code)
	}

	// Verify all tokens for this user are purged
	if _, err := store.PasswordResetTokens().GetByTokenHash(context.Background(), h2[:]); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("expected tok2 to be purged after reset, got err: %v", err)
	}

	// Attempting to consume token 1 fails with 400 CodeInvalidToken
	recReplayTok1 := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       tok1,
		NewPassword: "shouldnotwork123",
	})
	if recReplayTok1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for purged token 1, got %d", recReplayTok1.Code)
	}
	errTok1 := decodeResponseBody[autherr.Response](t, recReplayTok1)
	if errTok1.Code != autherr.CodeInvalidToken {
		t.Errorf("expected code %s, got %s", autherr.CodeInvalidToken, errTok1.Code)
	}

	// User can now log in with the new password
	recLogin := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    email,
		Password: "brandnewpassword123",
	})
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login with new password failed: %d", recLogin.Code)
	}
}

// Test 14: Zero Secret Leakage (verify zero raw passwords or token strings in logs or response bodies)
func TestZeroSecretLeakage(t *testing.T) {
	_, _, h, capture := setupTestEnv(t)

	rawPassword := "SuperSecretPassword123!"
	emailAddr := "leaktest@example.com"

	// 1. Signup
	recSignup := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    emailAddr,
		Password: rawPassword,
	})
	vToken := capture.nextVerificationToken(t)
	if strings.Contains(recSignup.Body.String(), rawPassword) {
		t.Fatalf("signup response body leaked raw password: %s", recSignup.Body.String())
	}
	if strings.Contains(recSignup.Body.String(), vToken) {
		t.Fatalf("signup response body leaked verification token: %s", recSignup.Body.String())
	}

	// 2. Login
	recLogin := executeRequest(t, h, http.MethodPost, "/auth/login", auth.LoginRequest{
		Email:    emailAddr,
		Password: rawPassword,
	})
	if strings.Contains(recLogin.Body.String(), rawPassword) {
		t.Fatalf("login response body leaked raw password: %s", recLogin.Body.String())
	}

	// 3. Reset Request
	recResetReq := executeRequest(t, h, http.MethodPost, "/auth/password/reset-request", auth.PasswordResetRequest{
		Email: emailAddr,
	})
	rToken := capture.nextResetToken(t)
	if strings.Contains(recResetReq.Body.String(), rToken) {
		t.Fatalf("password reset request body leaked reset token: %s", recResetReq.Body.String())
	}

	// 4. Verify
	recVerify := executeRequest(t, h, http.MethodPost, "/auth/verify", auth.VerifyEmailRequest{
		Token: vToken,
	})
	if strings.Contains(recVerify.Body.String(), vToken) {
		t.Fatalf("verify response body leaked verification token: %s", recVerify.Body.String())
	}

	// 5. Password Reset Confirm
	newRawPass := "AnotherSecretPassword123!"
	recResetConfirm := executeRequest(t, h, http.MethodPost, "/auth/password/reset", auth.PasswordResetConfirmRequest{
		Token:       rToken,
		NewPassword: newRawPass,
	})
	if strings.Contains(recResetConfirm.Body.String(), newRawPass) {
		t.Fatalf("password reset response leaked new password: %s", recResetConfirm.Body.String())
	}
	if strings.Contains(recResetConfirm.Body.String(), rToken) {
		t.Fatalf("password reset response leaked reset token: %s", recResetConfirm.Body.String())
	}
}

type mockAuthService struct {
	signupFn               func(ctx context.Context, req auth.SignupRequest) (*db.UserView, error)
	loginFn                func(ctx context.Context, req auth.LoginRequest) (*db.UserView, error)
	logoutFn               func(ctx context.Context, sessionID string) error
	verifyEmailFn          func(ctx context.Context, req auth.VerifyEmailRequest) (*db.UserView, error)
	requestPasswordResetFn func(ctx context.Context, req auth.PasswordResetRequest) error
	resendVerificationFn   func(ctx context.Context, req auth.ResendVerificationRequest) error
	resetPasswordFn        func(ctx context.Context, req auth.PasswordResetConfirmRequest) (*db.UserView, error)
}

func (m *mockAuthService) Signup(ctx context.Context, req auth.SignupRequest) (*db.UserView, error) {
	if m.signupFn != nil {
		return m.signupFn(ctx, req)
	}
	return nil, nil
}

func (m *mockAuthService) Login(ctx context.Context, req auth.LoginRequest) (*db.UserView, error) {
	if m.loginFn != nil {
		return m.loginFn(ctx, req)
	}
	return nil, nil
}

func (m *mockAuthService) Logout(ctx context.Context, sessionID string) error {
	if m.logoutFn != nil {
		return m.logoutFn(ctx, sessionID)
	}
	return nil
}

func (m *mockAuthService) VerifyEmail(ctx context.Context, req auth.VerifyEmailRequest) (*db.UserView, error) {
	if m.verifyEmailFn != nil {
		return m.verifyEmailFn(ctx, req)
	}
	return nil, errors.New("mockAuthService verifyEmail not implemented")
}

func (m *mockAuthService) RequestPasswordReset(ctx context.Context, req auth.PasswordResetRequest) error {
	if m.requestPasswordResetFn != nil {
		return m.requestPasswordResetFn(ctx, req)
	}
	return nil
}

func (m *mockAuthService) ResendVerification(ctx context.Context, req auth.ResendVerificationRequest) error {
	if m.resendVerificationFn != nil {
		return m.resendVerificationFn(ctx, req)
	}
	return nil
}

func (m *mockAuthService) ResetPassword(ctx context.Context, req auth.PasswordResetConfirmRequest) (*db.UserView, error) {
	if m.resetPasswordFn != nil {
		return m.resetPasswordFn(ctx, req)
	}
	return nil, errors.New("mockAuthService resetPassword not implemented")
}

// Test 15: 500 Error Masking (unexpected internal error produces generic 500 CodeInternalError with "internal server error")
func Test500InternalErrorMasking(t *testing.T) {
	sensitiveMsg := "pq: password authentication failed for user 'postgres' on 10.0.0.1:5432"
	mockSvc := &mockAuthService{
		signupFn: func(ctx context.Context, req auth.SignupRequest) (*db.UserView, error) {
			return nil, autherr.New(autherr.CodeInternalError, sensitiveMsg, errors.New("db crash"))
		},
	}

	h := New(config.DefaultConfig(), mockSvc)
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    "test500@example.com",
		Password: "validpassword123",
	})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500, got %d", rec.Code)
	}
	errResp := decodeResponseBody[autherr.Response](t, rec)
	if errResp.Code != autherr.CodeInternalError {
		t.Errorf("expected code %s, got %s", autherr.CodeInternalError, errResp.Code)
	}
	if errResp.Message != "internal server error" {
		t.Errorf("expected message 'internal server error', got %q", errResp.Message)
	}
	if strings.Contains(rec.Body.String(), sensitiveMsg) {
		t.Errorf("response body leaked sensitive internal error details: %s", rec.Body.String())
	}
}

// Additional Routing Tests
// TestSignupRejectsUnclaimableAddress is the end-to-end guard for the folded
// length rule: an address whose normalised form exceeds the claim key limit is a
// request error, and no user or claim row is created.
func TestSignupRejectsUnclaimableAddress(t *testing.T) {
	store, _, h, _ := setupTestEnv(t)

	const domain = "@example.com"
	long := strings.Repeat("a", 255-len(domain)-len("Ⱥ")) + "Ⱥ" + domain
	rec := executeRequest(t, h, http.MethodPost, "/auth/signup", auth.SignupRequest{
		Email:    long,
		Password: "ValidPassword123#",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("signup status = %d; want 400", rec.Code)
	}
	errResp := decodeResponseBody[autherr.Response](t, rec)
	if errResp.Code != autherr.CodeInvalidEmail {
		t.Fatalf("signup code = %s; want %s", errResp.Code, autherr.CodeInvalidEmail)
	}
	if got := store.CountUsers(); got != 0 {
		t.Fatalf("expected no user created, got count=%d", got)
	}
	if got := store.CountClaimedEmails(); got != 0 {
		t.Fatalf("expected no claim created, got count=%d", got)
	}
}

func TestRouting(t *testing.T) {
	_, svc, h, _ := setupTestEnv(t)

	// GET on POST-only route -> 405 Method Not Allowed
	recMethodNotAllowed := executeRequest(t, h, http.MethodGet, "/auth/signup", nil)
	if recMethodNotAllowed.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected status 405, got %d", recMethodNotAllowed.Code)
	}
	err405 := decodeResponseBody[autherr.Response](t, recMethodNotAllowed)
	if err405.Code != autherr.CodeMethodNotAllowed {
		t.Errorf("expected code %s, got %s", autherr.CodeMethodNotAllowed, err405.Code)
	}

	// Unknown route -> 404 Not Found
	recNotFound := executeRequest(t, h, http.MethodPost, "/auth/unknown-endpoint", nil)
	if recNotFound.Code != http.StatusNotFound {
		t.Fatalf("expected status 404, got %d", recNotFound.Code)
	}
	err404 := decodeResponseBody[autherr.Response](t, recNotFound)
	if err404.Code != autherr.CodeNotFound {
		t.Errorf("expected code %s, got %s", autherr.CodeNotFound, err404.Code)
	}

	// Malformed JSON body -> 400 CodeValidationError
	recMalformed := executeRequest(t, h, http.MethodPost, "/auth/signup", "{invalid-json")
	if recMalformed.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for malformed json, got %d", recMalformed.Code)
	}
	errMalformed := decodeResponseBody[autherr.Response](t, recMalformed)
	if errMalformed.Code != autherr.CodeValidationError {
		t.Errorf("expected code %s, got %s", autherr.CodeValidationError, errMalformed.Code)
	}

	// Empty body -> 400 CodeValidationError
	recEmptyBody := executeRequest(t, h, http.MethodPost, "/auth/signup", "")
	if recEmptyBody.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for empty body, got %d", recEmptyBody.Code)
	}

	// Logout under session protection authenticates before CSRF:
	// a bare request (no session, no CSRF pair) gets 401 SESSION_INVALID.
	rawLogoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, rawLogoutReq)
	if recLogout.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 for unprotected logout, got %d", recLogout.Code)
	}
	errLogout := decodeResponseBody[autherr.Response](t, recLogout)
	if errLogout.Code != autherr.CodeSessionInvalid {
		t.Errorf(
			"expected code %s, got %s",
			autherr.CodeSessionInvalid, errLogout.Code,
		)
	}

	// In legacy mode (nil session service), logout returns 200 OK
	legacyH := New(testConfig(), svc)
	recLegacyLogout := executeRequest(t, legacyH, http.MethodPost, "/auth/logout", nil)
	if recLegacyLogout.Code != http.StatusOK {
		t.Fatalf("expected status 200 on legacy logout, got %d", recLegacyLogout.Code)
	}
}

func TestRequestBodyHardening(t *testing.T) {
	_, _, h, _ := setupTestEnv(t)

	t.Run("trailing data in request body rejected", func(t *testing.T) {
		body := strings.NewReader(`{"email":"user@example.com","password":"validpassword123"} {"trailing": true}`)
		req := httptest.NewRequest(http.MethodPost, "/auth/signup", body)
		req.Header.Set("Content-Type", "application/json")
		attachCSRFForTest(t, h, req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for trailing data, got %d", rec.Code)
		}
		errResp := decodeResponseBody[autherr.Response](t, rec)
		if errResp.Code != autherr.CodeValidationError {
			t.Fatalf("expected CodeValidationError, got %s", errResp.Code)
		}
	})

	t.Run("unknown field in request body rejected", func(t *testing.T) {
		body := strings.NewReader(`{"email":"user@example.com","password":"validpassword123","role":"admin"}`)
		req := httptest.NewRequest(http.MethodPost, "/auth/signup", body)
		req.Header.Set("Content-Type", "application/json")
		attachCSRFForTest(t, h, req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
		}
		errResp := decodeResponseBody[autherr.Response](t, rec)
		if errResp.Code != autherr.CodeValidationError {
			t.Fatalf("expected CodeValidationError, got %s", errResp.Code)
		}
	})

	t.Run("body exceeding 1 MiB rejected", func(t *testing.T) {
		largeBody := `{"email":"` + strings.Repeat("a", 1024*1024+10) + `@example.com","password":"validpassword123"}`
		req := httptest.NewRequest(http.MethodPost, "/auth/signup", strings.NewReader(largeBody))
		req.Header.Set("Content-Type", "application/json")
		attachCSRFForTest(t, h, req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for oversized body, got %d", rec.Code)
		}
	})
}

func TestLogoutInvokesService(t *testing.T) {
	cfg := config.DefaultConfig()
	testToken := "0123456789abcdef0123456789abcdef"

	t.Run("success with session cookie", func(t *testing.T) {
		var receivedSessionID string
		mockSvc := &mockAuthService{
			logoutFn: func(ctx context.Context, sessionID string) error {
				receivedSessionID = sessionID
				return nil
			},
		}
		authH := NewAuthHandler(mockSvc, WithAuthConfig(&cfg))
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: testToken})
		rec := httptest.NewRecorder()
		authH.Logout(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if receivedSessionID != testToken {
			t.Fatalf("expected session ID %q, got %q", testToken, receivedSessionID)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q; want no-store", got)
		}
	})

	t.Run("service error propagation", func(t *testing.T) {
		mockSvc := &mockAuthService{
			logoutFn: func(ctx context.Context, sessionID string) error {
				return autherr.New(autherr.CodeDatabaseError, "db fail", nil)
			},
		}
		authH := NewAuthHandler(mockSvc, WithAuthConfig(&cfg))
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: testToken})
		rec := httptest.NewRecorder()
		authH.Logout(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on db error, got %d", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q; want no-store", got)
		}
	})

	t.Run("success with bearer token", func(t *testing.T) {
		var receivedSessionID string
		mockSvc := &mockAuthService{
			logoutFn: func(ctx context.Context, sessionID string) error {
				receivedSessionID = sessionID
				return nil
			},
		}
		authH := NewAuthHandler(mockSvc, WithAuthConfig(&cfg))
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec := httptest.NewRecorder()
		authH.Logout(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if receivedSessionID != testToken {
			t.Fatalf("expected session ID %q, got %q", testToken, receivedSessionID)
		}
	})

	t.Run("nil service in AuthHandler", func(t *testing.T) {
		authH := NewAuthHandler(nil, WithAuthConfig(&cfg))
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		rec := httptest.NewRecorder()
		authH.Logout(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on nil service, got %d", rec.Code)
		}
	})
}

type mockFailingSessionService struct {
	invalidateErr error
}

var _ AuthSessionService = (*mockFailingSessionService)(nil)

func (m *mockFailingSessionService) CreateSession(ctx context.Context, userID uuid.UUID, credentialVersion uint32, sessionType db.SessionType, ipAddress, userAgent string) (*session.Session, string, error) {
	return nil, "", nil
}

func (m *mockFailingSessionService) GetSession(ctx context.Context, rawID string) (*session.Session, error) {
	if rawID == "0123456789abcdef0123456789abcde0" {
		return &session.Session{Type: db.SessionTypeBearer}, nil
	}
	return &session.Session{Type: db.SessionTypeCookie}, nil
}

func (m *mockFailingSessionService) InvalidateSession(ctx context.Context, rawID string) error {
	return m.invalidateErr
}

type logoutTrackingSessionService struct {
	sess             *session.Session
	getCalled        bool
	invalidateCalled bool
}

var _ AuthSessionService = (*logoutTrackingSessionService)(nil)
var _ SessionGetter = (*logoutTrackingSessionService)(nil)

func (m *logoutTrackingSessionService) CreateSession(
	ctx context.Context, userID uuid.UUID,
	credentialVersion uint32, sessionType db.SessionType,
	ipAddress, userAgent string,
) (*session.Session, string, error) {
	return nil, "", nil
}

func (m *logoutTrackingSessionService) GetSession(
	ctx context.Context, rawID string,
) (*session.Session, error) {
	m.getCalled = true
	return m.sess, nil
}

func (m *logoutTrackingSessionService) InvalidateSession(
	ctx context.Context, rawID string,
) error {
	m.invalidateCalled = true
	return nil
}

func TestAuthHandler_Logout_IPRateLimited(t *testing.T) {
	cfg := config.DefaultConfig()
	ipLimiter := ratelimit.NewLimiter(time.Minute, 1)
	if !ipLimiter.Allow("logout_ip:203.0.113.7") {
		t.Fatal("failed to pre-exhaust IP limiter")
	}
	sessSvc := &logoutTrackingSessionService{
		sess: &session.Session{Type: db.SessionTypeBearer},
	}
	logoutCalled := false
	mockSvc := &mockAuthService{
		logoutFn: func(ctx context.Context, _ string) error {
			logoutCalled = true
			return nil
		},
	}
	authH := NewAuthHandler(mockSvc,
		WithAuthConfig(&cfg),
		WithAuthSessionService(sessSvc),
		WithAuthRateLimiters(ratelimit.RateLimiters{LogoutIP: ipLimiter}),
	)
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.RemoteAddr = "203.0.113.7:9999"
	req.Header.Set(
		"Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	rec := httptest.NewRecorder()
	authH.Logout(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if sessSvc.getCalled {
		t.Fatal("expected GetSession not called when IP limited")
	}
	if sessSvc.invalidateCalled || logoutCalled {
		t.Fatal("expected no invalidation when IP limited")
	}
}

func TestAuthHandler_Logout_UserRateLimited(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Session.CookieName = "sid"
	userID := uuid.New()
	userLimiter := ratelimit.NewLimiter(time.Minute, 1)
	key := "logout_user:" + userID.String()
	if !userLimiter.Allow(key) {
		t.Fatal("failed to pre-exhaust user limiter")
	}
	sessSvc := &logoutTrackingSessionService{
		sess: &session.Session{
			Type:   db.SessionTypeCookie,
			UserID: userID,
		},
	}
	authH := NewAuthHandler(&mockAuthService{},
		WithAuthConfig(&cfg),
		WithAuthSessionService(sessSvc),
		WithAuthRateLimiters(ratelimit.RateLimiters{Logout: userLimiter}),
	)
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{
		Name:  "sid",
		Value: "0123456789abcdef0123456789abcdef",
	})
	rec := httptest.NewRecorder()
	authH.Logout(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if sessSvc.invalidateCalled {
		t.Fatal("expected InvalidateSession not called when user limited")
	}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			t.Fatalf("expected no cleared cookies, got %q", c.Name)
		}
	}
}

func TestAuthHandler_Logout_InvalidateSessionError(t *testing.T) {
	mockSvc := &mockAuthService{}
	cfg := testConfig()
	expectedErr := autherr.New(autherr.CodeInternalError, "database query failed", nil)
	failingSessSvc := &mockFailingSessionService{invalidateErr: expectedErr}

	authH := NewAuthHandler(mockSvc,
		WithAuthConfig(&cfg),
		WithAuthSessionService(failingSessSvc),
	)

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "sid", Value: "0123456789abcdef0123456789abcdef"})
	rec := httptest.NewRecorder()

	authH.Logout(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500 on InvalidateSession failure, got %d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "sid" && c.MaxAge < 0 {
			t.Fatal("expected session cookie NOT to be cleared on invalidation error")
		}
	}

	// Also test bearer token invalidation failure
	reqBearer := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	reqBearer.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcde0")
	recBearer := httptest.NewRecorder()

	authH.Logout(recBearer, reqBearer)

	if recBearer.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500 on bearer InvalidateSession failure, got %d", recBearer.Code)
	}
}

func TestAuthHandler_Logout_ClearsCSRFCookieAndSessionCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Session.CookieName = "sid"
	cfg.CSRF.CookieName = "csrf_token"

	mockSvc := &mockAuthService{}
	mockSess := &mockSessionService{
		getSessionFn: func(ctx context.Context, rawID string) (*session.Session, error) {
			return &session.Session{Type: db.SessionTypeCookie}, nil
		},
	}
	authH := NewAuthHandler(mockSvc,
		WithAuthConfig(&cfg),
		WithAuthSessionService(mockSess),
	)

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "sid", Value: "0123456789abcdef0123456789abcdef"})
	rec := httptest.NewRecorder()

	authH.Logout(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on logout, got %d", rec.Code)
	}

	var clearedSession, clearedCSRF *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.Session.CookieName {
			clearedSession = c
		}
		if c.Name == cfg.CSRF.CookieName {
			clearedCSRF = c
		}
	}

	if clearedSession == nil {
		t.Fatalf("expected session cookie %q to be cleared", cfg.Session.CookieName)
	}
	if clearedSession.MaxAge != -1 {
		t.Fatalf("expected session cookie MaxAge -1, got %d", clearedSession.MaxAge)
	}
	if clearedCSRF == nil {
		t.Fatalf("expected CSRF cookie %q to be cleared", cfg.CSRF.CookieName)
	}
	if clearedCSRF.MaxAge != -1 {
		t.Fatalf("expected CSRF cookie MaxAge -1, got %d", clearedCSRF.MaxAge)
	}
}

func TestAuthHandler_Logout_TransportPrecedence(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Session.CookieName = "sid"
	cfg.CSRF.CookieName = "csrf_token"

	t.Run("Authorization header takes precedence over session cookie", func(t *testing.T) {
		var checkedID string
		mockSess := &mockSessionService{
			getSessionFn: func(_ context.Context, id string) (*session.Session, error) {
				checkedID = id
				return &session.Session{Type: db.SessionTypeBearer}, nil
			},
		}
		authH := NewAuthHandler(&mockAuthService{},
			WithAuthConfig(&cfg),
			WithAuthSessionService(mockSess),
		)

		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
		req.AddCookie(&http.Cookie{Name: "sid", Value: "cookie-tok-456"})
		rec := httptest.NewRecorder()

		authH.Logout(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if checkedID != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("expected bearer token to be used, got %q", checkedID)
		}
	})

	t.Run("malformed Authorization header does not fall back to cookie", func(t *testing.T) {
		called := false
		mockSess := &mockSessionService{
			getSessionFn: func(_ context.Context, _ string) (*session.Session, error) {
				called = true
				return nil, nil
			},
		}
		authH := NewAuthHandler(&mockAuthService{},
			WithAuthConfig(&cfg),
			WithAuthSessionService(mockSess),
		)

		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		req.AddCookie(&http.Cookie{Name: "sid", Value: "cookie-tok-456"})
		rec := httptest.NewRecorder()

		authH.Logout(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
		}
		if called {
			t.Fatal("expected session service not to be called on malformed Authorization header")
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q; want no-store", got)
		}
	})
}

func TestDecodeJSON_NilBody(t *testing.T) {
	mockSvc := &mockAuthService{}
	authH := NewAuthHandler(mockSvc)

	endpoints := []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{"Signup", authH.Signup},
		{"Login", authH.Login},
		{"VerifyEmail", authH.VerifyEmail},
		{"RequestPasswordReset", authH.RequestPasswordReset},
		{"ResetPassword", authH.ResetPassword},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/auth/"+ep.name, nil)
			req.Body = nil // Explicitly set Body to nil to exercise r.Body == nil branch
			rec := httptest.NewRecorder()

			ep.call(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected status 400 for nil body, got %d", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("expected Content-Type application/json, got %q", got)
			}
			errResp := decodeResponseBody[autherr.Response](t, rec)
			if errResp.Code != autherr.CodeValidationError {
				t.Errorf("expected code %s, got %s", autherr.CodeValidationError, errResp.Code)
			}
			if errResp.Message != "bad request" {
				t.Errorf("expected message 'bad request', got %q", errResp.Message)
			}
		})
	}
}

func TestWriteJSON_Helper(t *testing.T) {
	t.Run("encodes data and sets headers correctly", func(t *testing.T) {
		rec := httptest.NewRecorder()
		payload := map[string]string{"status": "custom_ok", "key": "value"}

		writeJSON(rec, http.StatusCreated, payload)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected status %d, got %d", http.StatusCreated, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("expected Content-Type application/json, got %q", got)
		}

		var decoded map[string]string
		if err := json.NewDecoder(rec.Body).Decode(&decoded); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if decoded["status"] != "custom_ok" || decoded["key"] != "value" {
			t.Errorf("unexpected decoded payload: %v", decoded)
		}
	})
}

func TestTamperedCookiesAndHeaders(t *testing.T) {
	mockSvc := &mockAuthService{
		logoutFn: func(ctx context.Context, sessionID string) error {
			return nil
		},
	}
	h := New(config.DefaultConfig(), mockSvc)

	cases := []struct {
		name       string
		cookieName string
		cookieVal  string
		headerName string
		headerVal  string
	}{
		{
			name:       "tampered special characters in session cookie",
			cookieName: "session",
			cookieVal:  "invalid\x00session;drop table users;--",
		},
		{
			name:       "oversized session cookie",
			cookieName: "session",
			cookieVal:  strings.Repeat("A", 8192),
		},
		{
			name:       "XSS injection in session_id cookie",
			cookieName: "session_id",
			cookieVal:  `<script>alert("cookie_xss")</script>`,
		},
		{
			name:       "tampered X-Session-ID header",
			headerName: "X-Session-ID",
			headerVal:  "' OR 1=1; --",
		},
		{
			name:       "oversized X-Session-ID header",
			headerName: "X-Session-ID",
			headerVal:  strings.Repeat("B", 8192),
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
			attachCSRFForTest(t, h, req)
			if tt.cookieName != "" {
				req.AddCookie(&http.Cookie{Name: tt.cookieName, Value: tt.cookieVal})
			}
			if tt.headerName != "" {
				req.Header.Set(tt.headerName, tt.headerVal)
			}
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			// Safe handling: 200 OK, no panic, no 500 secret leakage
			if rec.Code != http.StatusOK {
				t.Fatalf("expected status 200 OK for tampered session, got %d", rec.Code)
			}
		})
	}
}

func TestAdversarialPayloadResilience_JSONEndpoints(t *testing.T) {
	mockSvc := &mockAuthService{
		signupFn: func(ctx context.Context, req auth.SignupRequest) (*db.UserView, error) {
			// Mock should never be reached if DTO validation works properly
			return nil, nil
		},
		loginFn: func(ctx context.Context, req auth.LoginRequest) (*db.UserView, error) {
			return nil, nil
		},
		verifyEmailFn: func(ctx context.Context, req auth.VerifyEmailRequest) (*db.UserView, error) {
			return nil, nil
		},
		resetPasswordFn: func(ctx context.Context, req auth.PasswordResetConfirmRequest) (*db.UserView, error) {
			return nil, nil
		},
	}
	h := New(config.DefaultConfig(), mockSvc)

	t.Run("SQL injection in email fields rejected by validation", func(t *testing.T) {
		sqliEmails := []string{
			"' OR '1'='1",
			"user@test.com; DROP TABLE users;--",
			`"admin\"--@example.com`,
			"<script>alert(1)</script>@test.com",
			"admin'--@domain..com",
			"attacker@.com",
		}
		for _, email := range sqliEmails {
			rec := executeRequest(t, h, http.MethodPost, "/auth/signup", map[string]string{
				"email":    email,
				"password": "ValidPassword123#",
			})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("expected 400 for SQLi email %q, got %d", email, rec.Code)
			}
			var resp autherr.Response
			_ = json.NewDecoder(rec.Body).Decode(&resp)
			if resp.Code != autherr.CodeInvalidEmail && resp.Code != autherr.CodeValidationError {
				t.Errorf("expected validation error code for %q, got %s", email, resp.Code)
			}
		}
	})

	t.Run("SQL injection and path traversal in token endpoints rejected", func(t *testing.T) {
		maliciousTokens := []string{
			"'; DROP TABLE verification_tokens; --",
			"../../../../etc/passwd",
			"<script>alert(1)</script>",
			"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';--",
		}
		for _, token := range maliciousTokens {
			recVerify := executeRequest(t, h, http.MethodPost, "/auth/verify", map[string]string{
				"token": token,
			})
			if recVerify.Code != http.StatusBadRequest {
				t.Errorf("expected 400 for malicious verify token %q, got %d", token, recVerify.Code)
			}

			recReset := executeRequest(t, h, http.MethodPost, "/auth/password/reset", map[string]string{
				"token":        token,
				"new_password": "ValidPassword123#",
			})
			if recReset.Code != http.StatusBadRequest {
				t.Errorf("expected 400 for malicious reset token %q, got %d", token, recReset.Code)
			}
		}
	})
}

func TestBruteForceAccountLockout_RegressionPlaceholder(t *testing.T) {
	// TODO: implement account lockout regression tests once brute-force/lockout feature is implemented
	t.Skip("account lockout not yet implemented in service")
}

func TestAuthHandler_LoginRateLimiting(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	loginLimiter := ratelimit.NewLimiter(15*time.Minute, 3)
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	authH := NewAuthHandler(svc,
		WithAuthSessionService(sessSvc),
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: loginLimiter}),
	)

	email := "ratelimit_login@example.com"
	reqBody := auth.LoginRequest{
		Email:    email,
		Password: "wrongpassword",
	}

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "192.168.1.10:12345"
		rec := httptest.NewRecorder()
		// Inject valid body bytes
		b, _ := json.Marshal(reqBody)
		req.Body = io.NopCloser(bytes.NewReader(b))
		authH.Login(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401 Unauthorized, got %d", i+1, rec.Code)
		}
	}

	// 4th attempt should be blocked with 429
	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rec := httptest.NewRecorder()
	b, _ := json.Marshal(reqBody)
	req.Body = io.NopCloser(bytes.NewReader(b))
	authH.Login(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", rec.Code)
	}
	if retryAfter := rec.Header().Get("Retry-After"); retryAfter == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}
}

func TestAuthHandler_RateLimitLogin_EmailCasingSharedBucket(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	loginLimiter := ratelimit.NewLimiter(15*time.Minute, 1)

	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: loginLimiter}),
	)

	// Attempt 1 with lowercase email
	req1 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req1.RemoteAddr = "192.168.1.50:12345"
	b1, _ := json.Marshal(auth.LoginRequest{Email: "victim@example.com", Password: "wrongpassword"})
	req1.Body = io.NopCloser(bytes.NewReader(b1))
	rec1 := httptest.NewRecorder()
	authH.Login(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 1: expected 401, got %d", rec1.Code)
	}

	// Attempt 2 with uppercase/mixed case email from same IP should be blocked by rate limit (429)
	req2 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req2.RemoteAddr = "192.168.1.50:12345"
	b2, _ := json.Marshal(auth.LoginRequest{Email: "VICTIM@EXAMPLE.COM", Password: "wrongpassword"})
	req2.Body = io.NopCloser(bytes.NewReader(b2))
	rec2 := httptest.NewRecorder()
	authH.Login(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 2 with case-variant email: expected 429 Too Many Requests, got %d", rec2.Code)
	}
}

func TestAuthHandler_RateLimitResetOnSuccess(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	loginLimiter := ratelimit.NewLimiter(15*time.Minute, 2)
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	authH := NewAuthHandler(svc,
		WithAuthSessionService(sessSvc),
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: loginLimiter}),
	)

	email := "rl_reset@example.com"
	pass := "ValidPassword123!"

	// Signup user
	_, err = svc.Signup(context.Background(), auth.SignupRequest{
		Email:    email,
		Password: pass,
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	// 1 bad attempt
	badReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	badReq.RemoteAddr = "192.168.2.1:12345"
	recBad := httptest.NewRecorder()
	b, _ := json.Marshal(auth.LoginRequest{Email: email, Password: "wrong"})
	badReq.Body = io.NopCloser(bytes.NewReader(b))
	authH.Login(recBad, badReq)

	// Successful login should reset rate limiter
	goodReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	goodReq.RemoteAddr = "192.168.2.1:12345"
	recGood := httptest.NewRecorder()
	b, _ = json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	goodReq.Body = io.NopCloser(bytes.NewReader(b))
	authH.Login(recGood, goodReq)

	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on valid credentials, got %d", recGood.Code)
	}

	// Limiter should have reset for this IP|email; another attempt allowed
	anotherReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	anotherReq.RemoteAddr = "192.168.2.1:12345"
	recAnother := httptest.NewRecorder()
	b, _ = json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	anotherReq.Body = io.NopCloser(bytes.NewReader(b))
	authH.Login(recAnother, anotherReq)

	if recAnother.Code != http.StatusOK {
		t.Fatalf("expected 200 OK after reset, got %d", recAnother.Code)
	}
}

func TestAuthHandler_LoginSessionCreation_CookieAndBearer(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	authH := NewAuthHandler(svc,
		WithAuthSessionService(sessSvc),
		WithAuthConfig(&cfg),
	)

	email := "sess_create@example.com"
	pass := "ValidPassword123!"
	createdUser, err := svc.Signup(context.Background(), auth.SignupRequest{
		Email:    email,
		Password: pass,
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	// 1. Cookie login
	cookieReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	b, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	cookieReq.Body = io.NopCloser(bytes.NewReader(b))
	recCookie := httptest.NewRecorder()
	authH.Login(recCookie, cookieReq)

	if recCookie.Code != http.StatusOK {
		t.Fatalf("cookie login failed: %d", recCookie.Code)
	}
	cookies := recCookie.Result().Cookies()
	var sidCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.Session.CookieName {
			sidCookie = c
			break
		}
	}
	if sidCookie == nil {
		t.Fatalf("expected cookie %q to be set", cfg.Session.CookieName)
	}
	if !sidCookie.HttpOnly {
		t.Errorf("expected session cookie to have HttpOnly=true")
	}

	cookieSess, err := sessSvc.GetSession(context.Background(), sidCookie.Value)
	if err != nil || cookieSess == nil {
		t.Fatalf("GetSession(cookie) failed: %v", err)
	}
	if cookieSess.CredentialVersion != createdUser.CredentialVersion {
		t.Errorf("cookie session credential version = %d, want %d", cookieSess.CredentialVersion, createdUser.CredentialVersion)
	}

	// 2. Bearer login
	bearerReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	bearerReq.Header.Set("X-Auth-Type", "bearer")
	b, _ = json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	bearerReq.Body = io.NopCloser(bytes.NewReader(b))
	recBearer := httptest.NewRecorder()
	authH.Login(recBearer, bearerReq)

	if recBearer.Code != http.StatusOK {
		t.Fatalf("bearer login failed: %d", recBearer.Code)
	}
	if got := recBearer.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if got := recBearer.Header().Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma = %q; want no-cache", got)
	}
	var bearerResp struct {
		UserID uuid.UUID `json:"user_id"`
		Token  string    `json:"token"`
	}
	if err := json.Unmarshal(recBearer.Body.Bytes(), &bearerResp); err != nil {
		t.Fatalf("failed to decode bearer response: %v", err)
	}
	if bearerResp.UserID != createdUser.ID {
		t.Errorf("expected bearer user_id %v, got %v", createdUser.ID, bearerResp.UserID)
	}
	if len(bearerResp.Token) != 32 {
		t.Errorf("expected 32-char hex token, got %q", bearerResp.Token)
	}

	bearerSess, err := sessSvc.GetSession(context.Background(), bearerResp.Token)
	if err != nil || bearerSess == nil {
		t.Fatalf("GetSession(bearer) failed: %v", err)
	}
	if bearerSess.CredentialVersion != createdUser.CredentialVersion {
		t.Errorf("bearer session credential version = %d, want %d", bearerSess.CredentialVersion, createdUser.CredentialVersion)
	}

	// Bumped credential version propagates to minted session.
	if _, err := store.Users().IncrementCredentialVersion(context.Background(), createdUser.ID); err != nil {
		t.Fatalf("failed to bump credential version: %v", err)
	}
	bumped, err := store.Users().GetByID(context.Background(), createdUser.ID)
	if err != nil {
		t.Fatalf("failed to reload user: %v", err)
	}

	bumpedReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	bumpedReq.Header.Set("X-Auth-Type", "bearer")
	bb, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	bumpedReq.Body = io.NopCloser(bytes.NewReader(bb))
	recBumped := httptest.NewRecorder()
	authH.Login(recBumped, bumpedReq)
	if recBumped.Code != http.StatusOK {
		t.Fatalf("bumped login failed: %d", recBumped.Code)
	}
	var bumpedResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(recBumped.Body.Bytes(), &bumpedResp); err != nil {
		t.Fatalf("failed to decode bumped response: %v", err)
	}
	bumpedSess, err := sessSvc.GetSession(context.Background(), bumpedResp.Token)
	if err != nil || bumpedSess == nil {
		t.Fatalf("GetSession(bumped) failed: %v", err)
	}
	if bumpedSess.CredentialVersion != bumped.CredentialVersion {
		t.Errorf("bumped session credential version = %d, want %d", bumpedSess.CredentialVersion, bumped.CredentialVersion)
	}
}

func TestAuthHandler_CookieLoginExposesRotatedCSRFToken(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	authH := NewAuthHandler(svc,
		WithAuthSessionService(sessSvc),
		WithAuthConfig(&cfg),
	)

	email := "csrf_expose@example.com"
	pass := "ValidPassword123!"
	if _, err := svc.Signup(context.Background(), auth.SignupRequest{Email: email, Password: pass}); err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	b, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	req.Body = io.NopCloser(bytes.NewReader(b))
	rec := httptest.NewRecorder()
	authH.Login(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("cookie login failed: %d", rec.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if len(body.CSRFToken) != 64 {
		t.Fatalf("expected 64-char csrf_token in body, got %q", body.CSRFToken)
	}
	var rotated string
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CSRF.CookieName {
			rotated = c.Value
		}
	}
	if rotated == "" {
		t.Fatalf("expected %q cookie to be set", cfg.CSRF.CookieName)
	}
	if body.CSRFToken != rotated {
		t.Fatal("body csrf_token must match the rotated CSRF cookie")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if got := rec.Header().Get("Pragma"); got != "" {
		t.Errorf("Pragma = %q; want empty", got)
	}

	badReq := httptest.NewRequest(
		http.MethodPost, "/auth/login", strings.NewReader("{"))
	badRec := httptest.NewRecorder()
	authH.Login(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid body, got %d", badRec.Code)
	}
	if got := badRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("error Cache-Control = %q; want no-store", got)
	}
}

func TestSessionService_StaleMintRejectedAfterVersionBump(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	email := "stale-mint@example.com"
	pass := "ValidPassword123!"
	createdUser, err := svc.Signup(context.Background(), auth.SignupRequest{
		Email:    email,
		Password: pass,
	})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	_, rawID, err := sessSvc.CreateSession(context.Background(), createdUser.ID, createdUser.CredentialVersion, db.SessionTypeBearer, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if _, err := store.Users().IncrementCredentialVersion(context.Background(), createdUser.ID); err != nil {
		t.Fatalf("failed to bump credential version: %v", err)
	}

	if sess, gerr := sessSvc.GetSession(context.Background(), rawID); gerr == nil || sess != nil {
		t.Fatalf("expected stale session rejected, got sess=%v err=%v", sess, gerr)
	} else if !errors.Is(gerr, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", gerr)
	}

	if sess, _, merr := sessSvc.CreateSession(context.Background(), createdUser.ID, createdUser.CredentialVersion, db.SessionTypeBearer, "127.0.0.1", "agent"); merr == nil || sess != nil {
		t.Fatalf("expected stale mint rejected, got sess=%v err=%v", sess, merr)
	} else if !errors.Is(merr, autherr.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid on stale mint, got %v", merr)
	}

	staleSessions, err := store.Sessions().ListByUserID(context.Background(), createdUser.ID)
	if err != nil {
		t.Fatalf("failed to count sessions: %v", err)
	}
	if len(staleSessions) != 0 {
		t.Fatalf("expected no session persisted on stale mint, found %d", len(staleSessions))
	}
}

func TestAuthHandler_LoginStaleMintReturns401(t *testing.T) {
	cfg := testConfig()
	userID := uuid.New()
	staleUser := &db.UserView{ID: userID, Email: "stale-login@example.com", CredentialVersion: 0}
	cases := []struct {
		name    string
		mintErr error
	}{
		{"bare", autherr.ErrSessionInvalid},
		{"wrapped", fmt.Errorf("mint: %w", autherr.ErrSessionInvalid)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockAuth := &mockAuthService{
				loginFn: func(ctx context.Context, req auth.LoginRequest) (*db.UserView, error) {
					return staleUser, nil
				},
			}
			mockSess := &mockSessionService{
				createSessFn: func(ctx context.Context, uid uuid.UUID, cv uint32, st db.SessionType, ip, ua string) (*session.Session, string, error) {
					return nil, "", tc.mintErr
				},
			}
			authH := NewAuthHandler(mockAuth, WithAuthSessionService(mockSess), WithAuthConfig(&cfg))
			b, _ := json.Marshal(auth.LoginRequest{Email: "stale-login@example.com", Password: "ValidPassword123!"})
			req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			authH.Login(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
			}
			var resp autherr.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("failed to decode error response: %v", err)
			}
			if resp.Code != autherr.CodeSessionInvalid {
				t.Fatalf("expected code %s, got %s", autherr.CodeSessionInvalid, resp.Code)
			}
		})
	}
}

func TestNewAuthHandler_NilConfigDefaults(t *testing.T) {
	h := NewAuthHandler(nil)
	if h.cfg == nil {
		t.Fatalf("expected default config when cfg is nil")
	}
	if h.cfg.Session.CookieName == "" {
		t.Errorf("expected default SessionCookieName to be non-empty")
	}
}

func TestAuthHandler_RateLimitResetPassword(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	resetLimiter := ratelimit.NewLimiter(15*time.Minute, 2)

	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Reset: resetLimiter}),
	)

	reqBody := auth.PasswordResetConfirmRequest{
		Token:       strings.Repeat("a", 64),
		NewPassword: "NewValidPassword123!",
	}
	b, _ := json.Marshal(reqBody)

	// Attempts 1 and 2 should reach svc and fail with token invalid (400 or 401)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewReader(b))
		req.RemoteAddr = "192.168.10.1:12345"
		rec := httptest.NewRecorder()
		authH.ResetPassword(rec, req)

		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d should not be rate limited", i+1)
		}
	}

	// Attempt 3 from same IP should be blocked with 429
	req3 := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewReader(b))
	req3.RemoteAddr = "192.168.10.1:12345"
	rec3 := httptest.NewRecorder()
	authH.ResetPassword(rec3, req3)

	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3: expected 429 Too Many Requests, got %d", rec3.Code)
	}
	if retryAfter := rec3.Header().Get("Retry-After"); retryAfter == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}

	// Attempt from a different IP should be allowed
	reqOther := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewReader(b))
	reqOther.RemoteAddr = "192.168.10.2:12345"
	recOther := httptest.NewRecorder()
	authH.ResetPassword(recOther, reqOther)

	if recOther.Code == http.StatusTooManyRequests {
		t.Fatalf("attempt from different IP should not be rate limited")
	}
}

type nonComparableLimiter []int

func (n nonComparableLimiter) Allow(string) bool               { return true }
func (n nonComparableLimiter) RetryAfter(string) time.Duration { return 0 }
func (n nonComparableLimiter) Remaining(string) int            { return 1 }
func (n nonComparableLimiter) Reset(string)                    {}

func TestAuthHandler_ResetPassword_NonComparableLimiter(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	resetLimiter := nonComparableLimiter{1}
	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Reset: resetLimiter}),
	)

	reqBody := auth.PasswordResetConfirmRequest{
		Token:       strings.Repeat("a", 64),
		NewPassword: "NewValidPassword123!",
	}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewReader(b))
	req.RemoteAddr = "192.168.10.2:12345"
	rec := httptest.NewRecorder()

	authH.ResetPassword(rec, req)
	if rec.Code == http.StatusTooManyRequests {
		t.Fatalf("expected non-429 response, got %d", rec.Code)
	}
}

func TestAuthHandler_DualTierRateLimit_HorizontalPasswordSpraying(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	// Allow 2 attempts per IP, 5 attempts per account
	ipLimiter := ratelimit.NewLimiter(15*time.Minute, 2)
	accountLimiter := ratelimit.NewLimiter(15*time.Minute, 5)

	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: accountLimiter, LoginIP: ipLimiter}),
	)

	ip := "198.51.100.1:54321"

	// Attempt 1: email A from IP
	req1 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req1.RemoteAddr = ip
	b1, _ := json.Marshal(auth.LoginRequest{Email: "user1@example.com", Password: "wrongpassword"})
	req1.Body = io.NopCloser(bytes.NewReader(b1))
	rec1 := httptest.NewRecorder()
	authH.Login(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 1: expected 401, got %d", rec1.Code)
	}

	// Attempt 2: email B from same IP
	req2 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req2.RemoteAddr = ip
	b2, _ := json.Marshal(auth.LoginRequest{Email: "user2@example.com", Password: "wrongpassword"})
	req2.Body = io.NopCloser(bytes.NewReader(b2))
	rec2 := httptest.NewRecorder()
	authH.Login(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 2: expected 401, got %d", rec2.Code)
	}

	// Attempt 3: email C from same IP — must be blocked by IP-level limiter
	req3 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req3.RemoteAddr = ip
	b3, _ := json.Marshal(auth.LoginRequest{Email: "user3@example.com", Password: "wrongpassword"})
	req3.Body = io.NopCloser(bytes.NewReader(b3))
	rec3 := httptest.NewRecorder()
	authH.Login(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3 (spraying from same IP): expected 429, got %d", rec3.Code)
	}
	if rec3.Header().Get("Retry-After") == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}

	// Attempt 4 from a different IP targeting user3 should be allowed by IP limiter
	req4 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req4.RemoteAddr = "198.51.100.2:54321"
	b4, _ := json.Marshal(auth.LoginRequest{Email: "user3@example.com", Password: "wrongpassword"})
	req4.Body = io.NopCloser(bytes.NewReader(b4))
	rec4 := httptest.NewRecorder()
	authH.Login(rec4, req4)
	if rec4.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 4 from different IP: expected 401, got %d", rec4.Code)
	}
}

func TestAuthHandler_DualTierRateLimit_DistributedBruteForce(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	// Allow 10 attempts per IP, but only 2 attempts per account
	ipLimiter := ratelimit.NewLimiter(15*time.Minute, 10)
	accountLimiter := ratelimit.NewLimiter(15*time.Minute, 2)

	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: accountLimiter, LoginIP: ipLimiter}),
	)

	targetEmail := "admin@targetcorp.com"

	// Attempt 1 from IP 1
	req1 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req1.RemoteAddr = "10.0.0.1:12345"
	b1, _ := json.Marshal(auth.LoginRequest{Email: targetEmail, Password: "badpassword1"})
	req1.Body = io.NopCloser(bytes.NewReader(b1))
	rec1 := httptest.NewRecorder()
	authH.Login(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 1: expected 401, got %d", rec1.Code)
	}

	// Attempt 2 from IP 2 (rotating IP)
	req2 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req2.RemoteAddr = "10.0.0.2:12345"
	b2, _ := json.Marshal(auth.LoginRequest{Email: targetEmail, Password: "badpassword2"})
	req2.Body = io.NopCloser(bytes.NewReader(b2))
	rec2 := httptest.NewRecorder()
	authH.Login(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 2: expected 401, got %d", rec2.Code)
	}

	// Attempt 3 from IP 3 (fresh rotating IP) — must be blocked by account limiter
	req3 := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req3.RemoteAddr = "10.0.0.3:12345"
	b3, _ := json.Marshal(auth.LoginRequest{Email: targetEmail, Password: "badpassword3"})
	req3.Body = io.NopCloser(bytes.NewReader(b3))
	rec3 := httptest.NewRecorder()
	authH.Login(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3 (distributed attack on same account): expected 429, got %d", rec3.Code)
	}
}

func TestAuthHandler_DualTierRateLimit_ResetBothTiersOnSuccess(t *testing.T) {
	store, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	// IP limiter max: 2, Account limiter max: 2
	ipLimiter := ratelimit.NewLimiter(15*time.Minute, 2)
	accountLimiter := ratelimit.NewLimiter(15*time.Minute, 2)

	authH := NewAuthHandler(svc,
		WithAuthSessionService(sessSvc),
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Login: accountLimiter, LoginIP: ipLimiter}),
	)

	email := "dual_reset@example.com"
	pass := "SecurePassword123!"

	_, err = svc.Signup(context.Background(), auth.SignupRequest{Email: email, Password: pass})
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}

	ip := "192.0.2.100:1111"

	// Attempt 1: failed login
	reqBad := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	reqBad.RemoteAddr = ip
	bBad, _ := json.Marshal(auth.LoginRequest{Email: email, Password: "wrong"})
	reqBad.Body = io.NopCloser(bytes.NewReader(bBad))
	recBad := httptest.NewRecorder()
	authH.Login(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recBad.Code)
	}

	// Attempt 2: successful login (uses up 2nd attempt on IP limiter)
	reqGood := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	reqGood.RemoteAddr = ip
	bGood, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	reqGood.Body = io.NopCloser(bytes.NewReader(bGood))
	recGood := httptest.NewRecorder()
	authH.Login(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recGood.Code)
	}

	// Attempt 3 from same IP: both buckets were reset by the successful login,
	// so the next attempt is admitted instead of 429ing on a burned IP budget.
	reqRetry := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	reqRetry.RemoteAddr = ip
	bRetry, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	reqRetry.Body = io.NopCloser(bytes.NewReader(bRetry))
	recRetry := httptest.NewRecorder()
	authH.Login(recRetry, reqRetry)
	if recRetry.Code != http.StatusOK {
		t.Fatalf("expected 200 because IP and account limiters were reset on success, got %d", recRetry.Code)
	}

	// Attempt 4 from a DIFFERENT IP for the same account should succeed (account limiter was reset)
	reqOtherIP := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	reqOtherIP.RemoteAddr = "192.0.2.101:1111"
	bOtherIP, _ := json.Marshal(auth.LoginRequest{Email: email, Password: pass})
	reqOtherIP.Body = io.NopCloser(bytes.NewReader(bOtherIP))
	recOtherIP := httptest.NewRecorder()
	authH.Login(recOtherIP, reqOtherIP)
	if recOtherIP.Code != http.StatusOK {
		t.Fatalf("expected 200 from different IP because account counter was reset, got %d", recOtherIP.Code)
	}
}

func TestAuthHandler_DualTierRateLimit_SignupMassRegistration(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	cfg := testConfig()
	// Allow 2 signups per IP
	signupIPLimiter := ratelimit.NewLimiter(15*time.Minute, 2)
	signupLimiter := ratelimit.NewLimiter(15*time.Minute, 10)

	authH := NewAuthHandler(svc,
		WithAuthConfig(&cfg),
		WithAuthRateLimiters(ratelimit.RateLimiters{Signup: signupLimiter, SignupIP: signupIPLimiter}),
	)

	ip := "203.0.113.50:4321"

	for i := 1; i <= 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/signup", nil)
		req.RemoteAddr = ip
		b, _ := json.Marshal(auth.SignupRequest{
			Email:    fmt.Sprintf("mass_reg_%d@example.com", i),
			Password: "StrongPassword123!",
		})
		req.Body = io.NopCloser(bytes.NewReader(b))
		rec := httptest.NewRecorder()
		authH.Signup(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("signup %d: expected 200, got %d", i, rec.Code)
		}
	}

	// 3rd signup from same IP must be blocked by IP rate limiter
	req3 := httptest.NewRequest(http.MethodPost, "/auth/signup", nil)
	req3.RemoteAddr = ip
	b3, _ := json.Marshal(auth.SignupRequest{
		Email:    "mass_reg_3@example.com",
		Password: "StrongPassword123!",
	})
	req3.Body = io.NopCloser(bytes.NewReader(b3))
	rec3 := httptest.NewRecorder()
	authH.Signup(rec3, req3)

	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("signup 3: expected 429 Too Many Requests, got %d", rec3.Code)
	}
}

func TestLogout_CSRFAndAuthProtection(t *testing.T) {
	store := setupSessionTestStore(t)
	cfg := config.DefaultConfig()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}

	mockAuth := &mockAuthService{}
	h := New(cfg, mockAuth,
		WithStore(store),
		WithSessionService(sessSvc),
		WithSessionHandler(NewSessionHandler(sessSvc, &cfg)),
	)

	userID := uuid.New()
	if err := store.Users().Create(context.Background(), &db.User{ID: userID, Email: userID.String() + "@seed.example", PasswordHash: "hash", CredentialVersion: 0}); err != nil {
		t.Fatalf("failed to seed user: %v", err)
	}
	_, rawCookieID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeCookie, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("failed to create cookie session: %v", err)
	}
	_, rawBearerID, err := sessSvc.CreateSession(context.Background(), userID, 0, db.SessionTypeBearer, "127.0.0.1", "agent")
	if err != nil {
		t.Fatalf("failed to create bearer session: %v", err)
	}

	t.Run("cookie logout without CSRF token returns 403 Forbidden", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawCookieID})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden on missing CSRF token, got %d", rec.Code)
		}
	})

	t.Run("cookie logout with valid CSRF token returns 200 OK and revokes session", func(t *testing.T) {
		csrfVal := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawCookieID})
		req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: csrfVal})
		req.Header.Set(cfg.CSRF.HeaderName, csrfVal)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("bearer logout bypasses CSRF and returns 200 OK", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer "+rawBearerID)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("unauthenticated bearer logout returns 401 Unauthorized", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer 00000000000000000000000000000000")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
		}
	})
}

func TestAuthHandler_PureAssembler_Limiters(t *testing.T) {
	t.Run("omitted IP limiters remain nil", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.RateLimit.LoginIPMax = 5
		cfg.RateLimit.SignupIPMax = 5
		cfg.RateLimit.ResetIPMax = 5

		authH := NewAuthHandler(&mockAuthService{}, WithAuthConfig(&cfg))
		if authH.loginIPLimiter != nil || authH.signupIPLimiter != nil || authH.resetIPLimiter != nil {
			t.Fatal("expected omitted IP limiters to remain nil")
		}
	})

	t.Run("caller-injected limiters are preserved", func(t *testing.T) {
		cfg := config.DefaultConfig()
		loginIP := ratelimit.NewLimiter(time.Minute, 5)
		defer loginIP.Close()
		signupIP := ratelimit.NewLimiter(time.Minute, 5)
		defer signupIP.Close()
		resetIP := ratelimit.NewLimiter(time.Minute, 5)
		defer resetIP.Close()

		authH := NewAuthHandler(&mockAuthService{},
			WithAuthConfig(&cfg),
			WithAuthRateLimiters(ratelimit.RateLimiters{LoginIP: loginIP, SignupIP: signupIP, ResetIP: resetIP}),
		)
		if authH.loginIPLimiter != loginIP || authH.signupIPLimiter != signupIP || authH.resetIPLimiter != resetIP {
			t.Fatal("expected injected IP limiters to be preserved")
		}
	})
}

func TestAuthHandler_NilServiceFailsClosed(t *testing.T) {
	var typedNil *mockAuthService
	cases := []struct {
		name string
		h    *AuthHandler
	}{
		{name: "untyped nil", h: NewAuthHandler(nil)},
		{name: "typed nil", h: NewAuthHandler(typedNil)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			endpoints := []struct {
				name string
				fn   func(http.ResponseWriter, *http.Request)
			}{
				{name: "Signup", fn: tc.h.Signup},
				{name: "Login", fn: tc.h.Login},
				{name: "VerifyEmail", fn: tc.h.VerifyEmail},
				{name: "RequestPasswordReset", fn: tc.h.RequestPasswordReset},
				{name: "ResetPassword", fn: tc.h.ResetPassword},
			}

			for _, ep := range endpoints {
				t.Run(ep.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					ep.fn(rec, req)
					if rec.Code != http.StatusInternalServerError {
						t.Fatalf("%s status = %d; want 500", ep.name, rec.Code)
					}
					var body map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
						t.Fatalf("decode error JSON: %v", err)
					}
					if body["code"] != string(autherr.CodeInternalError) {
						t.Fatalf("%s error code = %v; want %s", ep.name, body["code"], autherr.CodeInternalError)
					}
				})
			}
		})
	}
}
