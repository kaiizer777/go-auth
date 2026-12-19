//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/auth"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

// seedDeletionChildren inserts one row in every user-owned child table.
func seedDeletionChildren(t *testing.T, database *gorm.DB, uid uuid.UUID) {
	t.Helper()
	now := time.Now().UTC()
	s := uid.String()
	rows := []any{
		&gormstore.Session{
			ID: uuid.New(), UserID: uid,
			IDHash: "seedhash-" + s, UserAgent: "ua",
			LastActiveAt: now, AbsoluteExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		},
		&gormstore.VerificationToken{
			TokenHash: []byte("vtok-" + s), UserID: uid,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		},
		&gormstore.PasswordResetToken{
			TokenHash: []byte("rtok-" + s), UserID: uid,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		},
		&gormstore.OAuthAccount{
			ID: uuid.New(), UserID: uid,
			ProviderID: "google", ProviderUserID: "p-" + s,
			Email: "seed@example.com", Verified: true,
			CreatedAt: now, UpdatedAt: now,
		},
		&gormstore.TOTPSecret{
			ID: uuid.New(), UserID: uid,
			EncryptedSecret: []byte("secret"),
			BackupCodes:     []byte("[]"),
			CreatedAt:       now, UpdatedAt: now,
		},
		&gormstore.TOTPUsedCode{
			ID: uuid.New(), UserID: uid,
			CodeHash: []byte("code-" + s), UsedAt: now,
		},
		&gormstore.TwoFactorToken{
			ID: uuid.New(), UserID: uid,
			TokenHash: []byte("2fa-" + s),
			ExpiresAt: now.Add(time.Hour),
		},
	}
	for _, row := range rows {
		if err := database.Create(row).Error; err != nil {
			t.Fatalf("seed child %T: %v", row, err)
		}
	}
}

func countDeletionRows(
	t *testing.T,
	database *gorm.DB,
	dest any,
	column string,
	uid uuid.UUID,
) int64 {
	t.Helper()
	var n int64
	err := database.Model(dest).
		Where(column+" = ?", uid).
		Count(&n).Error
	if err != nil {
		t.Fatalf("count %T: %v", dest, err)
	}
	return n
}

func bearerLogin(
	t *testing.T,
	app *goauth.Auth,
	email, pass string,
) (*httptest.ResponseRecorder, string) {
	t.Helper()
	body, _ := json.Marshal(
		auth.LoginRequest{Email: email, Password: pass},
	)
	req := httptest.NewRequest(
		http.MethodPost, "/auth/login", bytes.NewReader(body),
	)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Type", "bearer")
	csrfRec := httptest.NewRecorder()
	app.Handler().ServeHTTP(csrfRec, httptest.NewRequest(http.MethodGet, "/auth/csrf", nil))
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/csrf: expected 200, got %d", csrfRec.Code)
	}
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(csrfRec.Body.Bytes(), &csrfBody); err != nil {
		t.Fatalf("decode csrf token: %v", err)
	}
	if len(csrfBody.CSRFToken) != 64 {
		t.Fatalf("expected 64-char csrf token, got %q", csrfBody.CSRFToken)
	}
	found := false
	for _, c := range csrfRec.Result().Cookies() {
		if c.Value == csrfBody.CSRFToken {
			req.AddCookie(c)
			found = true
		}
	}
	if !found {
		t.Fatal("no CSRF cookie matching JSON token")
	}
	req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec, ""
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode bearer login: %v", err)
	}
	return rec, resp.Token
}

func authedRequest(
	app *goauth.Auth,
	method, path, token string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	return rec
}

// HTTP deletion lifecycle on the migrated (FK) schema. The AutoMigrate
// sweep proof lives in db/gorm; this proves handler, service, session
// reuse, re-login, and re-registration behavior end to end.
func TestAccountDeletionLifecycle(t *testing.T) {
	database, cfg := setupDB(t)
	cfg.DisableAsyncEmailDispatch = true
	cfg.Password.DisableEmailVerification = true
	cfg.Session.DisableSessionCookieSecure = true
	cfg.EmailHooks.SendVerificationEmail = func(
		_ context.Context, _, _ string,
	) error {
		return nil
	}
	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New: %v", err)
	}
	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	defer func() { _ = app.Close() }()

	ctx := context.Background()
	const pass = "SecurePassword123!"
	victim, err := app.AuthService().Signup(ctx, auth.SignupRequest{
		Email: "victim@example.com", Password: pass,
	})
	if err != nil || victim == nil {
		t.Fatalf("victim signup: user=%v err=%v", victim, err)
	}
	tenant, err := app.AuthService().Signup(ctx, auth.SignupRequest{
		Email: "tenant@example.com", Password: pass,
	})
	if err != nil || tenant == nil {
		t.Fatalf("tenant signup: user=%v err=%v", tenant, err)
	}
	seedDeletionChildren(t, database, victim.ID)
	seedDeletionChildren(t, database, tenant.ID)

	_, token := bearerLogin(t, app, "victim@example.com", pass)
	if token == "" {
		t.Fatal("expected bearer token from victim login")
	}
	if rec := authedRequest(
		app, http.MethodGet, "/auth/session", token,
	); rec.Code != http.StatusOK {
		t.Fatalf("live session check: expected 200, got %d", rec.Code)
	}

	// Successful DELETE clears both cookies, even for bearer callers.
	rec := authedRequest(
		app, http.MethodDelete, "/auth/user", token,
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /auth/user: expected 200, got %d (%s)",
			rec.Code, rec.Body.String())
	}
	cleared := map[string]bool{}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge == -1 {
			cleared[c.Name] = true
		}
	}
	for _, name := range []string{
		cfg.Session.CookieName, cfg.CSRF.CookieName,
	} {
		if !cleared[name] {
			t.Errorf("cookie %q not cleared on deletion", name)
		}
	}

	// The dead token is rejected, and a second DELETE fails too.
	if rec := authedRequest(
		app, http.MethodGet, "/auth/session", token,
	); rec.Code != http.StatusUnauthorized {
		t.Errorf("reused session: expected 401, got %d", rec.Code)
	}
	if rec := authedRequest(
		app, http.MethodDelete, "/auth/user", token,
	); rec.Code != http.StatusUnauthorized {
		t.Errorf("second DELETE: expected 401, got %d", rec.Code)
	}

	// Old credentials fail indistinguishably from a wrong password
	// for a live account.
	oldRec, _ := bearerLogin(t, app, "victim@example.com", pass)
	wrongRec, _ := bearerLogin(t, app, "tenant@example.com", "WrongPass123!")
	if oldRec.Code != http.StatusUnauthorized ||
		wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected both logins 401, got %d and %d",
			oldRec.Code, wrongRec.Code)
	}
	var oldEnv, wrongEnv struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(oldRec.Body.Bytes(), &oldEnv)
	_ = json.Unmarshal(wrongRec.Body.Bytes(), &wrongEnv)
	if oldEnv != wrongEnv {
		t.Errorf("old-login envelope %+v differs from wrong-password %+v",
			oldEnv, wrongEnv)
	}
	if strings.Contains(oldRec.Body.String(), "victim@") {
		t.Errorf("old-login response leaks account existence: %s",
			oldRec.Body.String())
	}

	// Zero child rows for the deleted user; the deletion audit row
	// survives; the co-tenant is untouched.
	children := []struct {
		name   string
		dest   any
		column string
	}{
		{"sessions", &gormstore.Session{}, "user_id"},
		{"verification_tokens", &gormstore.VerificationToken{}, "user_id"},
		{"password_reset_tokens", &gormstore.PasswordResetToken{}, "user_id"},
		{"oauth_accounts", &gormstore.OAuthAccount{}, "user_id"},
		{"totp_secrets", &gormstore.TOTPSecret{}, "user_id"},
		{"totp_used_codes", &gormstore.TOTPUsedCode{}, "user_id"},
		{"two_factor_tokens", &gormstore.TwoFactorToken{}, "user_id"},
	}
	for _, c := range children {
		if n := countDeletionRows(
			t, database, c.dest, c.column, victim.ID,
		); n != 0 {
			t.Errorf("%s for deleted user = %d, want 0", c.name, n)
		}
		if n := countDeletionRows(
			t, database, c.dest, c.column, tenant.ID,
		); n < 1 {
			t.Errorf("%s for surviving tenant = %d, want >= 1",
				c.name, n)
		}
	}
	if n := countDeletionRows(
		t, database, &gormstore.ClaimedEmail{},
		"owner_user_id", victim.ID,
	); n != 0 {
		t.Errorf("claims for deleted user = %d, want 0", n)
	}
	var auditN int64
	if err := database.Model(&gormstore.AuditLog{}).
		Where("user_id = ? AND event_type = ?",
			victim.ID, "audit.user_deleted").
		Count(&auditN).Error; err != nil {
		t.Fatalf("count deletion audit rows: %v", err)
	}
	if auditN != 1 {
		t.Errorf("deletion audit rows = %d, want 1", auditN)
	}

	// Same-email re-signup succeeds with a fresh identity, and a
	// fresh-session DELETE for the new account succeeds.
	again, err := app.AuthService().Signup(ctx, auth.SignupRequest{
		Email: "victim@example.com", Password: pass,
	})
	if err != nil || again == nil {
		t.Fatalf("re-signup: user=%v err=%v", again, err)
	}
	if again.ID == victim.ID {
		t.Fatal("re-signup reused the deleted user ID")
	}
	_, token2 := bearerLogin(t, app, "victim@example.com", pass)
	if token2 == "" {
		t.Fatal("expected bearer token after re-signup")
	}
	if rec := authedRequest(
		app, http.MethodDelete, "/auth/user", token2,
	); rec.Code != http.StatusOK {
		t.Errorf("DELETE for re-registered account: expected 200, got %d (%s)",
			rec.Code, rec.Body.String())
	}
}
