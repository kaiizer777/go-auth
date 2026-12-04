package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/oauth"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

// stubOAuthProvider scripts provider responses for handler-level OAuth tests.
type stubOAuthProvider struct {
	id      string
	info    *oauth.OAuthUser
	infoErr error
	exchErr error
}

func (f *stubOAuthProvider) ID() string { return f.id }

func (f *stubOAuthProvider) AuthURL(state, codeChallenge string) string {
	return "https://provider.example/auth?state=" + state + "&code_challenge=" + codeChallenge
}

func (f *stubOAuthProvider) AuthCodeURL(state, codeChallenge string, _ ...oauth.AuthCodeOption) string {
	return f.AuthURL(state, codeChallenge)
}

func (f *stubOAuthProvider) ExchangeCode(_ context.Context, code, _ string) (*oauth.OAuthToken, error) {
	if f.exchErr != nil {
		return nil, f.exchErr
	}
	if code == "" {
		return nil, autherr.New(autherr.CodeOAuthProviderError, "oauth token exchange failed", nil)
	}
	return &oauth.OAuthToken{AccessToken: "stub-access"}, nil
}

func (f *stubOAuthProvider) FetchUserInfo(_ context.Context, _ *oauth.OAuthToken) (*oauth.OAuthUser, error) {
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	return f.info, nil
}

func oauthTestConfig() config.Config {
	cfg := testConfig()
	cfg.SessionCookieSecure = false
	cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"
	cfg.OAuth.TokenKEK = "test-kid:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	return cfg
}

func oauthTestEnv(t *testing.T, info *oauth.OAuthUser, opts ...Option) (*memstore.Store, http.Handler) {
	t.Helper()
	store := setupTestStore(t)
	cfg := oauthTestConfig()
	stub := &stubOAuthProvider{id: "google", info: info}
	appleInfo := *info
	appleInfo.ProviderID = "apple"
	appleStub := &stubOAuthProvider{id: "apple", info: &appleInfo}
	reg := oauth.NewRegistry()
	for _, p := range []oauth.Provider{stub, appleStub} {
		if err := reg.Register(p); err != nil {
			t.Fatalf("reg.Register: %v", err)
		}
	}
	sessionSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("NewServiceWithStore: %v", err)
	}
	oauthSvc, err := oauth.NewServiceWithRegistry(store, sessionSvc, reg, &cfg)
	if err != nil {
		t.Fatalf("oauth.NewServiceWithRegistry: %v", err)
	}
	args := []Option{
		WithStore(store),
		WithSessionService(sessionSvc),
		WithOAuthRegistry(oauthSvc, reg),
	}
	args = append(args, opts...)
	h, err := New(cfg, nil, args...)
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}
	return store, h
}

// attachBrowserCookies forwards initiate cookies the way a browser would: Lax
// cookies are withheld on cross-site POST (Apple form_post) and Secure
// cookies need HTTPS. httptest applies no cookie policy, so tests that
// hand-inject with AddCookie cannot observe a SameSite break.
func attachBrowserCookies(req *http.Request, cookies []*http.Cookie) {
	https := req.URL.Scheme == "https" || req.TLS != nil
	for _, c := range cookies {
		if c.Secure && !https {
			continue
		}
		if req.Method == http.MethodPost && c.SameSite == http.SameSiteLaxMode {
			continue
		}
		req.AddCookie(c)
	}
}

// driveInitiate performs a real initiate through the router.
func driveInitiate(t *testing.T, h http.Handler, path string) (string, []*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("initiate %s: status = %d; want 302 (%s)", path, rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatalf("Location missing state: %q", loc)
	}
	return state, rec.Result().Cookies(), loc
}

func stateCookie(t *testing.T, cookies []*http.Cookie) *http.Cookie {
	t.Helper()
	for _, c := range cookies {
		if c.Name == "oauth_state" {
			return c
		}
	}
	t.Fatal("no oauth_state cookie issued")
	return nil
}

func TestOAuthInitiateRoute(t *testing.T) {
	t.Run("sets state cookie and 302s to provider", func(t *testing.T) {
		_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "s", Email: "a@b.c", EmailVerified: true})
		state, cookies, loc := driveInitiate(t, h, "/auth/oauth/google")
		if !strings.Contains(loc, "https://provider.example/auth") {
			t.Fatalf("Location = %q; want provider URL", loc)
		}
		if !strings.Contains(loc, "code_challenge=") {
			t.Fatalf("Location missing PKCE challenge: %q", loc)
		}
		c := stateCookie(t, cookies)
		if !c.HttpOnly || c.MaxAge <= 0 {
			t.Fatalf("state cookie HttpOnly=%v MaxAge=%d; want true/>0", c.HttpOnly, c.MaxAge)
		}
		if c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("GET-flow state cookie SameSite=%v; want Lax", c.SameSite)
		}
		_ = state
	})

	t.Run("apple initiate issues None Secure state cookie", func(t *testing.T) {
		_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "apple", ProviderUserID: "s", Email: "a@b.c", EmailVerified: true})
		_, cookies, _ := driveInitiate(t, h, "/auth/oauth/apple")
		c := stateCookie(t, cookies)
		if c.SameSite != http.SameSiteNoneMode {
			t.Fatalf("form_post state cookie SameSite=%v; want None", c.SameSite)
		}
		if !c.Secure {
			t.Fatal("form_post state cookie Secure=false; want true (None requires Secure)")
		}
	})

	t.Run("alias initiates identically", func(t *testing.T) {
		_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "s", Email: "a@b.c", EmailVerified: true})
		_, _, loc := driveInitiate(t, h, "/api/auth/oauth/google")
		if !strings.Contains(loc, "https://provider.example/auth") {
			t.Fatalf("alias Location = %q", loc)
		}
	})

	t.Run("non-canonical casing dispatches", func(t *testing.T) {
		_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "s", Email: "a@b.c", EmailVerified: true})
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/GOOGLE")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/GOOGLE/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("callback with non-canonical casing: status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("attached provider map dispatches", func(t *testing.T) {
		cfg := oauthTestConfig()
		store := setupTestStore(t)
		custom := &stubOAuthProvider{id: "custom-map", info: &oauth.OAuthUser{
			ProviderID: "custom-map", ProviderUserID: "map-sub", Email: "map@example.com", EmailVerified: true}}
		reg := oauth.NewRegistry()
		if err := reg.Register(custom); err != nil {
			t.Fatalf("reg.Register: %v", err)
		}
		sessSvc, err := session.NewServiceWithStore(store, &cfg)
		if err != nil {
			t.Fatalf("NewServiceWithStore: %v", err)
		}
		oauthSvc, err := oauth.NewServiceWithRegistry(store, sessSvc, reg, &cfg)
		if err != nil {
			t.Fatalf("oauth.NewServiceWithRegistry: %v", err)
		}
		h, err := New(cfg, nil, WithStore(store), WithOAuthRegistry(oauthSvc, reg))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		driveInitiate(t, h, "/auth/oauth/custom-map")
	})

	t.Run("attached registry dispatches dynamic providers", func(t *testing.T) {
		cfg := oauthTestConfig()
		store := setupTestStore(t)
		reg := oauth.NewRegistry()
		if err := reg.Register(&stubOAuthProvider{id: "custom-idp", info: &oauth.OAuthUser{
			ProviderID: "custom-idp", ProviderUserID: "reg-sub", Email: "reg@example.com", EmailVerified: true}}); err != nil {
			t.Fatalf("register provider: %v", err)
		}
		sessSvc, err := session.NewServiceWithStore(store, &cfg)
		if err != nil {
			t.Fatalf("NewServiceWithStore: %v", err)
		}
		oauthSvc, err := oauth.NewServiceWithRegistry(store, sessSvc, reg, &cfg)
		if err != nil {
			t.Fatalf("oauth.NewServiceWithRegistry: %v", err)
		}
		h, err := New(cfg, nil, WithStore(store), WithOAuthRegistry(oauthSvc, reg))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		driveInitiate(t, h, "/auth/oauth/custom-idp")
	})

	t.Run("attached providers without a service report the wiring bug", func(t *testing.T) {
		cfg := oauthTestConfig()
		reg := oauth.NewRegistry()
		if err := reg.Register(&stubOAuthProvider{id: "google"}); err != nil {
			t.Fatalf("reg.Register: %v", err)
		}
		h, err := New(cfg, nil, WithOAuthRegistry(nil, reg))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d; want 500 (%s)", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeInternalError {
			t.Fatalf("code = %s; want INTERNAL_ERROR", code)
		}
	})

	t.Run("unknown provider 404s", func(t *testing.T) {
		_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "s", Email: "a@b.c", EmailVerified: true})
		for _, path := range []string{"/auth/oauth/discord", "/api/auth/oauth/microsoft"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s: status = %d; want 404", path, rec.Code)
			}
			if code := decodeErrCode(t, rec); code != autherr.CodeOAuthProviderNotFound {
				t.Fatalf("%s: code = %s; want OAUTH_PROVIDER_NOT_FOUND", path, code)
			}
		}
	})
}

func TestOAuthCallbackRoute(t *testing.T) {
	callbackInfo := func() *oauth.OAuthUser {
		return &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-1", Email: "jane@example.com", EmailVerified: true}
	}

	t.Run("tampered state 403s without touching DB", func(t *testing.T) {
		store, h := oauthTestEnv(t, callbackInfo())
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state+"-bad", nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d; want 403", rec.Code)
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeOAuthStateInvalid {
			t.Fatalf("code = %s; want OAUTH_STATE_INVALID", code)
		}
		if _, err := store.OAuthAccounts().GetByProvider(context.Background(), "google", "", "sub-1"); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("unexpected oauth link created: err = %v", err)
		}
		if _, err := store.Users().GetByEmail(context.Background(), "jane@example.com"); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("unexpected user created: err = %v", err)
		}
	})

	t.Run("unverified email registers unverified user", func(t *testing.T) {
		store, h := oauthTestEnv(t,
			&oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-9", Email: "new@example.com"})
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
		user, err := store.Users().GetByEmail(context.Background(), "new@example.com")
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if user.EmailVerified {
			t.Fatal("user EmailVerified = true; want false")
		}
		links, err := store.OAuthAccounts().GetByUserID(context.Background(), user.ID)
		if err != nil || len(links) != 1 {
			t.Fatalf("links = %d, err = %v; want 1 unverified link", len(links), err)
		}
		if links[0].Verified {
			t.Fatal("link Verified = true; want false for an unattested address")
		}
		sessions, err := store.Sessions().ListByUserID(context.Background(), user.ID)
		if err != nil || len(sessions) != 1 {
			t.Fatalf("sessions = %d, err = %v; want 1", len(sessions), err)
		}
	})

	t.Run("unverified email cannot merge into existing account", func(t *testing.T) {
		store, h := oauthTestEnv(t,
			&oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-10", Email: "victim@example.com"})
		victim := db.User{ID: uuid.New(), Email: "victim@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := store.Users().Create(context.Background(), &victim); err != nil {
			t.Fatalf("seed: %v", err)
		}
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d; want 400 (%s)", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeOAuthEmailUnverified {
			t.Fatalf("code = %s; want OAUTH_EMAIL_UNVERIFIED", code)
		}
		if links, err := store.OAuthAccounts().GetByUserID(context.Background(), victim.ID); err != nil || len(links) != 0 {
			t.Fatalf("links = %d, err = %v; want 0", len(links), err)
		}
		if sessions, err := store.Sessions().ListByUserID(context.Background(), victim.ID); err != nil || len(sessions) != 0 {
			t.Fatalf("sessions = %d, err = %v; want 0", len(sessions), err)
		}
		after, err := store.Users().GetByID(context.Background(), victim.ID)
		if err != nil {
			t.Fatalf("victim missing: %v", err)
		}
		if after.PasswordHash != "hash" || !after.EmailVerified {
			t.Fatalf("victim mutated: %+v", after)
		}
	})

	t.Run("verified email creates user then 302s", func(t *testing.T) {
		store, h := oauthTestEnv(t, callbackInfo())
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
		if loc := rec.Header().Get("Location"); loc != "/" {
			t.Fatalf("Location = %q; want /", loc)
		}
		user, err := store.Users().GetByEmail(context.Background(), "jane@example.com")
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if !user.EmailVerified || user.PasswordHash != "" {
			t.Fatalf("verified=%v hash=%q; want true/empty", user.EmailVerified, user.PasswordHash)
		}
	})

	t.Run("verified email links existing user without dup", func(t *testing.T) {
		store, h := oauthTestEnv(t, callbackInfo())
		existing := db.User{ID: uuid.New(), Email: "jane@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := store.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed: %v", err)
		}
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
		links, err := store.OAuthAccounts().GetByUserID(context.Background(), existing.ID)
		if err != nil || len(links) != 1 {
			t.Fatalf("links = %d, err = %v; want 1", len(links), err)
		}
	})

	t.Run("repeat login reuses link with fresh session", func(t *testing.T) {
		store, h := oauthTestEnv(t, callbackInfo())
		for i := 0; i < 2; i++ {
			state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
			req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
			req.AddCookie(stateCookie(t, cookies))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusFound {
				t.Fatalf("login %d: status = %d (%s)", i, rec.Code, rec.Body.String())
			}
		}
		user, err := store.Users().GetByEmail(context.Background(), "jane@example.com")
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		links, _ := store.OAuthAccounts().GetByUserID(context.Background(), user.ID)
		sessions, _ := store.Sessions().ListByUserID(context.Background(), user.ID)
		if len(links) != 1 || len(sessions) != 2 {
			t.Fatalf("links=%d sessions=%d; want 1/2", len(links), len(sessions))
		}
	})

	t.Run("form_post callback succeeds without CSRF tokens", func(t *testing.T) {
		_, h := oauthTestEnv(t, callbackInfo())
		// POST alias route with urlencoded body; no CSRF cookie/header attached.
		state, cookies, _ := driveInitiate(t, h, "/api/auth/oauth/apple")
		sc := stateCookie(t, cookies)
		if sc.SameSite != http.SameSiteNoneMode || !sc.Secure {
			t.Fatalf("form_post state cookie SameSite=%v Secure=%v; want None/true", sc.SameSite, sc.Secure)
		}
		req := httptest.NewRequest(http.MethodPost, "https://example.com/api/auth/oauth/apple/callback",
			strings.NewReader(url.Values{"code": {"c"}, "state": {state}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachBrowserCookies(req, cookies)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("POST callback: status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("provider error param maps to 502", func(t *testing.T) {
		_, h := oauthTestEnv(t, callbackInfo())
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?error=access_denied", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d; want 502", rec.Code)
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeOAuthProviderError {
			t.Fatalf("code = %s; want OAUTH_PROVIDER_ERROR", code)
		}
	})

	t.Run("JSON accept returns 200 payload", func(t *testing.T) {
		_, h := oauthTestEnv(t, callbackInfo())
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			UserID uuid.UUID `json:"user_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.UserID == uuid.Nil {
			t.Fatal("empty user_id in JSON response")
		}
	})

	t.Run("JSON branch sanitizes attacker redirect", func(t *testing.T) {
		_, h := oauthTestEnv(t, callbackInfo())
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google?redirect_url=https://evil.example/phish")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			RedirectURL string `json:"redirect_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.RedirectURL != "/" {
			t.Fatalf("redirect_url = %q; want /", body.RedirectURL)
		}
	})

	t.Run("provider error clears single-use state cookie", func(t *testing.T) {
		_, h := oauthTestEnv(t, callbackInfo())
		_, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?error=access_denied", nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d; want 502", rec.Code)
		}
		cleared := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == "oauth_state" && c.MaxAge == -1 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatal("oauth_state cookie not cleared on provider error")
		}
	})

	t.Run("nil oauth service maps to internal error", func(t *testing.T) {
		cfg := oauthTestConfig()
		h := &Handler{cfg: cfg}
		cases := []struct {
			name string
			run  func(rec *httptest.ResponseRecorder, req *http.Request)
		}{
			{"initiate", func(rec *httptest.ResponseRecorder, req *http.Request) { h.OAuthInitiate(rec, req) }},
			{"callback", func(rec *httptest.ResponseRecorder, req *http.Request) { h.OAuthCallback(rec, req) }},
		}
		for _, tc := range cases {
			req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
			req.SetPathValue("provider", "google")
			rec := httptest.NewRecorder()
			tc.run(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s: status = %d; want 500", tc.name, rec.Code)
			}
			if code := decodeErrCode(t, rec); code != autherr.CodeInternalError {
				t.Fatalf("%s: code = %s; want INTERNAL_ERROR", tc.name, code)
			}
		}
	})

	t.Run("unverified local blocks link with 409", func(t *testing.T) {
		store, h := oauthTestEnv(t, callbackInfo())
		local := db.User{ID: uuid.New(), Email: "jane@example.com", PasswordHash: "hash", EmailVerified: false}
		if err := store.Users().Create(context.Background(), &local); err != nil {
			t.Fatalf("seed: %v", err)
		}
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d; want 409 (%s)", rec.Code, rec.Body.String())
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeOAuthAccountLinkConflict {
			t.Fatalf("code = %s; want OAUTH_ACCOUNT_LINK_CONFLICT", code)
		}
	})
}

func TestOAuthCallbackBearerBranch(t *testing.T) {
	bearerInfo := &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-bearer", Email: "bearer@example.com", EmailVerified: true}
	cases := []struct {
		name  string
		apply func(*http.Request)
	}{
		{"type query", func(r *http.Request) {
			q := r.URL.Query()
			q.Set("type", "bearer")
			r.URL.RawQuery = q.Encode()
		}},
		{"auth type header", func(r *http.Request) { r.Header.Set("X-Auth-Type", "bearer") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, h := oauthTestEnv(t, bearerInfo)
			state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
			req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
			tc.apply(req)
			req.AddCookie(stateCookie(t, cookies))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q; want no-store", got)
			}
			if got := rec.Header().Get("Pragma"); got != "no-cache" {
				t.Errorf("Pragma = %q; want no-cache", got)
			}
			var body struct {
				UserID    uuid.UUID `json:"user_id"`
				Token     string    `json:"token"`
				ExpiresAt time.Time `json:"expires_at"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body.Token == "" {
				t.Fatal("bearer branch returned no token")
			}
			cfg := oauthTestConfig()
			for _, c := range rec.Result().Cookies() {
				if c.Name == cfg.SessionCookieName {
					t.Fatal("bearer branch must not set a session cookie")
				}
			}
			svc, err := session.NewServiceWithStore(store, &cfg)
			if err != nil {
				t.Fatalf("NewServiceWithStore: %v", err)
			}
			sess, err := svc.GetSession(context.Background(), body.Token)
			if err != nil {
				t.Fatalf("bearer token rejected: %v", err)
			}
			if sess.Type != db.SessionTypeBearer {
				t.Fatalf("session type = %q; want bearer", sess.Type)
			}
			if sess.UserID != body.UserID {
				t.Fatal("token session user mismatch")
			}
		})
	}
}

func TestOAuthCallbackIssuesCSRF(t *testing.T) {
	csrfInfo := &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-csrf", Email: "csrf@example.com", EmailVerified: true}

	t.Run("302 sets CSRF cookie", func(t *testing.T) {
		_, h := oauthTestEnv(t, csrfInfo)
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d; want 302 (%s)", rec.Code, rec.Body.String())
		}
		cfg := oauthTestConfig()
		found := ""
		for _, c := range rec.Result().Cookies() {
			if c.Name == cfg.CSRFCookieName {
				found = c.Value
			}
		}
		if found == "" {
			t.Fatal("302 branch issued no CSRF cookie")
		}
	})

	t.Run("JSON returns csrf_token matching cookie", func(t *testing.T) {
		_, h := oauthTestEnv(t, csrfInfo)
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			CSRFToken string `json:"csrf_token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.CSRFToken == "" {
			t.Fatal("JSON branch returned no csrf_token")
		}
		cfg := oauthTestConfig()
		cookieVal := ""
		for _, c := range rec.Result().Cookies() {
			if c.Name == cfg.CSRFCookieName {
				cookieVal = c.Value
			}
		}
		if cookieVal == "" {
			t.Fatal("JSON branch issued no CSRF cookie")
		}
		if body.CSRFToken != cookieVal {
			t.Fatal("csrf_token body does not match CSRF cookie")
		}
	})
}

func TestOAuthCallbackFormPostProviderError(t *testing.T) {
	_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-err", Email: "err@example.com", EmailVerified: true})
	state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
	form := url.Values{"error": {"access_denied"}, "state": {state}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/auth/oauth/google/callback",
		strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(stateCookie(t, cookies))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d; want 502", rec.Code)
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeOAuthProviderError {
		t.Fatalf("code = %s; want OAUTH_PROVIDER_ERROR", code)
	}
}

func TestOAuthCallbackCookieJSONSetsNoStore(t *testing.T) {
	_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-nostore-json", Email: "nostore-json@example.com", EmailVerified: true})
	state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
	req.Header.Set("Accept", "application/json")
	req.AddCookie(stateCookie(t, cookies))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma = %q; want no-cache", got)
	}
}

func TestOAuthCallbackRedirectSetsNoStore(t *testing.T) {
	_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-nostore-302", Email: "nostore-302@example.com", EmailVerified: true})
	state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
	req.AddCookie(stateCookie(t, cookies))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d; want 302 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma = %q; want no-cache", got)
	}
}

func TestOAuthCallbackFailureHasNoCacheHeaders(t *testing.T) {
	store, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-nostore-fail", Email: "nostore-fail@example.com"})
	existing := db.User{ID: uuid.New(), Email: "nostore-fail@example.com", PasswordHash: "hash", EmailVerified: true}
	if err := store.Users().Create(context.Background(), &existing); err != nil {
		t.Fatalf("seed: %v", err)
	}
	state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
	req.AddCookie(stateCookie(t, cookies))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (%s)", rec.Code, rec.Body.String())
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeOAuthEmailUnverified {
		t.Fatalf("code = %s; want OAUTH_EMAIL_UNVERIFIED", code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "" {
		t.Errorf("Cache-Control = %q; want empty on failure", got)
	}
	if got := rec.Header().Get("Pragma"); got != "" {
		t.Errorf("Pragma = %q; want empty on failure", got)
	}
}

type stubCallbackOAuthService struct {
	callbackFn func(ctx context.Context, w http.ResponseWriter, r *http.Request, providerID, code, state string, sessType db.SessionType) (*session.Session, string, string, error)
}

func (s *stubCallbackOAuthService) InitiateFlow(w http.ResponseWriter, r *http.Request, providerID string) (string, error) {
	return "https://example.com/auth", nil
}

func (s *stubCallbackOAuthService) HandleCallback(ctx context.Context, w http.ResponseWriter, r *http.Request, providerID, code, state string, sessType db.SessionType) (*session.Session, string, string, error) {
	if s.callbackFn != nil {
		return s.callbackFn(ctx, w, r, providerID, code, state, sessType)
	}
	return nil, "", "", nil
}

func (s *stubCallbackOAuthService) LinkedAccountToken(context.Context, uuid.UUID, string) (*oauth.OAuthToken, error) {
	return nil, nil
}

func TestOAuthRateLimited(t *testing.T) {
	rlInfo := &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-rl", Email: "rl@example.com", EmailVerified: true}

	t.Run("initiate throttled per IP", func(t *testing.T) {
		_, h := oauthTestEnv(t, rlInfo, WithOAuthIPLimiters(ratelimit.NewLimiter(time.Minute, 1)))
		first := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
		firstRec := httptest.NewRecorder()
		h.ServeHTTP(firstRec, first)
		if firstRec.Code != http.StatusFound {
			t.Fatalf("first initiate: status = %d; want 302", firstRec.Code)
		}
		second := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
		secondRec := httptest.NewRecorder()
		h.ServeHTTP(secondRec, second)
		if secondRec.Code != http.StatusTooManyRequests {
			t.Fatalf("second initiate: status = %d; want 429", secondRec.Code)
		}
		if code := decodeErrCode(t, secondRec); code != autherr.CodeRateLimitExceeded {
			t.Fatalf("code = %s; want RATE_LIMIT_EXCEEDED", code)
		}
	})

	t.Run("callback throttled per IP", func(t *testing.T) {
		_, h := oauthTestEnv(t, rlInfo, WithOAuthIPLimiters(ratelimit.NewLimiter(time.Minute, 1)))
		state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback?code=c&state="+state, nil)
		req.AddCookie(stateCookie(t, cookies))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("callback: status = %d; want 429", rec.Code)
		}
		if code := decodeErrCode(t, rec); code != autherr.CodeRateLimitExceeded {
			t.Fatalf("code = %s; want RATE_LIMIT_EXCEEDED", code)
		}
	})

	t.Run("default limiter allows normal use", func(t *testing.T) {
		_, h := oauthTestEnv(t, rlInfo)
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("initiate with default limiter: status = %d; want 302", rec.Code)
		}
	})

	t.Run("upstream rate limit with Retry-After header", func(t *testing.T) {
		mockSvc := &stubCallbackOAuthService{
			callbackFn: func(ctx context.Context, w http.ResponseWriter, r *http.Request, providerID, code, state string, sessType db.SessionType) (*session.Session, string, string, error) {
				return nil, "", "", &oauth.RateLimitError{RetryAfter: 42, Err: autherr.ErrOAuthRateLimitExceeded}
			},
		}
		reg := oauth.NewRegistry()
		if err := reg.Register(&stubOAuthProvider{id: "x"}); err != nil {
			t.Fatalf("reg.Register: %v", err)
		}
		h, err := New(config.DefaultConfig(), nil, WithOAuthRegistry(mockSvc, reg))
		if err != nil {
			t.Fatalf("handler.New: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback?code=c&state=s", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests, got %d", rec.Code)
		}
		if ra := rec.Header().Get("Retry-After"); ra != "42" {
			t.Fatalf("expected Retry-After 42, got %q", ra)
		}
	})
}

func TestOAuthTransportSelection(t *testing.T) {
	t.Run("selector truth table", func(t *testing.T) {
		cases := []struct {
			name       string
			method     string
			target     string
			headers    map[string]string
			body       string
			wantBearer bool
			wantJSON   bool
		}{
			{"cookie default", http.MethodGet, "/auth/oauth/google/callback",
				nil, "", false, false},
			{"bearer header", http.MethodGet, "/auth/oauth/google/callback",
				map[string]string{"X-Auth-Type": "bearer"}, "", true, true},
			{"bearer query", http.MethodGet, "/auth/oauth/google/callback?type=bearer",
				nil, "", true, true},
			{"json accept", http.MethodGet, "/auth/oauth/google/callback",
				map[string]string{"Accept": "application/json"}, "", false, true},
			{"both selectors", http.MethodGet, "/auth/oauth/google/callback?type=bearer",
				map[string]string{"Accept": "application/json"}, "", true, true},
			{"post form_post bearer query", http.MethodPost, "/api/auth/oauth/apple/callback?type=bearer",
				map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "code=c", true, true},
			{"post form_post body type ignored", http.MethodPost, "/api/auth/oauth/apple/callback",
				map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "code=c&type=bearer", false, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var body *strings.Reader
				if tc.body != "" {
					body = strings.NewReader(tc.body)
				} else {
					body = strings.NewReader("")
				}
				req := httptest.NewRequest(tc.method, tc.target, body)
				for k, v := range tc.headers {
					req.Header.Set(k, v)
				}
				bearer, wantJSON := oauthTransport(req)
				if bearer != tc.wantBearer || wantJSON != tc.wantJSON {
					t.Fatalf("oauthTransport = (%v,%v); want (%v,%v)", bearer, wantJSON, tc.wantBearer, tc.wantJSON)
				}
			})
		}
	})

	t.Run("post form_post bearer query mints bearer session", func(t *testing.T) {
		store, h := oauthTestEnv(t,
			&oauth.OAuthUser{ProviderID: "apple", ProviderUserID: "sub-post-bearer", Email: "post-bearer@example.com", EmailVerified: true})
		state, cookies, _ := driveInitiate(t, h, "/api/auth/oauth/apple")
		req := httptest.NewRequest(http.MethodPost, "https://example.com/api/auth/oauth/apple/callback?type=bearer",
			strings.NewReader(url.Values{"code": {"c"}, "state": {state}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachBrowserCookies(req, cookies)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200 (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Token == "" {
			t.Fatal("bearer branch returned no token")
		}
		cfg := oauthTestConfig()
		for _, c := range rec.Result().Cookies() {
			if c.Name == cfg.SessionCookieName {
				t.Fatal("bearer branch must not set a session cookie")
			}
		}
		user, err := store.Users().GetByEmail(context.Background(), "post-bearer@example.com")
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		sessions, err := store.Sessions().ListByUserID(context.Background(), user.ID)
		if err != nil || len(sessions) != 1 {
			t.Fatalf("sessions = %d, err = %v; want 1", len(sessions), err)
		}
	})
}

func TestSafeOAuthRedirect(t *testing.T) {
	cases := []struct {
		name   string
		target string
		want   string
	}{
		{"empty defaults to root", "", "/"},
		{"absolute url rejected", "http://evil.example/phish", "/"},
		{"protocol relative rejected", "//evil.example", "/"},
		{"slash backslash rejected", "/\\evil.example", "/"},
		{"double backslash rejected", "\\\\evil.example", "/"},
		{"space prefix rejected", " /path", "/"},
		{"tab prefix rejected", "\t/path", "/"},
		{"cr suffix rejected", "/path\r", "/"},
		{"lf suffix rejected", "/path\n", "/"},
		{"relative path allowed", "/path", "/path"},
		{"query string allowed", "/?q=1", "/?q=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeOAuthRedirect(tc.target); got != tc.want {
				t.Fatalf("safeOAuthRedirect(%q) = %q; want %q", tc.target, got, tc.want)
			}
		})
	}
}

func TestOAuthCallbackFormPostOversize(t *testing.T) {
	_, h := oauthTestEnv(t, &oauth.OAuthUser{ProviderID: "google", ProviderUserID: "sub-oversize", Email: "oversize@example.com", EmailVerified: true})
	state, cookies, _ := driveInitiate(t, h, "/auth/oauth/google")
	oversized := "code=c&state=" + state + "&pad=" + strings.Repeat("a", 1<<20)
	req := httptest.NewRequest(http.MethodPost, "/auth/oauth/google/callback", strings.NewReader(oversized))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(stateCookie(t, cookies))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (%s)", rec.Code, rec.Body.String())
	}
	if code := decodeErrCode(t, rec); code != autherr.CodeValidationError {
		t.Fatalf("code = %s; want VALIDATION_ERROR", code)
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "oauth_state" && c.MaxAge == -1 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("state cookie not cleared on unreadable form")
	}
}
