package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/session"
)

// stubProvider is a scriptable Provider fake for linking-engine tests.
type stubProvider struct {
	mu         sync.Mutex
	id         string
	info       *OAuthUser
	infoErr    error
	exchErr    error
	gotVerifer string
	calls      int
	exchanges  int
	token      *OAuthToken
	infoFunc   func() *OAuthUser
}

func (f *stubProvider) ID() string { return f.id }

func (f *stubProvider) AuthURL(state, codeChallenge string) string {
	return "https://provider.example/auth?state=" + state + "&code_challenge=" + codeChallenge
}

func (f *stubProvider) AuthCodeURL(state, codeChallenge string, _ ...AuthCodeOption) string {
	return f.AuthURL(state, codeChallenge)
}

func (f *stubProvider) ExchangeCode(_ context.Context, code, codeVerifier string) (*OAuthToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.exchErr != nil {
		return nil, f.exchErr
	}
	if code == "" {
		return nil, autherr.New(autherr.CodeOAuthProviderError, "oauth token exchange failed", nil)
	}
	f.exchanges++
	f.gotVerifer = codeVerifier
	if f.token != nil {
		return f.token, nil
	}
	return &OAuthToken{AccessToken: "stub-access"}, nil
}

func (f *stubProvider) FetchUserInfo(_ context.Context, _ *OAuthToken) (*OAuthUser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	if f.infoFunc != nil {
		return f.infoFunc(), nil
	}
	return f.info, nil
}

// testTokenKEK is a fixed keyring: kid "test-kid" over the 32 bytes 0x00-0x1f.
const testTokenKEK = "test-kid:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func serviceTestConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/testdb"
	cfg.BaseURL = "https://example.com"
	cfg.Session.DisableSessionCookieSecure = true
	cfg.OAuth.StateSecret = "test-state-secret-at-least-32-bytes!"
	cfg.OAuth.TokenKEK = testTokenKEK
	return &cfg
}

func serviceTestStore(t *testing.T) *memstore.Store {
	t.Helper()
	return memstore.New()
}

func mustNewSessionService(t *testing.T, store db.Store, cfg *config.Config) session.Service {
	t.Helper()
	svc, err := session.NewServiceWithStore(store, cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	return svc
}

func mustNewServiceWithProviders(t *testing.T, store db.Store, sessionSvc session.Service, providers map[string]Provider, cfg *config.Config) Service {
	t.Helper()
	reg := NewRegistry()
	for _, p := range providers {
		if p != nil {
			if err := reg.Register(p); err != nil {
				t.Fatalf("reg.Register: %v", err)
			}
		}
	}
	return mustNewServiceWithRegistry(t, store, sessionSvc, reg, cfg)
}

func mustNewServiceWithRegistry(t *testing.T, store db.Store, sessionSvc session.Service, registry Registry, cfg *config.Config) Service {
	t.Helper()
	svc, err := NewServiceWithRegistry(store, sessionSvc, registry, cfg)
	if err != nil {
		t.Fatalf("NewServiceWithRegistry: %v", err)
	}
	return svc
}

func setupServiceTest(t *testing.T, info *OAuthUser) (*memstore.Store, *config.Config, *stubProvider, Service) {
	t.Helper()
	store := serviceTestStore(t)
	cfg := serviceTestConfig()
	stub := &stubProvider{id: "google", info: info}
	svc := mustNewServiceWithProviders(t, store, mustNewSessionService(t, store, cfg),
		map[string]Provider{"google": stub}, cfg)
	return store, cfg, stub, svc
}

func mustInitiate(t *testing.T, svc Service, cfg *config.Config, providerID string) (string, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/"+providerID, nil)
	authURL, err := svc.InitiateFlow(rec, req, providerID)
	if err != nil {
		t.Fatalf("InitiateFlow = %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	state := u.Query().Get("state")
	if state == "" || u.Query().Get("code_challenge") == "" {
		t.Fatalf("authURL missing state/challenge: %q", authURL)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.OAuth.StateCookieName {
			return state, c
		}
	}
	t.Fatalf("no %q cookie issued", cfg.OAuth.StateCookieName)
	return "", nil
}

func callbackRequest(state string, cookie *http.Cookie) (*httptest.ResponseRecorder, *http.Request) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback", nil)
	req.AddCookie(cookie)
	return rec, req
}

// callbackRequestWithSession extends callbackRequest with the live session
// cookie. The callback re-resolves the signed-in user and only honours the
// state's link owner on equality, so link tests must present the session.
func callbackRequestWithSession(state string, cookie *http.Cookie, cfg *config.Config, rawSession string) (*httptest.ResponseRecorder, *http.Request) {
	rec, req := callbackRequest(state, cookie)
	req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawSession})
	return rec, req
}

// initiateLinked starts a flow for an authenticated user so the state cookie
// carries activeUserID exactly as a real account-link request does. The
// ?link=true intent is required: since the hardening gate, ambient sessions
// alone never embed a link owner.
func initiateLinked(t *testing.T, svc Service, cfg *config.Config, providerID, rawSession string) (string, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/"+providerID+"?link=true", nil)
	req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawSession})
	authURL, err := svc.InitiateFlow(rec, req, providerID)
	if err != nil {
		t.Fatalf("InitiateFlow = %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.OAuth.StateCookieName {
			return u.Query().Get("state"), c
		}
	}
	t.Fatalf("no %q cookie issued", cfg.OAuth.StateCookieName)
	return "", nil
}

func requireCode(t *testing.T, err error, want autherr.Code, status int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s; got nil", want)
	}
	var appErr *autherr.Error
	if !errors.As(err, &appErr) {
		t.Fatalf("error type = %T; want *autherr.Error", err)
	}
	if appErr.Code() != want {
		t.Fatalf("code = %q; want %q", appErr.Code(), want)
	}
	if appErr.HTTPStatus() != status {
		t.Fatalf("status = %d; want %d", appErr.HTTPStatus(), status)
	}
}

// writeFixture writes an upstream fixture body, failing the test when the
// response can no longer be written.
func writeFixture(t *testing.T, w http.ResponseWriter, format string, args ...any) {
	t.Helper()
	// #nosec G705 -- test helper writing controlled fixture data to httptest.ResponseWriter.
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		t.Errorf("write fixture: %v", err)
	}
}

func verifiedInfo() *OAuthUser {
	return &OAuthUser{ProviderID: "google", ProviderUserID: "sub-123", Email: "jane@example.com", EmailVerified: true}
}

// logSink is a mutex-guarded slog writer so captured audit output stays race-clean.
type logSink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *logSink) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

// captureLogs installs sink as the process default logger until the test ends.
func captureLogs(t *testing.T) *logSink {
	t.Helper()
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(sink, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return sink
}

// countEvents counts occurrences of msg in the captured log.
func countEvents(logs, msg string) int {
	return strings.Count(logs, `"msg":"`+msg+`"`)
}

// seedLinkedIdentity inserts a verified owner plus its oauth_accounts row.
func seedLinkedIdentity(t *testing.T, store *memstore.Store, providerID, providerUserID string) db.User {
	t.Helper()
	ctx := context.Background()
	owner := db.User{ID: uuid.New(), Email: "linked-owner@example.com", PasswordHash: "hash", EmailVerified: true}
	if err := store.Users().Create(ctx, &owner); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: providerID,
		ProviderUserID: providerUserID, Email: owner.Email, Verified: true}
	if err := store.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed link: %v", err)
	}
	return owner
}

// requireIdentityRows asserts the users/links/sessions row counts.
func requireIdentityRows(t *testing.T, store *memstore.Store, users, links, sessions int) {
	t.Helper()
	if n := store.CountUsers(); n != users {
		t.Fatalf("users = %d; want %d", n, users)
	}
	if n := store.CountOAuthAccounts(); n != links {
		t.Fatalf("oauth_accounts = %d; want %d", n, links)
	}
	if n := store.CountSessions(); n != sessions {
		t.Fatalf("sessions = %d; want %d", n, sessions)
	}
}

func runCallback(t *testing.T, svc Service, cfg *config.Config) {
	t.Helper()
	state, cookie := mustInitiate(t, svc, cfg, "google")
	rec, req := callbackRequest(state, cookie)
	if _, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie); err != nil {
		t.Fatalf("HandleCallback = %v", err)
	}
}

func TestHandleCallback_HooksFireOnce(t *testing.T) {
	_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
	var loginCount, linkedCount atomic.Int64
	dispatcher := hooks.NewDispatcher(hooks.Hooks{
		OnOAuthLogin: func(_ context.Context, _ hooks.Event) error {
			loginCount.Add(1)
			return nil
		},
		OnOAuthLinked: func(_ context.Context, _ hooks.Event) error {
			linkedCount.Add(1)
			return nil
		},
	}, hooks.ModeBlocking, 0, slog.Default())
	svc.(*service).SetHookDispatcher(dispatcher)
	runCallback(t, svc, cfg)
	if got := loginCount.Load(); got != 1 {
		t.Fatalf("OnOAuthLogin fired %d times; want 1", got)
	}
	if got := linkedCount.Load(); got != 1 {
		t.Fatalf("OnOAuthLinked fired %d times; want 1", got)
	}
}

func TestInitiateFlow(t *testing.T) {
	t.Run("sets state cookie and returns provider URL", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google", nil)
		authURL, err := svc.InitiateFlow(rec, req, "google")
		if err != nil {
			t.Fatalf("InitiateFlow = %v", err)
		}
		if got := (func() string {
			u, _ := url.Parse(authURL)
			return u.Host
		})(); got != "provider.example" {
			t.Fatalf("authURL host = %q; want provider.example (%q)", got, authURL)
		}
		found := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == cfg.OAuth.StateCookieName && c.HttpOnly && c.MaxAge > 0 {
				found = true
			}
		}
		if !found {
			t.Fatal("no HttpOnly oauth_state cookie issued")
		}
	})

	t.Run("unknown provider rejects with 404", func(t *testing.T) {
		t.Parallel()
		_, _, _, svc := setupServiceTest(t, verifiedInfo())
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/discord", nil)
		_, err := svc.InitiateFlow(rec, req, "discord")
		requireCode(t, err, autherr.CodeOAuthProviderNotFound, http.StatusNotFound)
	})
}

func TestHandleCallbackState(t *testing.T) {
	t.Run("tampered state rejected with 403", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state+"-tampered", cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state+"-tampered", db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthStateInvalid, http.StatusForbidden)
	})

	t.Run("missing cookie rejected with 403", func(t *testing.T) {
		t.Parallel()
		_, _, _, svc := setupServiceTest(t, verifiedInfo())
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback", nil)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", "whatever", db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthStateInvalid, http.StatusForbidden)
	})

	t.Run("empty code rejected with 400", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthCodeInvalid, http.StatusBadRequest)
	})

	t.Run("exchange failure maps to 502", func(t *testing.T) {
		t.Parallel()
		_, cfg, stub, svc := setupServiceTest(t, verifiedInfo())
		stub.exchErr = autherr.New(autherr.CodeOAuthProviderError, "oauth token exchange failed", nil)
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
	})
}

func TestHandleCallbackEmailGate(t *testing.T) {
	t.Run("unverified email cannot merge into an existing account", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-9", Email: "victim@example.com"})
		owner := db.User{ID: uuid.New(), Email: "victim@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 0, 0)
	})

	t.Run("existing link succeeds with email omitted", func(t *testing.T) {
		sink := captureLogs(t)
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-123", Email: "", EmailVerified: true})
		owner := seedLinkedIdentity(t, database, "google", "sub-123")
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("session user = %v; want existing link owner %v", sess.UserID, owner.ID)
		}
		requireIdentityRows(t, database, 1, 1, 1)
		if n := countEvents(sink.String(), "oauth_account_linked"); n != 0 {
			t.Fatalf("oauth_account_linked = %d; want 0", n)
		}
		if n := countEvents(sink.String(), "oauth_user_created"); n != 0 {
			t.Fatalf("oauth_user_created = %d; want 0", n)
		}
	})

	t.Run("existing link succeeds with email unverified", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-123", Email: "victim@example.com"})
		owner := seedLinkedIdentity(t, database, "google", "sub-123")
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("session user = %v; want existing link owner %v", sess.UserID, owner.ID)
		}
		requireIdentityRows(t, database, 1, 1, 1)
	})

	t.Run("existing link succeeds with empty email", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-123", Email: "   ", EmailVerified: true})
		owner := seedLinkedIdentity(t, database, "google", "sub-123")
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("session user = %v; want existing link owner %v", sess.UserID, owner.ID)
		}
		requireIdentityRows(t, database, 1, 1, 1)
	})

	t.Run("unverified email registers a fresh unverified account", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-9", Email: "victim@example.com"})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v; want fresh registration", err)
		}
		user, err := database.Users().GetByID(context.Background(), sess.UserID)
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if user.EmailVerified {
			t.Fatal("unverified provider email minted a verified local user")
		}
		// The link is persisted unverified: it can sign in this account and
		// nothing else.
		requireIdentityRows(t, database, 1, 1, 1)
		link, err := database.OAuthAccounts().GetByProvider(context.Background(), "google", "", "sub-9")
		if err != nil {
			t.Fatalf("load link: %v", err)
		}
		if link.Verified {
			t.Fatal("unverified provider email must persist verified=false")
		}
	})

	t.Run("nil userinfo keeps the 400", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, nil)
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("padded email rejected as provider error", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-pad", Email: " jane@example.com", EmailVerified: true})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("display name email rejected as provider error", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-name", Email: "Jane<jane@example.com>", EmailVerified: true})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("quoted local part links like a bare address", func(t *testing.T) {
		t.Parallel()
		const quoted = `"jane"@example.com`
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-quoted", Email: quoted, EmailVerified: true})
		existing := db.User{ID: uuid.New(), Email: quoted, PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v; want link, not 502", err)
		}
		if sess.UserID != existing.ID {
			t.Fatalf("session user = %v; want existing %v", sess.UserID, existing.ID)
		}
		requireIdentityRows(t, database, 1, 1, 1)
	})

	t.Run("oversized email rejected as provider error", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-long",
				Email: strings.Repeat("a", 246) + "@example.com", EmailVerified: true})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("blank provider user id rejected as provider error", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "", Email: "jane@example.com", EmailVerified: true})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("oversized provider user id rejected as provider error", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: strings.Repeat("s", 256),
				Email: "jane@example.com", EmailVerified: true})
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	microsoftCallback := func(t *testing.T, info *OAuthUser) (*memstore.Store, error) {
		t.Helper()
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg),
			map[string]Provider{"microsoft": &stubProvider{id: "microsoft", info: info}}, cfg)
		state, cookie := mustInitiate(t, svc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), httptest.NewRecorder(), req, "microsoft", "code-1", state, db.SessionTypeCookie)
		return database, err
	}

	t.Run("microsoft identity without tenant rejected as provider error", func(t *testing.T) {
		database, err := microsoftCallback(t, &OAuthUser{
			ProviderID: "microsoft", ProviderUserID: "sub-no-tenant",
			Email: "jane@example.com", EmailVerified: true,
		})
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("oversized microsoft tenant rejected as provider error", func(t *testing.T) {
		database, err := microsoftCallback(t, &OAuthUser{
			ProviderID: "microsoft", ProviderTenantID: strings.Repeat("t", providerTenantMaxLen+1),
			ProviderUserID: "sub-long-tenant", Email: "jane@example.com", EmailVerified: true,
		})
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		requireIdentityRows(t, database, 0, 0, 0)
	})
}

// TestUnverifiedSignupLinkProvenance pins what an unverified provider claim
// leaves behind: a link row marked unverified that signs in its own account, and
// keeps doing so through a password-only signup, because a password signup is a
// no-op on an existing account and proves nothing about the address. Only local
// proof (verification or password reset) spends it.
func TestUnverifiedSignupLinkProvenance(t *testing.T) {
	const addr = "victim@example.com"
	unverified := func() *OAuthUser {
		return &OAuthUser{ProviderID: "google", ProviderUserID: "sub-unverified-bind", Email: addr}
	}
	// passwordSignup runs the real password signup for the address. On an address
	// that already has a row it is a silent no-op, which is exactly what the
	// unverified-owner cases below pin.
	passwordSignup := func(t *testing.T, store *memstore.Store, cfg *config.Config) {
		t.Helper()
		authSvc, err := auth.NewWithStore(*cfg, store, nil)
		if err != nil {
			t.Fatalf("auth.NewWithStore: %v", err)
		}
		if _, err := authSvc.Signup(context.Background(), auth.SignupRequest{
			Email: addr, Password: "CorrectHorseBattery9!",
		}); err != nil {
			t.Fatalf("password signup: %v", err)
		}
	}
	callback := func(t *testing.T, svc Service, cfg *config.Config) (*session.Session, error) {
		t.Helper()
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		return sess, err
	}

	t.Run("unverified link survives a password-only signup", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		first, err := callback(t, svc, cfg)
		if err != nil {
			t.Fatalf("unverified oauth signup = %v", err)
		}
		links := database.ListOAuthAccounts()
		if len(links) != 1 {
			t.Fatalf("load link: got %d, want 1", len(links))
		}
		link := links[0]
		if link.UserID != first.UserID || link.Verified {
			t.Fatalf("link = (%v, verified=%v); want (%v, unverified)", link.UserID, link.Verified, first.UserID)
		}
		passwordSignup(t, database, cfg)
		owner, err := database.Users().GetByID(context.Background(), first.UserID)
		if err != nil {
			t.Fatalf("load owner: %v", err)
		}
		if owner.PasswordHash != "" {
			t.Fatalf("password-only signup bound a password to the pending row: %q", owner.PasswordHash)
		}
		if owner.EmailVerified {
			t.Fatal("password signup must not prove the address")
		}
		sess, err := callback(t, svc, cfg)
		if err != nil {
			t.Fatalf("login through the surviving unverified link = %v", err)
		}
		if sess.UserID != first.UserID {
			t.Fatalf("session user = %v; want %v", sess.UserID, first.UserID)
		}
		userLinks, err := database.OAuthAccounts().GetByUserID(context.Background(), first.UserID)
		if err != nil {
			t.Fatalf("list links: %v", err)
		}
		if len(userLinks) != 1 {
			t.Fatalf("expected 1 link after password signup, got %d", len(userLinks))
		}
	})

	t.Run("password then oauth never binds", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, unverified())
		passwordSignup(t, database, cfg)
		sess, err := callback(t, svc, cfg)
		if sess != nil {
			t.Fatalf("session minted for %v; want none", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 0, 0)
	})

	t.Run("concurrent unverified signups converge on one link", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		svc := rawSvc.(*service)
		info := unverified()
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
				u, _, _, err := svc.linkOrCreate(context.Background(), "google", info, "", nil)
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
	})

	// The winner's commit may become visible before the losing goroutine reads
	// the address at all; that ordering must converge exactly like the raced one.
	t.Run("visible pending row converges without a duplicate user", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		pending := db.User{ID: uuid.New(), Email: addr, PasswordHash: "", EmailVerified: false}
		if err := database.Users().Create(context.Background(), &pending); err != nil {
			t.Fatalf("seed pending user: %v", err)
		}
		// Winning unverified signup committed its oauth link alongside the user
		winnerLink := db.OAuthAccount{
			ID:             uuid.New(),
			UserID:         pending.ID,
			ProviderID:     "google",
			ProviderUserID: "sub-unverified-bind",
			Email:          addr,
			Verified:       false,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &winnerLink); err != nil {
			t.Fatalf("seed winner link: %v", err)
		}
		// Calling createUserAndLink exercises the losing create-race path:
		// attempting to create the user fails on email uniqueness, invoking
		// linkRacedUser and mergeOrConverge.
		got, _, created, err := rawSvc.(*service).createUserAndLink(context.Background(), "google", unverified(), nil)
		if err != nil {
			t.Fatalf("createUserAndLink over a pending row = %v; want convergence", err)
		}
		if got.ID != pending.ID || created {
			t.Fatalf("converged on %v (created=%v); want %v", got.ID, created, pending.ID)
		}
		requireIdentityRows(t, database, 1, 1, 0)
	})

	t.Run("relinkExisting invalidates unverified link on claimed account", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		claimed := db.User{ID: uuid.New(), Email: "claimed@example.com", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &claimed); err != nil {
			t.Fatalf("seed claimed user: %v", err)
		}
		unverifiedLink := db.OAuthAccount{
			ID:             uuid.New(),
			UserID:         claimed.ID,
			ProviderID:     "google",
			ProviderUserID: "sub-unverified-race",
			Email:          "claimed@example.com",
			Verified:       false,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &unverifiedLink); err != nil {
			t.Fatalf("seed unverified link: %v", err)
		}
		_, _, _, err := rawSvc.(*service).relinkExisting(context.Background(), "google", "", "sub-unverified-race")
		if !errors.Is(err, autherr.ErrOAuthEmailUnverified) {
			t.Fatalf("relinkExisting on unverified link for claimed account = %v; want ErrOAuthEmailUnverified", err)
		}
		if _, err := database.GetOAuthAccountByID(unverifiedLink.ID); err == nil {
			t.Fatal("expected unverified link to be deleted")
		}
	})

	t.Run("unattested email cannot take over pending unclaimed account", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID:     "google",
			ProviderUserID: "attacker-sub-456",
			Email:          addr,
			EmailVerified:  false,
		})
		pending := db.User{ID: uuid.New(), Email: addr, PasswordHash: "", EmailVerified: false}
		if err := database.Users().Create(context.Background(), &pending); err != nil {
			t.Fatalf("seed pending user: %v", err)
		}
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if sess != nil {
			t.Fatalf("session minted for %v; want none", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)
		requireIdentityRows(t, database, 1, 0, 0)
	})
}

// TestMergeGateRejectsUnstorableIdentity pins validateProviderIdentity as the
// live merge gate: no merge may attempt to store an identity the schema cannot
// hold, and an unverified claim may not pass it at all.
func TestMergeGateRejectsUnstorableIdentity(t *testing.T) {
	oversized := func(email string) *OAuthUser {
		return &OAuthUser{ProviderID: "google", ProviderUserID: strings.Repeat("s", providerFieldMaxLen+1),
			Email: email, EmailVerified: true}
	}

	t.Run("email merge rejects an oversized provider subject", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		existing := db.User{ID: uuid.New(), Email: "gate@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, _, _, err := rawSvc.(*service).linkOrCreate(context.Background(), "google", oversized("gate@example.com"), "", nil)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0", n)
		}
	})

	t.Run("raced email merge rejects an oversized provider subject", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		winner := db.User{ID: uuid.New(), Email: "raced-gate@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &winner); err != nil {
			t.Fatalf("seed winner: %v", err)
		}
		_, _, _, err := rawSvc.(*service).createUserAndLink(context.Background(), "google", oversized("raced-gate@example.com"), nil)
		requireCode(t, err, autherr.CodeOAuthProviderError, http.StatusBadGateway)
		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0", n)
		}
	})
}

func TestHandleCallbackLinking(t *testing.T) {
	t.Run("verified email links existing verified user without dup", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		existing := db.User{ID: uuid.New(), Email: "jane@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID != existing.ID {
			t.Fatalf("session user = %v; want %v", sess.UserID, existing.ID)
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1", n)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want 1", n)
		}
	})

	t.Run("verified email creates new user when absent", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		user, err := database.Users().GetByID(context.Background(), sess.UserID)
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if !user.EmailVerified || user.PasswordHash != "" {
			t.Fatalf("new oauth user verified=%v hash=%q; want true/empty", user.EmailVerified, user.PasswordHash)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want 1", n)
		}
	})

	t.Run("repeat login reuses link with fresh session", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		var firstUser uuid.UUID
		for i := 0; i < 2; i++ {
			state, cookie := mustInitiate(t, svc, cfg, "google")
			rec, req := callbackRequest(state, cookie)
			sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
			if err != nil {
				t.Fatalf("login %d = %v", i, err)
			}
			if i == 0 {
				firstUser = sess.UserID
			} else if sess.UserID != firstUser {
				t.Fatalf("second login user = %v; want %v", sess.UserID, firstUser)
			}
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1", n)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want 1", n)
		}
		if n := database.CountSessions(); n != 2 {
			t.Fatalf("sessions = %d; want 2", n)
		}
	})

	t.Run("unverified local account blocks link with 409", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		local := db.User{ID: uuid.New(), Email: "JANE@example.com", PasswordHash: "hash", EmailVerified: false}
		if err := database.Users().Create(context.Background(), &local); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0", n)
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1", n)
		}
	})

	t.Run("session cookie set and state cleared on success", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := mustInitiate(t, svc, cfg, "google")
		rec, req := callbackRequest(state, cookie)
		before := time.Now()
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		_ = before
		cookies := rec.Result().Cookies()
		var sessionSet, stateCleared bool
		for _, c := range cookies {
			if c.Name == "sid" && c.Value != "" {
				sessionSet = true
			}
			if c.Name == cfg.OAuth.StateCookieName && c.MaxAge == -1 {
				stateCleared = true
			}
		}
		if !sessionSet {
			t.Error("session cookie not set on callback success")
		}
		if !stateCleared {
			t.Error("state cookie not cleared on callback success")
		}
	})
}

func TestHandleCallbackActiveSessionLinking(t *testing.T) {
	// Provider emails in this block all differ from the active user's address:
	// a shared address would let email matching hide a broken owner lookup.
	t.Run("vanished owner fails closed instead of linking by provider email", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-orphan",
			Email: "provider-owner@personal.example", EmailVerified: true,
		})
		ctx := context.Background()
		sessSvc := mustNewSessionService(t, database, cfg)
		active := db.User{ID: uuid.New(), Email: "active@work.example", PasswordHash: "hash", EmailVerified: true}
		other := db.User{ID: uuid.New(), Email: "provider-owner@personal.example", PasswordHash: "hash", EmailVerified: true}
		for _, u := range []db.User{active, other} {
			if err := database.Users().Create(ctx, &u); err != nil {
				t.Fatalf("seed user: %v", err)
			}
		}
		_, rawSession, err := sessSvc.CreateSession(ctx, active.ID, active.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, stateCookie := initiateLinked(t, svc, cfg, "google", rawSession)
		// Hard delete between initiate and callback: the linked owner is gone.
		if err := database.Users().Delete(ctx, active.ID); err != nil {
			t.Fatalf("delete active user: %v", err)
		}
		rec, req := callbackRequestWithSession(state, stateCookie, cfg, rawSession)
		sess, _, _, err := svc.HandleCallback(ctx, rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if sess != nil {
			t.Fatalf("session issued for %v; want none", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthAccountNotLinked, http.StatusNotFound)
		// Merge premise (oauth sync): the callback's live-session re-resolution
		// prunes the dangling pre-created session (missing_user_at_read), so no
		// session row survives; no session was minted and the provider identity
		// stayed unlinked.
		requireIdentityRows(t, database, 1, 0, 0)
	})

	t.Run("non-uuid active user id fails closed", func(t *testing.T) {
		database, _, _, rawSvc := setupServiceTest(t, nil)
		info := &OAuthUser{ProviderID: "google", ProviderUserID: "sub-bad-id",
			Email: "provider-owner@personal.example", EmailVerified: true}
		_, _, _, err := rawSvc.(*service).linkOrCreate(context.Background(), "google", info, "not-a-uuid", nil)
		requireCode(t, err, autherr.CodeOAuthAccountNotLinked, http.StatusNotFound)
		requireIdentityRows(t, database, 0, 0, 0)
	})

	t.Run("store failure stays a domain error", func(t *testing.T) {
		_, _, _, rawSvc := setupServiceTest(t, nil)
		base := rawSvc.(*service).store
		broken := &failingGetByIDStore{
			Store: base,
			users: &failingGetByIDUserStore{UserStore: base.Users(), err: errors.New("dial tcp: connection refused")},
		}
		cfg := serviceTestConfig()
		svc := mustNewServiceWithProviders(t, broken, mustNewSessionService(t, serviceTestStore(t), cfg), nil, cfg).(*service)
		_, _, _, err := svc.linkOrCreate(context.Background(), "google", verifiedInfo(), uuid.New().String(), nil)
		requireCode(t, err, autherr.CodeInternalError, http.StatusInternalServerError)
	})

	t.Run("nil user from store fails closed", func(t *testing.T) {
		_, _, _, rawSvc := setupServiceTest(t, nil)
		base := rawSvc.(*service).store
		cfg := serviceTestConfig()
		svc := mustNewServiceWithProviders(t, &wrappedTxStore{
			Store: base,
			users: nilUserStore{UserStore: base.Users()},
		}, mustNewSessionService(t, serviceTestStore(t), cfg), nil, cfg).(*service)
		_, _, _, err := svc.linkOrCreate(context.Background(), "google", verifiedInfo(), uuid.New().String(), nil)
		requireCode(t, err, autherr.CodeOAuthAccountNotLinked, http.StatusNotFound)
	})

	t.Run("provider email differing from the active user links to the active user", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-active",
			Email: "provider-owner@personal.example", EmailVerified: true,
		})
		ctx := context.Background()
		sessSvc := mustNewSessionService(t, database, cfg)
		active := db.User{ID: uuid.New(), Email: "active@work.example", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(ctx, &active); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawSession, err := sessSvc.CreateSession(ctx, active.ID, active.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, stateCookie := initiateLinked(t, svc, cfg, "google", rawSession)
		rec, req := callbackRequestWithSession(state, stateCookie, cfg, rawSession)
		sess, _, _, err := svc.HandleCallback(ctx, rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID != active.ID {
			t.Fatalf("session user = %v; want active user %v", sess.UserID, active.ID)
		}
		link, err := database.OAuthAccounts().GetByProvider(ctx, "google", "", "sub-active")
		if err != nil {
			t.Fatalf("load link: %v", err)
		}
		if link.UserID != active.ID {
			t.Fatalf("link owner = %v; want %v", link.UserID, active.ID)
		}
	})
}

// TestExplicitLinkRequiresClaimedOwner pins the pre-hijack gate on the explicit
// ?link=true path: anyone who registered an address can hold a session on its
// still-unclaimed row, so a verified provider identity may attach only after the
// user has proved the address locally with an email verification or a password
// reset. A password is caller-set and therefore never proof.
func TestExplicitLinkRequiresClaimedOwner(t *testing.T) {
	linkInfo := func() *OAuthUser {
		return &OAuthUser{ProviderID: "google", ProviderUserID: "sub-link-gate",
			Email: "provider-owner@personal.example", EmailVerified: true}
	}
	linkAttempt := func(t *testing.T, svc Service, cfg *config.Config, rawSession string) (*session.Session, error) {
		t.Helper()
		state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
		rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		return sess, err
	}
	seedUnclaimed := func(t *testing.T, database *memstore.Store, cfg *config.Config) (db.User, string) {
		t.Helper()
		owner := db.User{ID: uuid.New(), Email: "unclaimed@work.example"}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed owner: %v", err)
		}
		_, rawSession, err := mustNewSessionService(t, database, cfg).
			CreateSession(context.Background(), owner.ID, owner.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		return owner, rawSession
	}

	t.Run("unclaimed owner rejects the link", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, linkInfo())
		_, rawSession := seedUnclaimed(t, database, cfg)

		sess, err := linkAttempt(t, svc, cfg, rawSession)
		if sess != nil {
			t.Fatalf("session minted for %v; want the link rejected", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
		requireIdentityRows(t, database, 1, 0, 1)
	})

	// Preservation guard: the claim-less row keeps failing the gate even with a
	// seeded credential, so the gate itself, not signup, is what is under test.
	t.Run("password alone does not authorize the link", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, linkInfo())
		owner, rawSession := seedUnclaimed(t, database, cfg)
		// Seed the credential on the claim-less row directly: a real signup
		// against an existing account is now a no-op, and a first signup would
		// claim the address this case needs to stay unclaimed.
		if err := database.Users().UpdatePassword(context.Background(), owner.ID, "password-hash"); err != nil {
			t.Fatalf("seed password: %v", err)
		}

		claimed, err := database.Users().GetByID(context.Background(), owner.ID)
		if err != nil {
			t.Fatalf("load claimed owner: %v", err)
		}
		if claimed.PasswordHash == "" {
			t.Fatal("seeded password is missing")
		}
		if claimed.EmailVerified {
			t.Fatal("a seeded password must not mark the address verified")
		}

		sess, err := linkAttempt(t, svc, cfg, rawSession)
		if sess != nil {
			t.Fatalf("session minted for %v; a caller-set password must not authorize the link", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
		requireIdentityRows(t, database, 1, 0, 1)
	})

	t.Run("locally verified owner links", func(t *testing.T) {
		database, cfg, _, svc := setupServiceTest(t, linkInfo())
		owner := db.User{ID: uuid.New(), Email: "verified-owner@example.com", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed owner: %v", err)
		}
		_, rawSession, err := mustNewSessionService(t, database, cfg).
			CreateSession(context.Background(), owner.ID, owner.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}

		sess, err := linkAttempt(t, svc, cfg, rawSession)
		if err != nil {
			t.Fatalf("link for a verified owner = %v; want success", err)
		}
		if sess.UserID != owner.ID {
			t.Fatalf("session user = %v; want %v", sess.UserID, owner.ID)
		}
		link, err := database.OAuthAccounts().GetByProvider(context.Background(), "google", "", "sub-link-gate")
		if err != nil {
			t.Fatalf("load link: %v", err)
		}
		if link.UserID != owner.ID || !link.Verified {
			t.Fatalf("link = (%v, verified=%v); want (%v, verified)", link.UserID, link.Verified, owner.ID)
		}
	})

	// The full pre-hijack chain: an unverified provider signup mints a session on
	// the victim's unclaimed row, and the explicit link that would have survived
	// the later claim is refused, so the refused identity never gets a row. The
	// owner's own unverified link then dies at the address proof (covered by
	// TestUnverifiedLinkTakeoverDefense).
	t.Run("rejected pre-claim link persists nothing for the refused identity", func(t *testing.T) {
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		const addr = "victim@example.test"
		google := &stubProvider{id: "google", info: &OAuthUser{
			ProviderID: "google", ProviderUserID: "sub-victim-unverified", Email: addr,
		}}
		github := &stubProvider{id: "github", info: &OAuthUser{
			ProviderID: "github", ProviderUserID: "sub-attacker-verified",
			Email: "attacker@example.test", EmailVerified: true,
		}}
		sessSvc := mustNewSessionService(t, database, cfg)
		svc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"google": google, "github": github}, cfg)

		attacker, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("unverified signup = %v", err)
		}
		pending, err := database.Users().GetByID(context.Background(), attacker.UserID)
		if err != nil {
			t.Fatalf("load pending owner: %v", err)
		}
		_, rawSession, err := sessSvc.CreateSession(context.Background(), pending.ID,
			pending.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}

		state, cookie := initiateLinked(t, svc, cfg, "github", rawSession)
		rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "github", "code-1", state, db.SessionTypeCookie)
		if sess != nil {
			t.Fatalf("session minted for %v through the explicit link", sess.UserID)
		}
		requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
		requireIdentityRows(t, database, 1, 1, 2)
		links := database.ListOAuthAccounts()
		if len(links) != 1 {
			t.Fatalf("links = %d; want 1", len(links))
		}
		link := links[0]
		if link.ProviderUserID != "sub-victim-unverified" || link.Verified {
			t.Fatalf("surviving link = (%q, verified=%v); want the owner's own unverified google link",
				link.ProviderUserID, link.Verified)
		}
		if _, err := database.OAuthAccounts().GetByProvider(context.Background(), "github", "", "sub-attacker-verified"); !errors.Is(err, autherr.ErrNotFound) {
			t.Fatalf("refused identity lookup = %v; want ErrNotFound", err)
		}
	})
}

// TestInitiateFlowSkipsNonceForNonOIDC pins that a nonce is minted only for
// providers that can verify an ID token: a plain Provider has no nonce channel
// and never checks one at callback.
func TestInitiateFlowSkipsNonceForNonOIDC(t *testing.T) {
	database := serviceTestStore(t)
	cfg := serviceTestConfig()
	stub := &stubProvider{id: "google", info: verifiedInfo()}
	svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	state, cookie := mustInitiate(t, svc, cfg, "google")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback", nil)
	req.AddCookie(cookie)
	payload, err := ValidateState(rec, req, cfg, "google", state)
	if err != nil {
		t.Fatalf("ValidateState = %v", err)
	}
	if payload.Nonce != "" {
		t.Fatalf("state nonce = %q for a non-OIDC provider; want empty", payload.Nonce)
	}
}

// failingGetByIDStore swaps the user store so GetByID can fail like a dead DB link.
type failingGetByIDStore struct {
	Store db.Store
	users db.UserStore
}

var _ db.Store = (*failingGetByIDStore)(nil)

func (f *failingGetByIDStore) Users() db.UserStore       { return f.users }
func (f *failingGetByIDStore) Sessions() db.SessionStore { return f.Store.Sessions() }
func (f *failingGetByIDStore) VerificationTokens() db.VerificationTokenStore {
	return f.Store.VerificationTokens()
}
func (f *failingGetByIDStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return f.Store.PasswordResetTokens()
}
func (f *failingGetByIDStore) OAuthAccounts() db.OAuthAccountStore { return f.Store.OAuthAccounts() }
func (f *failingGetByIDStore) TOTP() db.TOTPStore                  { return f.Store.TOTP() }
func (f *failingGetByIDStore) ClaimedEmails() db.ClaimedEmailStore { return f.Store.ClaimedEmails() }
func (f *failingGetByIDStore) AuditLogs() db.AuditLogStore         { return f.Store.AuditLogs() }
func (f *failingGetByIDStore) WebAuthn() db.WebAuthnStore          { return f.Store.WebAuthn() }
func (f *failingGetByIDStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return f.Store.MagicLinkTokens()
}
func (f *failingGetByIDStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return f.Store.Transaction(ctx, fn)
}
func (f *failingGetByIDStore) Ping(ctx context.Context) error { return f.Store.Ping(ctx) }
func (f *failingGetByIDStore) Close() error                   { return f.Store.Close() }

type failingGetByIDUserStore struct {
	UserStore db.UserStore
	err       error
}

var _ db.UserStore = (*failingGetByIDUserStore)(nil)

func (f *failingGetByIDUserStore) Create(ctx context.Context, u *db.User) error {
	return f.UserStore.Create(ctx, u)
}
func (f *failingGetByIDUserStore) GetByID(context.Context, uuid.UUID) (*db.User, error) {
	return nil, f.err
}
func (f *failingGetByIDUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return f.UserStore.GetByIDExclusive(ctx, id)
}
func (f *failingGetByIDUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return f.UserStore.GetByEmail(ctx, email)
}
func (f *failingGetByIDUserStore) Update(ctx context.Context, u *db.User) error {
	return f.UserStore.Update(ctx, u)
}
func (f *failingGetByIDUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return f.UserStore.UpdatePassword(ctx, id, hash)
}
func (f *failingGetByIDUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return f.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (f *failingGetByIDUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return f.UserStore.SetEmailVerified(ctx, id, verified)
}
func (f *failingGetByIDUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return f.UserStore.Delete(ctx, id)
}
func (f *failingGetByIDUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return f.UserStore.List(ctx, limit, offset)
}

// nilUserStore returns (nil, nil) for GetByID: Store is a pluggable interface,
// so a third-party implementation may violate the miss contract.
type nilUserStore struct{ UserStore db.UserStore }

var _ db.UserStore = nilUserStore{}

func (n nilUserStore) Create(ctx context.Context, u *db.User) error {
	return n.UserStore.Create(ctx, u)
}
func (nilUserStore) GetByID(context.Context, uuid.UUID) (*db.User, error) { return nil, nil }
func (n nilUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return n.UserStore.List(ctx, limit, offset)
}
func (n nilUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return n.UserStore.GetByIDExclusive(ctx, id)
}
func (n nilUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return n.UserStore.GetByEmail(ctx, email)
}
func (n nilUserStore) Update(ctx context.Context, u *db.User) error {
	return n.UserStore.Update(ctx, u)
}
func (n nilUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return n.UserStore.UpdatePassword(ctx, id, hash)
}
func (n nilUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return n.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (n nilUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return n.UserStore.SetEmailVerified(ctx, id, verified)
}
func (n nilUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return n.UserStore.Delete(ctx, id)
}

// linkGate is the state shared by every gated store view: the service reads
// through the root store and through the transaction it opens, and both must
// agree on the rendezvous and on which probes report a miss.
type linkGate struct {
	remaining atomic.Int32
	conflicts atomic.Int32
	arrived   chan struct{}
	release   chan struct{}
}

// gatedStore rebinds the gate to whichever store view is current, so the
// transaction-scoped insert is the one that observes the unique violation.
type gatedStore struct {
	Store db.Store
	gate  *linkGate
}

var _ db.Store = (*gatedStore)(nil)

func (s *gatedStore) Users() db.UserStore       { return s.Store.Users() }
func (s *gatedStore) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *gatedStore) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *gatedStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *gatedStore) OAuthAccounts() db.OAuthAccountStore {
	return &gatedMissLinkStore{OAuthAccountStore: s.Store.OAuthAccounts(), gate: s.gate}
}
func (s *gatedStore) TOTP() db.TOTPStore                      { return s.Store.TOTP() }
func (s *gatedStore) ClaimedEmails() db.ClaimedEmailStore     { return s.Store.ClaimedEmails() }
func (s *gatedStore) AuditLogs() db.AuditLogStore             { return s.Store.AuditLogs() }
func (s *gatedStore) WebAuthn() db.WebAuthnStore              { return s.Store.WebAuthn() }
func (s *gatedStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.Store.MagicLinkTokens() }
func (s *gatedStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&gatedStore{Store: tx, gate: s.gate})
	})
}
func (s *gatedStore) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *gatedStore) Close() error                   { return s.Store.Close() }

// gatedMissLinkStore reports a miss for its first `remaining` GetByProvider
// probes, holding each caller until release closes. Both concurrent callbacks
// therefore clear the already-linked branch before either can insert.
type gatedMissLinkStore struct {
	OAuthAccountStore db.OAuthAccountStore
	gate              *linkGate
}

var _ db.OAuthAccountStore = (*gatedMissLinkStore)(nil)

func (g *gatedMissLinkStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	if g.gate.remaining.Add(-1) < 0 {
		return g.OAuthAccountStore.GetByProvider(ctx, providerID, providerTenantID, providerUserID)
	}
	g.gate.arrived <- struct{}{}
	<-g.gate.release
	return nil, autherr.ErrNotFound
}
func (g *gatedMissLinkStore) Create(ctx context.Context, a *db.OAuthAccount) error {
	err := g.OAuthAccountStore.Create(ctx, a)
	if isUniqueViolation(err) {
		g.gate.conflicts.Add(1)
	}
	return err
}
func (g *gatedMissLinkStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	return g.OAuthAccountStore.GetByUserID(ctx, userID)
}
func (g *gatedMissLinkStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, u string) error {
	return g.OAuthAccountStore.UpdateProviderUserID(ctx, id, u)
}
func (g *gatedMissLinkStore) Delete(ctx context.Context, id uuid.UUID) error {
	return g.OAuthAccountStore.Delete(ctx, id)
}
func (g *gatedMissLinkStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return g.OAuthAccountStore.DeleteByUserID(ctx, userID)
}
func (g *gatedMissLinkStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return g.OAuthAccountStore.SaveOAuthTokens(ctx, id, rec)
}
func (g *gatedMissLinkStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, fp string, rec db.OAuthTokenRecord) (bool, error) {
	return g.OAuthAccountStore.SaveOAuthTokensCAS(ctx, id, fp, rec)
}
func (g *gatedMissLinkStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return g.OAuthAccountStore.SaveOAuthTokensIfUnset(ctx, id, rec)
}
func (g *gatedMissLinkStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return g.OAuthAccountStore.SaveOAuthAccess(ctx, id, rec)
}
func (g *gatedMissLinkStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, fp string) (bool, error) {
	return g.OAuthAccountStore.ClearOAuthRefresh(ctx, id, fp)
}
func (g *gatedMissLinkStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return g.OAuthAccountStore.SaveOAuthRefreshIfUnset(ctx, id, rec)
}
func (g *gatedMissLinkStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, ct string, rec db.OAuthTokenRecord) (bool, error) {
	return g.OAuthAccountStore.SaveOAuthAccessCAS(ctx, id, ct, rec)
}

// hideFirstLinkStore hides an existing link from the first GetByProvider probe,
// so the callback skips the already-linked branch and loses the insert race.
type hideFirstLinkStore struct {
	OAuthAccountStore db.OAuthAccountStore
	hidden            bool
}

var _ db.OAuthAccountStore = (*hideFirstLinkStore)(nil)

func (h *hideFirstLinkStore) Create(ctx context.Context, a *db.OAuthAccount) error {
	return h.OAuthAccountStore.Create(ctx, a)
}
func (h *hideFirstLinkStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	if h.hidden {
		h.hidden = false
		return nil, autherr.ErrNotFound
	}
	return h.OAuthAccountStore.GetByProvider(ctx, providerID, providerTenantID, providerUserID)
}
func (h *hideFirstLinkStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	return h.OAuthAccountStore.GetByUserID(ctx, userID)
}
func (h *hideFirstLinkStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, u string) error {
	return h.OAuthAccountStore.UpdateProviderUserID(ctx, id, u)
}
func (h *hideFirstLinkStore) Delete(ctx context.Context, id uuid.UUID) error {
	return h.OAuthAccountStore.Delete(ctx, id)
}
func (h *hideFirstLinkStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return h.OAuthAccountStore.DeleteByUserID(ctx, userID)
}
func (h *hideFirstLinkStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return h.OAuthAccountStore.SaveOAuthTokens(ctx, id, rec)
}
func (h *hideFirstLinkStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, fp string, rec db.OAuthTokenRecord) (bool, error) {
	return h.OAuthAccountStore.SaveOAuthTokensCAS(ctx, id, fp, rec)
}
func (h *hideFirstLinkStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return h.OAuthAccountStore.SaveOAuthTokensIfUnset(ctx, id, rec)
}
func (h *hideFirstLinkStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return h.OAuthAccountStore.SaveOAuthAccess(ctx, id, rec)
}
func (h *hideFirstLinkStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, fp string) (bool, error) {
	return h.OAuthAccountStore.ClearOAuthRefresh(ctx, id, fp)
}
func (h *hideFirstLinkStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return h.OAuthAccountStore.SaveOAuthRefreshIfUnset(ctx, id, rec)
}
func (h *hideFirstLinkStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, ct string, rec db.OAuthTokenRecord) (bool, error) {
	return h.OAuthAccountStore.SaveOAuthAccessCAS(ctx, id, ct, rec)
}

// hidesEmailUserStore reports one miss for a single address, standing in for the
// read a signup invalidates when it commits between the link's probe and its
// write. Every other lookup, and every later probe, is served normally.
type hidesEmailUserStore struct {
	UserStore db.UserStore
	email     string
	hidden    *atomic.Bool
}

var _ db.UserStore = (*hidesEmailUserStore)(nil)

func (h *hidesEmailUserStore) Create(ctx context.Context, u *db.User) error {
	return h.UserStore.Create(ctx, u)
}
func (h *hidesEmailUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return h.UserStore.GetByID(ctx, id)
}
func (h *hidesEmailUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return h.UserStore.List(ctx, limit, offset)
}
func (h *hidesEmailUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return h.UserStore.GetByIDExclusive(ctx, id)
}
func (h *hidesEmailUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	if db.NormalizeEmail(email) == h.email && h.hidden.CompareAndSwap(true, false) {
		return nil, autherr.ErrNotFound
	}
	return h.UserStore.GetByEmail(ctx, email)
}
func (h *hidesEmailUserStore) Update(ctx context.Context, u *db.User) error {
	return h.UserStore.Update(ctx, u)
}
func (h *hidesEmailUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return h.UserStore.UpdatePassword(ctx, id, hash)
}
func (h *hidesEmailUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return h.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (h *hidesEmailUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return h.UserStore.SetEmailVerified(ctx, id, verified)
}
func (h *hidesEmailUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return h.UserStore.Delete(ctx, id)
}

type hidesEmailStore struct {
	Store  db.Store
	email  string
	hidden *atomic.Bool
}

var _ db.Store = (*hidesEmailStore)(nil)

func (s *hidesEmailStore) Users() db.UserStore {
	return &hidesEmailUserStore{UserStore: s.Store.Users(), email: s.email, hidden: s.hidden}
}
func (s *hidesEmailStore) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *hidesEmailStore) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *hidesEmailStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *hidesEmailStore) OAuthAccounts() db.OAuthAccountStore     { return s.Store.OAuthAccounts() }
func (s *hidesEmailStore) TOTP() db.TOTPStore                      { return s.Store.TOTP() }
func (s *hidesEmailStore) ClaimedEmails() db.ClaimedEmailStore     { return s.Store.ClaimedEmails() }
func (s *hidesEmailStore) AuditLogs() db.AuditLogStore             { return s.Store.AuditLogs() }
func (s *hidesEmailStore) WebAuthn() db.WebAuthnStore              { return s.Store.WebAuthn() }
func (s *hidesEmailStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.Store.MagicLinkTokens() }
func (s *hidesEmailStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&hidesEmailStore{Store: tx, email: s.email, hidden: s.hidden})
	})
}
func (s *hidesEmailStore) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *hidesEmailStore) Close() error                   { return s.Store.Close() }

// TestHandleCallbackLinkLosesToSignupThatCommittedMidFlight is #94: a password
// signup for the provider's address commits after the link's owner probe but
// before its insert. The link must lose, because the claim insert is the guard a
// read cannot be; without it both tables end up owning the address.
func TestHandleCallbackLinkLosesToSignupThatCommittedMidFlight(t *testing.T) {
	const addr = "midflight@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-midflight",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	// The signup that committed mid-flight: its row exists, its claim is unverified.
	winner := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash"}
	if err := base.Users().Create(ctx, &winner); err != nil {
		t.Fatalf("seed signup: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, winner.ID, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	// A verified account linking an address that is not its own.
	linker := db.User{ID: uuid.New(), Email: "linker@work.example", PasswordHash: "hash", EmailVerified: true}
	if err := base.Users().Create(ctx, &linker); err != nil {
		t.Fatalf("seed linker: %v", err)
	}
	sessSvc := mustNewSessionService(t, database, cfg)
	_, rawSession, err := sessSvc.CreateSession(ctx, linker.ID, linker.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	hidden := &atomic.Bool{}
	hidden.Store(true)
	svc := mustNewServiceWithProviders(t, &hidesEmailStore{Store: base, email: db.NormalizeEmail(addr), hidden: hidden},
		sessSvc, map[string]Provider{"google": stub}, cfg)

	state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
	rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
	sess, _, _, cerr := svc.HandleCallback(ctx, rec, req, "google", "code-1", state, db.SessionTypeCookie)
	if sess != nil {
		t.Fatalf("session minted for %v despite the committed signup", sess.UserID)
	}
	requireCode(t, cerr, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)

	// The signup stays the only holder: no link row carries its address.
	if links := database.CountOAuthAccounts(); links != 0 {
		t.Fatalf("oauth_accounts holding %q = %d; want 0", addr, links)
	}
	claim, gerr := base.ClaimedEmails().Get(ctx, addr)
	if gerr != nil {
		t.Fatalf("load claim: %v", gerr)
	}
	if claim.OwnerUserID != winner.ID {
		t.Fatalf("claim owner = %v; want the signup %v", claim.OwnerUserID, winner.ID)
	}
}

// TestHandleCallbackLinkRefusesEmailClaimedByAnotherLink pins the 409 for an
// address reserved by another account's link, which has no users row to converge
// on and must not become a 500.
func TestHandleCallbackLinkRefusesEmailClaimedByAnotherLink(t *testing.T) {
	const addr = "held-by-link@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-held-by-link",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	holder := db.User{ID: uuid.New(), Email: "holder@work.example", PasswordHash: "hash", EmailVerified: true}
	linker := db.User{ID: uuid.New(), Email: "linker@work.example", PasswordHash: "hash", EmailVerified: true}
	for _, u := range []db.User{holder, linker} {
		if err := base.Users().Create(ctx, &u); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	sessSvc := mustNewSessionService(t, database, cfg)
	_, rawSession, err := sessSvc.CreateSession(ctx, linker.ID, linker.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	svc := mustNewServiceWithProviders(t, base, sessSvc, map[string]Provider{"google": stub}, cfg)

	state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
	rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
	sess, _, _, cerr := svc.HandleCallback(ctx, rec, req, "google", "code-1", state, db.SessionTypeCookie)
	if sess != nil {
		t.Fatalf("session minted for %v; the claim belongs to another account", sess.UserID)
	}
	requireCode(t, cerr, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
	if n := database.CountOAuthAccounts(); n != 0 {
		t.Fatalf("oauth_accounts = %d; want 0", n)
	}
}

// lockOrderStore records the order of the owner lock and the link delete inside
// invalidateLink, which must match attachLink's owner-then-link lock order.
type lockOrderStore struct {
	Store db.Store
	calls *[]string
}

var _ db.Store = (*lockOrderStore)(nil)

type lockOrderUserStore struct {
	UserStore db.UserStore
	calls     *[]string
}

var _ db.UserStore = (*lockOrderUserStore)(nil)

func (s *lockOrderUserStore) Create(ctx context.Context, u *db.User) error {
	return s.UserStore.Create(ctx, u)
}
func (s *lockOrderUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.UserStore.GetByID(ctx, id)
}
func (s *lockOrderUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return s.UserStore.List(ctx, limit, offset)
}
func (s *lockOrderUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	*s.calls = append(*s.calls, "lock")
	return s.UserStore.GetByIDExclusive(ctx, id)
}
func (s *lockOrderUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return s.UserStore.GetByEmail(ctx, email)
}
func (s *lockOrderUserStore) Update(ctx context.Context, u *db.User) error {
	return s.UserStore.Update(ctx, u)
}
func (s *lockOrderUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return s.UserStore.UpdatePassword(ctx, id, hash)
}
func (s *lockOrderUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return s.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (s *lockOrderUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return s.UserStore.SetEmailVerified(ctx, id, verified)
}
func (s *lockOrderUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return s.UserStore.Delete(ctx, id)
}

type lockOrderLinkStore struct {
	OAuthAccountStore db.OAuthAccountStore
	calls             *[]string
}

var _ db.OAuthAccountStore = (*lockOrderLinkStore)(nil)

func (s *lockOrderLinkStore) Create(ctx context.Context, a *db.OAuthAccount) error {
	return s.OAuthAccountStore.Create(ctx, a)
}
func (s *lockOrderLinkStore) GetByProvider(ctx context.Context, p, t, u string) (*db.OAuthAccount, error) {
	return s.OAuthAccountStore.GetByProvider(ctx, p, t, u)
}
func (s *lockOrderLinkStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	return s.OAuthAccountStore.GetByUserID(ctx, userID)
}
func (s *lockOrderLinkStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, u string) error {
	return s.OAuthAccountStore.UpdateProviderUserID(ctx, id, u)
}
func (s *lockOrderLinkStore) Delete(ctx context.Context, id uuid.UUID) error {
	*s.calls = append(*s.calls, "delete")
	return s.OAuthAccountStore.Delete(ctx, id)
}
func (s *lockOrderLinkStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return s.OAuthAccountStore.DeleteByUserID(ctx, userID)
}
func (s *lockOrderLinkStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return s.OAuthAccountStore.SaveOAuthTokens(ctx, id, rec)
}
func (s *lockOrderLinkStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, fp string, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthTokensCAS(ctx, id, fp, rec)
}
func (s *lockOrderLinkStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthTokensIfUnset(ctx, id, rec)
}
func (s *lockOrderLinkStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return s.OAuthAccountStore.SaveOAuthAccess(ctx, id, rec)
}
func (s *lockOrderLinkStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, fp string) (bool, error) {
	return s.OAuthAccountStore.ClearOAuthRefresh(ctx, id, fp)
}
func (s *lockOrderLinkStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthRefreshIfUnset(ctx, id, rec)
}
func (s *lockOrderLinkStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, ct string, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthAccessCAS(ctx, id, ct, rec)
}

func (s *lockOrderStore) Users() db.UserStore {
	return &lockOrderUserStore{UserStore: s.Store.Users(), calls: s.calls}
}
func (s *lockOrderStore) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *lockOrderStore) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *lockOrderStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *lockOrderStore) OAuthAccounts() db.OAuthAccountStore {
	return &lockOrderLinkStore{OAuthAccountStore: s.Store.OAuthAccounts(), calls: s.calls}
}
func (s *lockOrderStore) TOTP() db.TOTPStore                      { return s.Store.TOTP() }
func (s *lockOrderStore) ClaimedEmails() db.ClaimedEmailStore     { return s.Store.ClaimedEmails() }
func (s *lockOrderStore) AuditLogs() db.AuditLogStore             { return s.Store.AuditLogs() }
func (s *lockOrderStore) WebAuthn() db.WebAuthnStore              { return s.Store.WebAuthn() }
func (s *lockOrderStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.Store.MagicLinkTokens() }
func (s *lockOrderStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&lockOrderStore{Store: tx, calls: s.calls})
	})
}
func (s *lockOrderStore) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *lockOrderStore) Close() error                   { return s.Store.Close() }

// TestInvalidateLinkLocksTheOwnerBeforeDeleting pins the lock order that avoids a
// deadlock with a concurrent attachLink: the owner row is locked before the link
// row is deleted, never after.
func TestInvalidateLinkLocksTheOwnerBeforeDeleting(t *testing.T) {
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-lock-order", Email: "", EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	owner := db.User{ID: uuid.New(), Email: "lock-order-owner@example.com", PasswordHash: "hash", EmailVerified: true}
	if err := base.Users().Create(ctx, &owner); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
		ProviderUserID: "sub-lock-order", Email: "lock-order-link@example.com", Verified: true}
	if err := database.OAuthAccounts().Create(ctx, &link); err != nil {
		t.Fatalf("seed link: %v", err)
	}

	calls := make([]string, 0, 4)
	svc := mustNewServiceWithProviders(t, &lockOrderStore{Store: base, calls: &calls},
		mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	svc.(*service).invalidateLink(ctx, link)
	if len(calls) < 2 || calls[0] != "lock" || calls[1] != "delete" {
		t.Fatalf("invalidateLink calls = %v; want the owner lock before the link delete", calls)
	}
}

// TestRegistrationClaimsTheAddress pins the third account-creating path:
// createUserAndLink must claim the address it registers, or every OAuth-only
// account is missing the row the table exists to hold.
func TestRegistrationClaimsTheAddress(t *testing.T) {
	const addr = "register-claim@example.test"
	database, cfg, _, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-register-claim",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()

	sess, err := loginViaGoogle(t, rawSvc, cfg)
	if err != nil || sess == nil {
		t.Fatalf("registration = %v, %v; want a session", sess, err)
	}
	claim, cerr := rawSvc.(*service).store.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != sess.UserID || !claim.Verified {
		t.Fatalf("claim = %+v; want holder %v, verified", claim, sess.UserID)
	}
	if n := database.CountOAuthAccounts(); n != 1 {
		t.Fatalf("oauth_accounts = %d; want the registration's single link", n)
	}
}

// TestRegistrationRefusesAddressClaimedByAnotherLink drives the claimConflict arm:
// the address has no users row, so the registration user insert succeeds and only
// the claim insert can reject it. The rejection must be the 409, and the rolled-back
// transaction must leave no user or link behind.
func TestRegistrationRefusesAddressClaimedByAnotherLink(t *testing.T) {
	const addr = "register-held@example.test"
	database, cfg, _, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-register-held",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	holder := db.User{ID: uuid.New(), Email: "register-holder@work.example", PasswordHash: "hash", EmailVerified: true}
	if err := base.Users().Create(ctx, &holder); err != nil {
		t.Fatalf("seed holder: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	sess, err := loginViaGoogle(t, rawSvc, cfg)
	if sess != nil {
		t.Fatalf("session minted for %v; the address is claimed by another account", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
	if n := database.CountUsers(); n != 1 {
		t.Fatalf("users = %d; want only the holder", n)
	}
	if n := database.CountOAuthAccounts(); n != 0 {
		t.Fatalf("oauth_accounts = %d; want the registration's link rolled back", n)
	}
	claim, cerr := base.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != holder.ID {
		t.Fatalf("claim owner = %v; want the seeded holder %v", claim.OwnerUserID, holder.ID)
	}
}

// createRejectsUserStore makes the registration's user insert look like a lost
// create race while the address has no users row: the window linkRacedUser runs in
// when the winner is a link-only claim rather than an account.
type createRejectsUserStore struct {
	Store db.Store
	email string
}

var _ db.Store = (*createRejectsUserStore)(nil)

type createRejectsUser struct {
	UserStore db.UserStore
	email     string
}

var _ db.UserStore = (*createRejectsUser)(nil)

func (s *createRejectsUser) Create(ctx context.Context, user *db.User) error {
	if db.NormalizeEmail(user.Email) == s.email {
		return autherr.ErrEmailAlreadyExists
	}
	return s.UserStore.Create(ctx, user)
}
func (s *createRejectsUser) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.UserStore.GetByID(ctx, id)
}
func (s *createRejectsUser) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return s.UserStore.List(ctx, limit, offset)
}
func (s *createRejectsUser) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.UserStore.GetByIDExclusive(ctx, id)
}
func (s *createRejectsUser) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return s.UserStore.GetByEmail(ctx, email)
}
func (s *createRejectsUser) Update(ctx context.Context, user *db.User) error {
	return s.UserStore.Update(ctx, user)
}
func (s *createRejectsUser) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return s.UserStore.UpdatePassword(ctx, id, hash)
}
func (s *createRejectsUser) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return s.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (s *createRejectsUser) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return s.UserStore.SetEmailVerified(ctx, id, verified)
}
func (s *createRejectsUser) Delete(ctx context.Context, id uuid.UUID) error {
	return s.UserStore.Delete(ctx, id)
}

func (s *createRejectsUserStore) Users() db.UserStore {
	return &createRejectsUser{UserStore: s.Store.Users(), email: s.email}
}
func (s *createRejectsUserStore) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *createRejectsUserStore) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *createRejectsUserStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *createRejectsUserStore) OAuthAccounts() db.OAuthAccountStore { return s.Store.OAuthAccounts() }
func (s *createRejectsUserStore) TOTP() db.TOTPStore                  { return s.Store.TOTP() }
func (s *createRejectsUserStore) ClaimedEmails() db.ClaimedEmailStore { return s.Store.ClaimedEmails() }
func (s *createRejectsUserStore) AuditLogs() db.AuditLogStore         { return s.Store.AuditLogs() }
func (s *createRejectsUserStore) WebAuthn() db.WebAuthnStore          { return s.Store.WebAuthn() }
func (s *createRejectsUserStore) MagicLinkTokens() db.MagicLinkTokenStore {
	return s.Store.MagicLinkTokens()
}
func (s *createRejectsUserStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&createRejectsUserStore{Store: tx, email: s.email})
	})
}
func (s *createRejectsUserStore) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *createRejectsUserStore) Close() error                   { return s.Store.Close() }

// TestRegistrationRaceRejectsLinkOnlyClaim pins linkRacedUser: losing the user
// insert to a race whose address is held by another account's link must return the
// documented 409, not a 500.
func TestRegistrationRaceRejectsLinkOnlyClaim(t *testing.T) {
	const addr = "race-link-claim@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-race-link",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	holder := db.User{ID: uuid.New(), Email: "race-holder@work.example", PasswordHash: "hash", EmailVerified: true}
	if err := base.Users().Create(ctx, &holder); err != nil {
		t.Fatalf("seed holder: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, holder.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	svc := mustNewServiceWithProviders(t,
		&createRejectsUserStore{Store: base, email: db.NormalizeEmail(addr)},
		mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	sess, err := loginViaGoogle(t, svc, cfg)
	if sess != nil {
		t.Fatalf("session minted for %v; the address is claimed by another account", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
	if n := database.CountOAuthAccounts(); n != 0 {
		t.Fatalf("oauth_accounts = %d; want 0", n)
	}
}

// TestTakeoverRefusedWhenClaimAlreadyVerified pins the guard's hard edge: a claim
// that is already proved is never handed over, even when the account row itself
// still looks unverified. The address stays blocked and no credential is touched.
func TestTakeoverRefusedWhenClaimAlreadyVerified(t *testing.T) {
	const addr = "proved@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-proved",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	squatter := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash"}
	if err := base.Users().Create(ctx, &squatter); err != nil {
		t.Fatalf("seed squatter: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, squatter.ID, true); err != nil {
		t.Fatalf("seed verified claim: %v", err)
	}
	svc := mustNewServiceWithProviders(t, base, mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	sess, err := loginViaGoogle(t, svc, cfg)
	if sess != nil {
		t.Fatalf("session minted for %v; a verified claim must not be taken over", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)

	after, aerr := database.Users().GetByID(ctx, squatter.ID)
	if aerr != nil {
		t.Fatalf("reload squatter: %v", aerr)
	}
	if after.PasswordHash != squatter.PasswordHash {
		t.Error("a refused takeover must not touch the password")
	}
	if n := database.CountOAuthAccounts(); n != 0 {
		t.Fatalf("oauth_accounts = %d; want 0", n)
	}
}

// TestTakeoverRefusedForUnverifiedProviderEmail pins that the handover needs the
// provider's attestation: without it the squatted account keeps its credentials.
func TestTakeoverRefusedForUnverifiedProviderEmail(t *testing.T) {
	const addr = "unattested@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-unattested",
		Email: addr, EmailVerified: false,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	squatter := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash"}
	if err := base.Users().Create(ctx, &squatter); err != nil {
		t.Fatalf("seed squatter: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, squatter.ID, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	svc := mustNewServiceWithProviders(t, base, mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	sess, err := loginViaGoogle(t, svc, cfg)
	if sess != nil {
		t.Fatalf("session minted for %v; an unattested address proves nothing", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthEmailUnverified, http.StatusBadRequest)

	after, aerr := database.Users().GetByID(ctx, squatter.ID)
	if aerr != nil {
		t.Fatalf("reload squatter: %v", aerr)
	}
	if after.PasswordHash != squatter.PasswordHash || after.EmailVerified {
		t.Errorf("squatted account changed (password=%q verified=%v); want it untouched",
			after.PasswordHash, after.EmailVerified)
	}
}

// TestTakeoverRefusedWithoutProviderAttestation drives the guard directly: the
// public callback rejects an unattested address before it can reach the handover,
// so this pins the guard's own contract — no credential is touched and nothing is
// promoted when the provider did not attest the mailbox.
func TestTakeoverRefusedWithoutProviderAttestation(t *testing.T) {
	const addr = "direct-unattested@example.test"
	database, cfg, _, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-direct", Email: addr, EmailVerified: false,
	})
	ctx := context.Background()
	svc := rawSvc.(*service)
	base := svc.store

	squatter := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash"}
	if err := base.Users().Create(ctx, &squatter); err != nil {
		t.Fatalf("seed squatter: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, squatter.ID, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	if _, _, err := mustNewSessionService(t, database, cfg).
		CreateSession(ctx, squatter.ID, squatter.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("create session: %v", err)
	}

	owner, err := base.Users().GetByID(ctx, squatter.ID)
	if err != nil {
		t.Fatalf("load owner: %v", err)
	}
	terr := svc.takeoverUnverifiedAccount(ctx, base, owner,
		&OAuthUser{ProviderID: "google", Email: addr, EmailVerified: false})
	if !errors.Is(terr, autherr.ErrOAuthAccountLinkConflict) {
		t.Fatalf("takeover = %v; want ErrOAuthAccountLinkConflict", terr)
	}

	after, err := base.Users().GetByID(ctx, squatter.ID)
	if err != nil {
		t.Fatalf("reload owner: %v", err)
	}
	if after.PasswordHash != squatter.PasswordHash || after.EmailVerified {
		t.Errorf("account changed (password=%q verified=%v); want it untouched",
			after.PasswordHash, after.EmailVerified)
	}
	if claim, cerr := base.ClaimedEmails().Get(ctx, addr); cerr != nil || claim.Verified {
		t.Fatalf("claim = %+v, %v; want it left unverified", claim, cerr)
	}
	if sessions, serr := base.Sessions().ListByUserID(ctx, squatter.ID); serr != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %d, %v; want the existing session untouched", len(sessions), serr)
	}
}

// TestTakeoverIsRetryable pins that repeating the proving callback is safe: the
// identity resolves its own link, no second account or link appears, and the
// account stays proved.
func TestTakeoverIsRetryable(t *testing.T) {
	const addr = "retry@example.test"
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-retry",
		Email: addr, EmailVerified: true,
	})
	ctx := context.Background()
	base := rawSvc.(*service).store

	squatter := db.User{ID: uuid.New(), Email: addr, PasswordHash: "hash"}
	if err := base.Users().Create(ctx, &squatter); err != nil {
		t.Fatalf("seed squatter: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, squatter.ID, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	svc := mustNewServiceWithProviders(t, base, mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	for i := 0; i < 2; i++ {
		sess, err := loginViaGoogle(t, svc, cfg)
		if err != nil {
			t.Fatalf("callback %d: %v", i, err)
		}
		if sess == nil || sess.UserID != squatter.ID {
			t.Fatalf("callback %d session user = %v; want %v", i, sess, squatter.ID)
		}
	}
	requireIdentityRows(t, database, 1, 1, 2)
	claim, cerr := base.ClaimedEmails().Get(ctx, addr)
	if cerr != nil {
		t.Fatalf("load claim: %v", cerr)
	}
	if claim.OwnerUserID != squatter.ID || !claim.Verified {
		t.Fatalf("claim = %+v; want it proved and held by %v", claim, squatter.ID)
	}
}

// TestLinkDeletionReleasesClaimOnlyWhenItWasTheLastHolder pins the release rule:
// a removed link frees its address only when the owner's account row and its other
// links no longer hold it, so a released address becomes claimable again.
func TestLinkDeletionReleasesClaimOnlyWhenItWasTheLastHolder(t *testing.T) {
	const addr = "released@example.test"
	database, _, _, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-released", Email: "", EmailVerified: true,
	})
	ctx := context.Background()
	svc := rawSvc.(*service)
	base := svc.store

	owner := db.User{ID: uuid.New(), Email: "owner@work.example", PasswordHash: "hash", EmailVerified: true}
	if err := base.Users().Create(ctx, &owner); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	first := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
		ProviderTenantID: "", ProviderUserID: "sub-released", Email: addr, Verified: true}
	second := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "github",
		ProviderTenantID: "", ProviderUserID: "gh-released", Email: addr, Verified: true}
	for _, link := range []db.OAuthAccount{first, second} {
		if err := database.OAuthAccounts().Create(ctx, &link); err != nil {
			t.Fatalf("seed link: %v", err)
		}
	}
	if err := base.ClaimedEmails().Claim(ctx, addr, owner.ID, true); err != nil {
		t.Fatalf("seed claim: %v", err)
	}

	// A second link still holds the address.
	svc.invalidateLink(ctx, first)
	if _, err := base.ClaimedEmails().Get(ctx, addr); err != nil {
		t.Fatalf("claim released while another link still holds the address: %v", err)
	}
	// The last holder is removed.
	svc.invalidateLink(ctx, second)
	if _, err := base.ClaimedEmails().Get(ctx, addr); !errors.Is(err, autherr.ErrNotFound) {
		t.Fatalf("claim survived its last holder, err = %v", err)
	}
	// The address is claimable again.
	if err := base.ClaimedEmails().Claim(ctx, addr, owner.ID, false); err != nil {
		t.Fatalf("re-claim after release: %v", err)
	}

	// The owner's own account row also holds an address, so deleting such a link
	// keeps its claim.
	ownLink := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "github",
		ProviderTenantID: "", ProviderUserID: "gh-own", Email: owner.Email, Verified: true}
	if err := database.OAuthAccounts().Create(ctx, &ownLink); err != nil {
		t.Fatalf("seed own-address link: %v", err)
	}
	if err := base.ClaimedEmails().Claim(ctx, owner.Email, owner.ID, true); err != nil {
		t.Fatalf("claim own address: %v", err)
	}
	svc.invalidateLink(ctx, ownLink)
	if _, err := base.ClaimedEmails().Get(ctx, owner.Email); err != nil {
		t.Fatalf("claim for the account's own address was released: %v", err)
	}
}

func TestHandleCallbackLinkConflictForeignOwner(t *testing.T) {
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-conflict",
		Email: "provider-owner@personal.example", EmailVerified: true,
	})
	ctx := context.Background()
	sessSvc := mustNewSessionService(t, database, cfg)
	active := db.User{ID: uuid.New(), Email: "active@work.example", PasswordHash: "hash", EmailVerified: true}
	foreign := db.User{ID: uuid.New(), Email: "foreign@personal.example", PasswordHash: "hash", EmailVerified: true}
	for _, u := range []db.User{active, foreign} {
		if err := database.Users().Create(ctx, &u); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	won := db.OAuthAccount{ID: uuid.New(), UserID: foreign.ID, ProviderID: "google",
		ProviderUserID: "sub-conflict", Email: foreign.Email, Verified: true}
	if err := database.OAuthAccounts().Create(ctx, &won); err != nil {
		t.Fatalf("seed link: %v", err)
	}
	_, rawSession, err := sessSvc.CreateSession(ctx, active.ID, active.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	base := rawSvc.(*service).store
	svc := mustNewServiceWithProviders(t, &wrappedTxStore{
		Store: base,
		oauth: &hideFirstLinkStore{OAuthAccountStore: base.OAuthAccounts(), hidden: true},
	}, sessSvc, map[string]Provider{"google": stub}, cfg)

	state, stateCookie := initiateLinked(t, svc, cfg, "google", rawSession)
	rec, req := callbackRequestWithSession(state, stateCookie, cfg, rawSession)
	sess, _, _, err := svc.HandleCallback(ctx, rec, req, "google", "code-1", state, db.SessionTypeCookie)
	if sess != nil {
		t.Fatalf("session issued for %v; want none for the foreign owner", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthAccountAlreadyLinked, http.StatusConflict)
	requireIdentityRows(t, database, 2, 1, 1)
	link, err := database.OAuthAccounts().GetByProvider(ctx, "google", "", "sub-conflict")
	if err != nil {
		t.Fatalf("load link: %v", err)
	}
	if link.UserID != foreign.ID {
		t.Fatalf("link owner = %v; want untouched %v", link.UserID, foreign.ID)
	}
}

func TestHandleCallbackLinkConflictSameOwnerConverges(t *testing.T) {
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-same-owner",
		Email: "provider-owner@personal.example", EmailVerified: true,
	})
	ctx := context.Background()
	sessSvc := mustNewSessionService(t, database, cfg)
	active := db.User{ID: uuid.New(), Email: "active@work.example", PasswordHash: "hash", EmailVerified: true}
	if err := database.Users().Create(ctx, &active); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, rawSession, err := sessSvc.CreateSession(ctx, active.ID, active.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	base := rawSvc.(*service).store
	gate := &linkGate{
		arrived: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	gate.remaining.Store(2)
	svc := mustNewServiceWithProviders(t, &gatedStore{Store: base, gate: gate},
		sessSvc, map[string]Provider{"google": stub}, cfg)

	states := make([]string, 2)
	cookies := make([]*http.Cookie, 2)
	for i := range states {
		states[i], cookies[i] = initiateLinked(t, svc, cfg, "google", rawSession)
	}
	type outcome struct {
		userID uuid.UUID
		err    error
	}
	results := make([]outcome, len(states))
	var wg sync.WaitGroup
	for i := range states {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec, req := callbackRequestWithSession(states[i], cookies[i], cfg, rawSession)
			sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", states[i], db.SessionTypeCookie)
			if sess != nil {
				results[i].userID = sess.UserID
			}
			results[i].err = err
		}(i)
	}
	// Hold both callbacks at their first link probe until both have arrived, so
	// one insert wins and the other takes the conflict-recovery path.
	<-gate.arrived
	<-gate.arrived
	close(gate.release)
	wg.Wait()
	if n := gate.conflicts.Load(); n != 1 {
		t.Fatalf("unique conflicts = %d; want 1 (loser must take the relink path)", n)
	}

	for i, r := range results {
		if r.err != nil {
			t.Fatalf("callback %d: %v; want same-owner convergence", i, r.err)
		}
		if r.userID != active.ID {
			t.Fatalf("callback %d session user = %v; want %v", i, r.userID, active.ID)
		}
	}
	// One active-user session plus one per callback; both linked to the owner.
	requireIdentityRows(t, database, 1, 1, 3)
}

// staleOwnerStore hides a revocation that lands after the caller's first read:
// Users().GetByID returns the verified snapshot the gate would have used, while
// the locking read observes the current (unverified) row. Transaction rebinds
// the snapshot to the tx store, so only GetByID is overridden and every other
// user read, GetByIDExclusive included, stays on the transaction's connection.
type staleOwnerStore struct {
	Store db.Store
	stale *db.User
}

var _ db.Store = (*staleOwnerStore)(nil)

func (s *staleOwnerStore) Users() db.UserStore {
	return &staleOwnerUserStore{UserStore: s.Store.Users(), stale: s.stale}
}
func (s *staleOwnerStore) Sessions() db.SessionStore { return s.Store.Sessions() }
func (s *staleOwnerStore) VerificationTokens() db.VerificationTokenStore {
	return s.Store.VerificationTokens()
}
func (s *staleOwnerStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return s.Store.PasswordResetTokens()
}
func (s *staleOwnerStore) OAuthAccounts() db.OAuthAccountStore     { return s.Store.OAuthAccounts() }
func (s *staleOwnerStore) TOTP() db.TOTPStore                      { return s.Store.TOTP() }
func (s *staleOwnerStore) ClaimedEmails() db.ClaimedEmailStore     { return s.Store.ClaimedEmails() }
func (s *staleOwnerStore) AuditLogs() db.AuditLogStore             { return s.Store.AuditLogs() }
func (s *staleOwnerStore) WebAuthn() db.WebAuthnStore              { return s.Store.WebAuthn() }
func (s *staleOwnerStore) MagicLinkTokens() db.MagicLinkTokenStore { return s.Store.MagicLinkTokens() }
func (s *staleOwnerStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return s.Store.Transaction(ctx, func(tx db.Store) error {
		return fn(&wrappedTxStore{Store: tx, users: &staleOwnerUserStore{UserStore: tx.Users(), stale: s.stale}})
	})
}
func (s *staleOwnerStore) Ping(ctx context.Context) error { return s.Store.Ping(ctx) }
func (s *staleOwnerStore) Close() error                   { return s.Store.Close() }

type staleOwnerUserStore struct {
	UserStore db.UserStore
	stale     *db.User
}

var _ db.UserStore = (*staleOwnerUserStore)(nil)

func (s *staleOwnerUserStore) Create(ctx context.Context, u *db.User) error {
	return s.UserStore.Create(ctx, u)
}
func (s *staleOwnerUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return s.UserStore.List(ctx, limit, offset)
}
func (s *staleOwnerUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	if s.stale != nil && s.stale.ID == id {
		return s.stale, nil
	}
	return s.UserStore.GetByID(ctx, id)
}
func (s *staleOwnerUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return s.UserStore.GetByIDExclusive(ctx, id)
}
func (s *staleOwnerUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return s.UserStore.GetByEmail(ctx, email)
}
func (s *staleOwnerUserStore) Update(ctx context.Context, u *db.User) error {
	return s.UserStore.Update(ctx, u)
}
func (s *staleOwnerUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return s.UserStore.UpdatePassword(ctx, id, hash)
}
func (s *staleOwnerUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return s.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (s *staleOwnerUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return s.UserStore.SetEmailVerified(ctx, id, verified)
}
func (s *staleOwnerUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return s.UserStore.Delete(ctx, id)
}

// TestExplicitLinkGateReadsLockedOwnerState pins that the claim decision is made
// on the row-locked owner, not on an earlier read: a revocation that lands
// between the callback's owner load and the insert must be observed, so the
// link cannot be committed onto an account that is no longer claimed.
func TestExplicitLinkGateReadsLockedOwnerState(t *testing.T) {
	database, cfg, stub, rawSvc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-locked-gate",
		Email: "provider-owner@personal.example", EmailVerified: true,
	})
	owner := db.User{ID: uuid.New(), Email: "owner@work.example", EmailVerified: true}
	if err := database.Users().Create(context.Background(), &owner); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	_, rawSession, err := mustNewSessionService(t, database, cfg).
		CreateSession(context.Background(), owner.ID, owner.CredentialVersion, db.SessionTypeCookie, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	// The verified snapshot the callback would have gated on, and the revoked row
	// a concurrent writer commits before the insert.
	stale := owner
	owner.EmailVerified = false
	if err := database.Users().Update(context.Background(), &owner); err != nil {
		t.Fatalf("revoke verification: %v", err)
	}

	base := rawSvc.(*service).store
	svc := mustNewServiceWithProviders(t, &staleOwnerStore{Store: base, stale: &stale},
		mustNewSessionService(t, database, cfg), map[string]Provider{"google": stub}, cfg)

	state, cookie := initiateLinked(t, svc, cfg, "google", rawSession)
	rec, req := callbackRequestWithSession(state, cookie, cfg, rawSession)
	sess, _, _, err := svc.HandleCallback(context.Background(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
	if sess != nil {
		t.Fatalf("session minted for %v; the revoked claim must reject the link", sess.UserID)
	}
	requireCode(t, err, autherr.CodeOAuthAccountLinkConflict, http.StatusConflict)
	requireIdentityRows(t, database, 1, 0, 1)
}

func TestHandleCallbackNilGuards(t *testing.T) {
	t.Run("nil request tolerated on initiate", func(t *testing.T) {
		t.Parallel()
		_, _, _, svc := setupServiceTest(t, verifiedInfo())
		rec := httptest.NewRecorder()
		if _, err := svc.InitiateFlow(rec, nil, "google"); err != nil {
			t.Fatalf("InitiateFlow(nil r) = %v; want nil error", err)
		}
	})

	t.Run("nil request rejected without panic", func(t *testing.T) {
		t.Parallel()
		_, _, _, svc := setupServiceTest(t, verifiedInfo())
		_, _, _, err := svc.HandleCallback(context.Background(), httptest.NewRecorder(), nil, "google", "c", "s", db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeValidationError, http.StatusBadRequest)
	})

	t.Run("nil writer rejected without panic", func(t *testing.T) {
		t.Parallel()
		_, _, _, svc := setupServiceTest(t, verifiedInfo())
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback", nil)
		_, _, _, err := svc.HandleCallback(req.Context(), nil, req, "google", "c", "s", db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeValidationError, http.StatusBadRequest)
	})
}

func TestLinkOrCreateConcurrent(t *testing.T) {
	raceService := func(t *testing.T) (*memstore.Store, *service) {
		t.Helper()
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		stub := &stubProvider{id: "google", info: verifiedInfo()}
		svc, ok := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg),
			map[string]Provider{"google": stub}, cfg).(*service)
		if !ok {
			t.Fatal("NewServiceWithStore did not return *service")
		}
		return database, svc
	}
	race := func(t *testing.T, svc *service, info *OAuthUser) []db.User {
		t.Helper()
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
				u, _, _, err := svc.linkOrCreate(context.Background(), "google", info, "", nil)
				outs[i] = outcome{u, err}
			}(i)
		}
		wg.Wait()
		for i, o := range outs {
			if o.err != nil {
				t.Fatalf("goroutine %d: %v; want convergence", i, o.err)
			}
		}
		return []db.User{outs[0].user, outs[1].user}
	}

	t.Run("concurrent first login converges on one user", func(t *testing.T) {
		t.Parallel()
		database, svc := raceService(t)
		users := race(t, svc, verifiedInfo())
		if users[0].ID != users[1].ID {
			t.Fatalf("converged users differ: %v vs %v", users[0].ID, users[1].ID)
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1", n)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want 1", n)
		}
	})

	t.Run("concurrent link converges without dup", func(t *testing.T) {
		t.Parallel()
		database, svc := raceService(t)
		existing := db.User{ID: uuid.New(), Email: "jane@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		users := race(t, svc, verifiedInfo())
		if users[0].ID != existing.ID || users[1].ID != existing.ID {
			t.Fatalf("linked users = %v, %v; want %v", users[0].ID, users[1].ID, existing.ID)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("oauth_accounts = %d; want 1", n)
		}
	})
}

func TestHandleCallbackConcurrentSameIdentityConverges(t *testing.T) {
	database, cfg, stub, svc := setupServiceTest(t, verifiedInfo())
	var n int64
	stub.infoFunc = func() *OAuthUser {
		i := atomic.AddInt64(&n, 1)
		return &OAuthUser{ProviderID: "google", ProviderUserID: "sub-race",
			Email: fmt.Sprintf("race-%d@example.com", i), EmailVerified: true}
	}
	const workers = 8
	states := make([]string, workers)
	cookies := make([]*http.Cookie, workers)
	for i := 0; i < workers; i++ {
		states[i], cookies[i] = mustInitiate(t, svc, cfg, "google")
	}
	type outcome struct {
		userID uuid.UUID
		err    error
	}
	results := make([]outcome, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec, req := callbackRequest(states[i], cookies[i])
			sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", states[i], db.SessionTypeCookie)
			if err == nil && sess != nil {
				results[i].userID = sess.UserID
			}
			results[i].err = err
		}(i)
	}
	wg.Wait()
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("callback %d: %v", i, r.err)
		}
		if i > 0 && r.userID != results[0].userID {
			t.Fatalf("callback %d user %v; want %v", i, r.userID, results[0].userID)
		}
	}
	if n := database.CountUsers(); n != 1 {
		t.Fatalf("users = %d; want 1 (orphan user committed)", n)
	}
	if n := database.CountOAuthAccounts(); n != 1 {
		t.Fatalf("links = %d; want 1", n)
	}
}

func TestHandleCallbackAuditFlags(t *testing.T) {
	t.Run("new identity emits linked and created once", func(t *testing.T) {
		sink := captureLogs(t)
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		runCallback(t, svc, cfg)
		if n := countEvents(sink.String(), "oauth_account_linked"); n != 1 {
			t.Fatalf("oauth_account_linked = %d; want 1", n)
		}
		if n := countEvents(sink.String(), "oauth_user_created"); n != 1 {
			t.Fatalf("oauth_user_created = %d; want 1", n)
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1", n)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("links = %d; want 1", n)
		}
	})

	t.Run("email link emits linked only", func(t *testing.T) {
		sink := captureLogs(t)
		database, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		existing := db.User{ID: uuid.New(), Email: "jane@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &existing); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		runCallback(t, svc, cfg)
		if n := countEvents(sink.String(), "oauth_account_linked"); n != 1 {
			t.Fatalf("oauth_account_linked = %d; want 1", n)
		}
		if n := countEvents(sink.String(), "oauth_user_created"); n != 0 {
			t.Fatalf("oauth_user_created = %d; want 0", n)
		}
	})

	t.Run("repeat link emits neither", func(t *testing.T) {
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		runCallback(t, svc, cfg)
		sink := captureLogs(t)
		runCallback(t, svc, cfg)
		if n := countEvents(sink.String(), "oauth_account_linked"); n != 0 {
			t.Fatalf("oauth_account_linked = %d; want 0", n)
		}
		if n := countEvents(sink.String(), "oauth_user_created"); n != 0 {
			t.Fatalf("oauth_user_created = %d; want 0", n)
		}
	})

	t.Run("race loser emits neither", func(t *testing.T) {
		sink := captureLogs(t)
		database, _, _, svc := setupServiceTest(t, verifiedInfo())
		owner := db.User{ID: uuid.New(), Email: "owner@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		link := db.OAuthAccount{ID: uuid.New(), UserID: owner.ID, ProviderID: "google",
			ProviderUserID: "sub-123", Email: owner.Email, Verified: true}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("seed link: %v", err)
		}
		// Enter the create step directly: the seeded link is exactly what a
		// concurrent winner leaves behind, so the insert must lose to it.
		user, linked, created, err := svc.(*service).createUserAndLink(context.Background(), "google", verifiedInfo(), nil)
		if err != nil {
			t.Fatalf("createUserAndLink = %v", err)
		}
		if user.ID != owner.ID || linked || created {
			t.Fatalf("tuple = (%v,%v,%v); want (%v,false,false)", user.ID, linked, created, owner.ID)
		}
		logLinkAudit(context.Background(), "google", user, linked, created)
		if n := countEvents(sink.String(), "oauth_account_linked"); n != 0 {
			t.Fatalf("oauth_account_linked = %d; want 0", n)
		}
		if n := countEvents(sink.String(), "oauth_user_created"); n != 0 {
			t.Fatalf("oauth_user_created = %d; want 0", n)
		}
		if n := database.CountUsers(); n != 1 {
			t.Fatalf("users = %d; want 1 (loser's user must roll back)", n)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("links = %d; want 1", n)
		}
	})
}

func TestService_CreateUserEmailRaceRecovery(t *testing.T) {
	t.Run("race loser links onto verified winner", func(t *testing.T) {
		database, _, _, svc := setupServiceTest(t, nil)
		ctx := context.Background()

		// Seed the winning user that won the race
		winner := db.User{
			ID:            uuid.New(),
			Email:         "raced@example.com",
			PasswordHash:  "hash",
			EmailVerified: true,
		}
		if err := database.Users().Create(ctx, &winner); err != nil {
			t.Fatalf("seed winner: %v", err)
		}

		// Raced user tries to create user and link
		info := &OAuthUser{
			ProviderUserID: "raced-subject-123",
			Email:          "raced@example.com",
			EmailVerified:  true,
		}
		user, linked, created, err := svc.(*service).createUserAndLink(ctx, "google", info, nil)
		if err != nil {
			t.Fatalf("expected successful race recovery, got err: %v", err)
		}
		if user.ID != winner.ID {
			t.Fatalf("expected linked user ID %v, got %v", winner.ID, user.ID)
		}
		if !linked {
			t.Fatal("expected linked to be true")
		}
		if created {
			t.Fatal("expected created to be false (reused winning user)")
		}

		// Verify oauth_accounts has the link
		link, err := database.OAuthAccounts().GetByProvider(ctx, "google", "", "raced-subject-123")
		if err != nil {
			t.Fatalf("failed to query recovered link: %v", err)
		}
		if link.UserID != winner.ID {
			t.Fatalf("expected link user_id %v, got %v", winner.ID, link.UserID)
		}
	})

	t.Run("race loser rejected if winner email unverified", func(t *testing.T) {
		database, _, _, svc := setupServiceTest(t, nil)
		ctx := context.Background()

		unverifiedWinner := db.User{
			ID:            uuid.New(),
			Email:         "unverified@example.com",
			PasswordHash:  "hash",
			EmailVerified: false,
		}
		if err := database.Users().Create(ctx, &unverifiedWinner); err != nil {
			t.Fatalf("seed unverified: %v", err)
		}

		info := &OAuthUser{
			ProviderUserID: "raced-subject-unverified",
			Email:          "unverified@example.com",
			EmailVerified:  true,
		}
		_, _, _, err := svc.(*service).createUserAndLink(ctx, "google", info, nil)
		if !errors.Is(err, autherr.ErrOAuthAccountLinkConflict) {
			t.Fatalf("expected ErrOAuthAccountLinkConflict, got %v", err)
		}
	})

	t.Run("race loser with unverified provider email never merges", func(t *testing.T) {
		database, _, _, svc := setupServiceTest(t, nil)
		ctx := context.Background()

		winner := db.User{
			ID:            uuid.New(),
			Email:         "raced-unverified@example.com",
			PasswordHash:  "hash",
			EmailVerified: true,
		}
		if err := database.Users().Create(ctx, &winner); err != nil {
			t.Fatalf("seed winner: %v", err)
		}

		info := &OAuthUser{
			ProviderUserID: "raced-unverified-subject",
			Email:          "raced-unverified@example.com",
			EmailVerified:  false,
		}
		_, _, _, err := svc.(*service).createUserAndLink(ctx, "facebook", info, nil)
		if !errors.Is(err, autherr.ErrOAuthEmailUnverified) {
			t.Fatalf("expected ErrOAuthEmailUnverified, got %v", err)
		}
		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0 (no merge on an unverified claim)", n)
		}
	})
}

func TestService_SubjectCaseSensitivity(t *testing.T) {
	_, _, _, svc := setupServiceTest(t, nil)
	ctx := context.Background()

	upperInfo := &OAuthUser{
		ProviderUserID: "Subject_CASE_123",
		Email:          "upper@example.com",
		EmailVerified:  true,
	}
	lowerInfo := &OAuthUser{
		ProviderUserID: "subject_case_123",
		Email:          "lower@example.com",
		EmailVerified:  true,
	}

	u1, linked1, created1, err1 := svc.(*service).createUserAndLink(ctx, "google", upperInfo, nil)
	if err1 != nil || !linked1 || !created1 {
		t.Fatalf("create upper failed: %v", err1)
	}

	u2, linked2, created2, err2 := svc.(*service).createUserAndLink(ctx, "google", lowerInfo, nil)
	if err2 != nil || !linked2 || !created2 {
		t.Fatalf("create lower failed: %v", err2)
	}

	if u1.ID == u2.ID {
		t.Fatalf("expected distinct users for case-variant provider subjects, got identical ID: %v", u1.ID)
	}

	// Verify lookups resolve distinct accounts
	l1, found1, err := svc.(*service).findLink(ctx, "google", "", "Subject_CASE_123")
	if err != nil || !found1 || l1.UserID != u1.ID {
		t.Fatalf("upper lookup mismatch: found=%v, err=%v, link=%+v", found1, err, l1)
	}

	l2, found2, err := svc.(*service).findLink(ctx, "google", "", "subject_case_123")
	if err != nil || !found2 || l2.UserID != u2.ID {
		t.Fatalf("lower lookup mismatch: found=%v, err=%v, link=%+v", found2, err, l2)
	}
}

type retryProxyStore struct {
	Store     db.Store
	attempt   int
	onAttempt func(attempt int, base db.Store) db.Store
}

var _ db.Store = (*retryProxyStore)(nil)

func (r *retryProxyStore) Users() db.UserStore       { return r.Store.Users() }
func (r *retryProxyStore) Sessions() db.SessionStore { return r.Store.Sessions() }
func (r *retryProxyStore) VerificationTokens() db.VerificationTokenStore {
	return r.Store.VerificationTokens()
}
func (r *retryProxyStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return r.Store.PasswordResetTokens()
}
func (r *retryProxyStore) OAuthAccounts() db.OAuthAccountStore     { return r.Store.OAuthAccounts() }
func (r *retryProxyStore) TOTP() db.TOTPStore                      { return r.Store.TOTP() }
func (r *retryProxyStore) ClaimedEmails() db.ClaimedEmailStore     { return r.Store.ClaimedEmails() }
func (r *retryProxyStore) AuditLogs() db.AuditLogStore             { return r.Store.AuditLogs() }
func (r *retryProxyStore) WebAuthn() db.WebAuthnStore              { return r.Store.WebAuthn() }
func (r *retryProxyStore) MagicLinkTokens() db.MagicLinkTokenStore { return r.Store.MagicLinkTokens() }
func (r *retryProxyStore) Transaction(ctx context.Context, fn func(txStore db.Store) error) error {
	var err error
	for i := 1; i <= 2; i++ {
		r.attempt = i
		txStore := r.onAttempt(i, r.Store)
		err = fn(txStore)
		if err == nil {
			return nil
		}
	}
	return err
}
func (r *retryProxyStore) Ping(ctx context.Context) error { return r.Store.Ping(ctx) }
func (r *retryProxyStore) Close() error                   { return r.Store.Close() }

type wrappedTxStore struct {
	Store db.Store
	users db.UserStore
	oauth db.OAuthAccountStore
}

var _ db.Store = (*wrappedTxStore)(nil)

func (w *wrappedTxStore) Users() db.UserStore {
	if w.users != nil {
		return w.users
	}
	return w.Store.Users()
}
func (w *wrappedTxStore) Sessions() db.SessionStore { return w.Store.Sessions() }
func (w *wrappedTxStore) VerificationTokens() db.VerificationTokenStore {
	return w.Store.VerificationTokens()
}
func (w *wrappedTxStore) PasswordResetTokens() db.PasswordResetTokenStore {
	return w.Store.PasswordResetTokens()
}
func (w *wrappedTxStore) OAuthAccounts() db.OAuthAccountStore {
	if w.oauth != nil {
		return w.oauth
	}
	return w.Store.OAuthAccounts()
}
func (w *wrappedTxStore) TOTP() db.TOTPStore                      { return w.Store.TOTP() }
func (w *wrappedTxStore) ClaimedEmails() db.ClaimedEmailStore     { return w.Store.ClaimedEmails() }
func (w *wrappedTxStore) AuditLogs() db.AuditLogStore             { return w.Store.AuditLogs() }
func (w *wrappedTxStore) WebAuthn() db.WebAuthnStore              { return w.Store.WebAuthn() }
func (w *wrappedTxStore) MagicLinkTokens() db.MagicLinkTokenStore { return w.Store.MagicLinkTokens() }
func (w *wrappedTxStore) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return w.Store.Transaction(ctx, fn)
}
func (w *wrappedTxStore) Ping(ctx context.Context) error { return w.Store.Ping(ctx) }
func (w *wrappedTxStore) Close() error                   { return w.Store.Close() }

type interceptUserStore struct {
	UserStore  db.UserStore
	createFunc func(ctx context.Context, u *db.User) error
}

var _ db.UserStore = (*interceptUserStore)(nil)

func (i *interceptUserStore) Create(ctx context.Context, u *db.User) error {
	if i.createFunc != nil {
		return i.createFunc(ctx, u)
	}
	return i.UserStore.Create(ctx, u)
}
func (i *interceptUserStore) GetByID(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return i.UserStore.GetByID(ctx, id)
}
func (i *interceptUserStore) List(ctx context.Context, limit, offset int) ([]*db.User, error) {
	return i.UserStore.List(ctx, limit, offset)
}
func (i *interceptUserStore) GetByIDExclusive(ctx context.Context, id uuid.UUID) (*db.User, error) {
	return i.UserStore.GetByIDExclusive(ctx, id)
}
func (i *interceptUserStore) GetByEmail(ctx context.Context, email string) (*db.User, error) {
	return i.UserStore.GetByEmail(ctx, email)
}
func (i *interceptUserStore) Update(ctx context.Context, u *db.User) error {
	return i.UserStore.Update(ctx, u)
}
func (i *interceptUserStore) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return i.UserStore.UpdatePassword(ctx, id, hash)
}
func (i *interceptUserStore) IncrementCredentialVersion(ctx context.Context, userID uuid.UUID) (uint32, error) {
	return i.UserStore.IncrementCredentialVersion(ctx, userID)
}
func (i *interceptUserStore) SetEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	return i.UserStore.SetEmailVerified(ctx, id, verified)
}
func (i *interceptUserStore) Delete(ctx context.Context, id uuid.UUID) error {
	return i.UserStore.Delete(ctx, id)
}

type interceptOAuthStore struct {
	OAuthAccountStore db.OAuthAccountStore
	createFunc        func(ctx context.Context, a *db.OAuthAccount) error
}

var _ db.OAuthAccountStore = (*interceptOAuthStore)(nil)

func (i *interceptOAuthStore) Create(ctx context.Context, a *db.OAuthAccount) error {
	if i.createFunc != nil {
		return i.createFunc(ctx, a)
	}
	return i.OAuthAccountStore.Create(ctx, a)
}
func (i *interceptOAuthStore) GetByProvider(ctx context.Context, p, t, u string) (*db.OAuthAccount, error) {
	return i.OAuthAccountStore.GetByProvider(ctx, p, t, u)
}
func (i *interceptOAuthStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	return i.OAuthAccountStore.GetByUserID(ctx, userID)
}
func (i *interceptOAuthStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, u string) error {
	return i.OAuthAccountStore.UpdateProviderUserID(ctx, id, u)
}
func (i *interceptOAuthStore) Delete(ctx context.Context, id uuid.UUID) error {
	return i.OAuthAccountStore.Delete(ctx, id)
}
func (i *interceptOAuthStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return i.OAuthAccountStore.DeleteByUserID(ctx, userID)
}
func (i *interceptOAuthStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return i.OAuthAccountStore.SaveOAuthTokens(ctx, id, rec)
}
func (i *interceptOAuthStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, fp string, rec db.OAuthTokenRecord) (bool, error) {
	return i.OAuthAccountStore.SaveOAuthTokensCAS(ctx, id, fp, rec)
}
func (i *interceptOAuthStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return i.OAuthAccountStore.SaveOAuthTokensIfUnset(ctx, id, rec)
}
func (i *interceptOAuthStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return i.OAuthAccountStore.SaveOAuthAccess(ctx, id, rec)
}
func (i *interceptOAuthStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, fp string) (bool, error) {
	return i.OAuthAccountStore.ClearOAuthRefresh(ctx, id, fp)
}
func (i *interceptOAuthStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return i.OAuthAccountStore.SaveOAuthRefreshIfUnset(ctx, id, rec)
}
func (i *interceptOAuthStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, ct string, rec db.OAuthTokenRecord) (bool, error) {
	return i.OAuthAccountStore.SaveOAuthAccessCAS(ctx, id, ct, rec)
}

func TestService_CreateUserAndLink_RetryIsolation(t *testing.T) {
	t.Run("linkConflict on attempt 1 does not leak into attempt 2 failure", func(t *testing.T) {
		_, _, _, rawSvc := setupServiceTest(t, nil)
		svc := rawSvc.(*service)
		ctx := context.Background()

		networkErr := fmt.Errorf("fatal network timeout on attempt 2")
		proxyStore := &retryProxyStore{
			Store: svc.store,
			onAttempt: func(attempt int, base db.Store) db.Store {
				if attempt == 1 {
					// Attempt 1: Users().Create succeeds, OAuthAccounts().Create returns unique conflict
					return &wrappedTxStore{
						Store: base,
						oauth: &interceptOAuthStore{
							OAuthAccountStore: base.OAuthAccounts(),
							createFunc: func(ctx context.Context, a *db.OAuthAccount) error {
								return autherr.ErrOAuthAccountAlreadyLinked
							},
						},
					}
				}
				// Attempt 2: Users().Create fails with unexpected non-conflict network error
				return &wrappedTxStore{
					Store: base,
					users: &interceptUserStore{
						UserStore: base.Users(),
						createFunc: func(ctx context.Context, u *db.User) error {
							return networkErr
						},
					},
				}
			},
		}

		testSvc := &service{
			store:      proxyStore,
			sessionSvc: svc.sessionSvc,
			registry:   svc.registry,
			cfg:        svc.cfg,
		}

		info := &OAuthUser{
			ProviderUserID: "retry-sub-link-conflict",
			Email:          "retry-link@example.com",
			EmailVerified:  true,
		}

		_, _, _, err := testSvc.createUserAndLink(ctx, "google", info, nil)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) {
			t.Fatalf("expected *autherr.Error, got %T: %v", err, err)
		}
		if appErr.Code() != autherr.CodeInternalError {
			t.Fatalf("expected CodeInternalError, got: %v", appErr.Code())
		}
		if !strings.Contains(appErr.Message(), "failed to create oauth user") {
			t.Fatalf("expected op 'failed to create oauth user', got: %v", appErr.Message())
		}
		if !strings.Contains(err.Error(), "fatal network timeout") {
			t.Fatalf("expected underlying error 'fatal network timeout', got: %v", err)
		}
	})

	t.Run("userConflict on attempt 1 does not leak into attempt 2 failure", func(t *testing.T) {
		_, _, _, rawSvc := setupServiceTest(t, nil)
		svc := rawSvc.(*service)
		ctx := context.Background()

		diskErr := fmt.Errorf("disk full during oauth link on attempt 2")
		proxyStore := &retryProxyStore{
			Store: svc.store,
			onAttempt: func(attempt int, base db.Store) db.Store {
				if attempt == 1 {
					// Attempt 1: Users().Create returns user conflict
					return &wrappedTxStore{
						Store: base,
						users: &interceptUserStore{
							UserStore: base.Users(),
							createFunc: func(ctx context.Context, u *db.User) error {
								return autherr.ErrEmailAlreadyExists
							},
						},
					}
				}
				// Attempt 2: Users().Create succeeds, OAuthAccounts().Create fails with non-conflict error
				return &wrappedTxStore{
					Store: base,
					oauth: &interceptOAuthStore{
						OAuthAccountStore: base.OAuthAccounts(),
						createFunc: func(ctx context.Context, a *db.OAuthAccount) error {
							return diskErr
						},
					},
				}
			},
		}

		testSvc := &service{
			store:      proxyStore,
			sessionSvc: svc.sessionSvc,
			registry:   svc.registry,
			cfg:        svc.cfg,
		}

		info := &OAuthUser{
			ProviderUserID: "retry-sub-user-conflict",
			Email:          "retry-user@example.com",
			EmailVerified:  true,
		}

		_, _, _, err := testSvc.createUserAndLink(ctx, "google", info, nil)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) {
			t.Fatalf("expected *autherr.Error, got %T: %v", err, err)
		}
		if appErr.Code() != autherr.CodeInternalError {
			t.Fatalf("expected CodeInternalError, got: %v", appErr.Code())
		}
		if !strings.Contains(appErr.Message(), "failed to link oauth account") {
			t.Fatalf("expected op 'failed to link oauth account', got: %v", appErr.Message())
		}
		if !strings.Contains(err.Error(), "disk full during oauth link") {
			t.Fatalf("expected underlying error 'disk full during oauth link', got: %v", err)
		}
	})
}

func TestOAuthService_X_MissingEmail(t *testing.T) {
	database := serviceTestStore(t)
	cfg := serviceTestConfig()

	xInfo := &OAuthUser{
		ProviderID:     "x",
		ProviderUserID: "x-user-999",
		Email:          "",
		EmailVerified:  false,
		Name:           "X User",
		AvatarURL:      "https://example.com/avatar.png",
	}

	stub := &stubProvider{id: "x", info: xInfo}
	svc := mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg),
		map[string]Provider{"x": stub}, cfg)

	t.Run("unauthenticated registration with missing email fails closed", func(t *testing.T) {
		state, cookie := mustInitiate(t, svc, cfg, "x")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		_, _, _, err := svc.HandleCallback(context.Background(), rec, req, "x", "test-code", state, db.SessionTypeCookie)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, autherr.ErrOAuthEmailRequired) {
			t.Fatalf("expected ErrOAuthEmailRequired, got %v", err)
		}

		// Invariant: zero synthetic users or link rows created in database
		if userCount := database.CountUsers(); userCount != 0 {
			t.Fatalf("expected 0 users created, got %d", userCount)
		}
		if linkCount := database.CountOAuthAccounts(); linkCount != 0 {
			t.Fatalf("expected 0 links created, got %d", linkCount)
		}
	})

	t.Run("returning user with pre-linked account succeeds without email", func(t *testing.T) {
		owner := seedLinkedIdentity(t, database, "x", "x-user-999")

		state, cookie := mustInitiate(t, svc, cfg, "x")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		sess, rawID, _, err := svc.HandleCallback(context.Background(), rec, req, "x", "test-code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("unexpected callback error: %v", err)
		}
		if sess == nil || rawID == "" {
			t.Fatal("expected valid session and token")
		}
		if sess.UserID != owner.ID {
			t.Fatalf("sess.UserID = %v; want %v", sess.UserID, owner.ID)
		}
	})

	t.Run("active session links provider account without email", func(t *testing.T) {
		sessSvc := mustNewSessionService(t, database, cfg)
		user := db.User{
			ID:            uuid.New(),
			Email:         "active-session-user@example.com",
			EmailVerified: true,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}

		sess, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		if sess == nil || rawToken == "" {
			t.Fatal("session required")
		}

		initReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/x?link=true", nil)
		initReq.AddCookie(&http.Cookie{
			Name:  cfg.Session.CookieName,
			Value: rawToken,
		})
		initRec := httptest.NewRecorder()

		activeStub := &stubProvider{id: "x", info: &OAuthUser{ProviderID: "x", ProviderUserID: "x-active-user-123", Email: ""}}
		activeSvc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"x": activeStub}, cfg)

		authURL, err := activeSvc.InitiateFlow(initRec, initReq, "x")
		if err != nil {
			t.Fatalf("initiate flow failed: %v", err)
		}
		if authURL == "" {
			t.Fatal("expected non-empty auth url")
		}

		var stateCookie *http.Cookie
		for _, c := range initRec.Result().Cookies() {
			if c.Name == cfg.OAuth.StateCookieName {
				stateCookie = c
				break
			}
		}
		if stateCookie == nil {
			t.Fatal("state cookie required")
		}

		// Extract state query param from authURL
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("parse auth url: %v", err)
		}
		state := u.Query().Get("state")

		cbReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback?code=valid-code&state="+state, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		cbRec := httptest.NewRecorder()

		cbSess, _, _, err := activeSvc.HandleCallback(context.Background(), cbRec, cbReq, "x", "valid-code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("callback failed for active user link: %v", err)
		}
		if cbSess.UserID != user.ID {
			t.Fatalf("expected session user %v, got %v", user.ID, cbSess.UserID)
		}

		// Verify oauth_accounts link was created
		links, err := database.OAuthAccounts().GetByUserID(context.Background(), user.ID)
		if err != nil {
			t.Fatalf("count links: %v", err)
		}
		if len(links) != 1 || links[0].ProviderID != "x" {
			t.Fatalf("expected 1 x link for user, got %+v", links)
		}
	})

	t.Run("subsequent login with linked subject-only identity succeeds and preserves link", func(t *testing.T) {
		sessSvc := mustNewSessionService(t, database, cfg)
		user := db.User{
			ID:            uuid.New(),
			Email:         "active-subseq-user@example.com",
			EmailVerified: true,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}

		_, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}

		initReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/x?link=true", nil)
		initReq.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		initRec := httptest.NewRecorder()

		stub := &stubProvider{id: "x", info: &OAuthUser{ProviderID: "x", ProviderUserID: "x-subseq-user-456", Email: "", EmailVerified: false}}
		xSvc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"x": stub}, cfg)

		authURL, err := xSvc.InitiateFlow(initRec, initReq, "x")
		if err != nil {
			t.Fatalf("initiate flow failed: %v", err)
		}
		u, _ := url.Parse(authURL)
		state := u.Query().Get("state")

		var stateCookie *http.Cookie
		for _, c := range initRec.Result().Cookies() {
			if c.Name == cfg.OAuth.StateCookieName {
				stateCookie = c
				break
			}
		}

		// Explicit link
		cbReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback?code=valid-code&state="+state, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		cbRec := httptest.NewRecorder()

		cbSess, _, _, err := xSvc.HandleCallback(context.Background(), cbRec, cbReq, "x", "valid-code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("callback failed for active user link: %v", err)
		}
		if cbSess.UserID != user.ID {
			t.Fatalf("expected session user %v, got %v", user.ID, cbSess.UserID)
		}

		// Subsequent login (unauthenticated, returning user)
		loginState, loginCookie := mustInitiate(t, xSvc, cfg, "x")
		loginReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/x/callback", nil)
		loginReq.AddCookie(loginCookie)
		loginRec := httptest.NewRecorder()

		loginSess, _, _, err := xSvc.HandleCallback(context.Background(), loginRec, loginReq, "x", "login-code", loginState, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("subsequent login failed: %v; want successful login", err)
		}
		if loginSess.UserID != user.ID {
			t.Fatalf("expected session user %v, got %v", user.ID, loginSess.UserID)
		}

		// Verify link was not deleted by the unverified-link invalidation rule
		link, err := database.OAuthAccounts().GetByProvider(context.Background(), "x", "", "x-subseq-user-456")
		if err != nil {
			t.Fatalf("expected link to persist, got err: %v", err)
		}
		if link.UserID != user.ID {
			t.Fatalf("expected link user %v, got %v", user.ID, link.UserID)
		}
	})
}

func TestHandleCallbackUntrustedTenant(t *testing.T) {
	t.Run("untrusted tenant token is rejected with ErrOAuthTenantInvalid", func(t *testing.T) {
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		sessSvc := mustNewSessionService(t, database, cfg)
		// Mock profile carrying untrusted_tenant claim
		untrustedInfo := &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-untrusted",
			ProviderUserID:   "ms-untrusted-sub",
			Email:            "victim@example.com",
			EmailVerified:    false,
			Name:             "Untrusted Tenant User",
			RawClaims: map[string]any{
				"untrusted_tenant": true,
			},
		}
		mockMS := &stubProvider{
			id:   "microsoft",
			info: untrustedInfo,
		}
		msSvc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, msSvc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		_, _, _, err := msSvc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if !errors.Is(err, autherr.ErrOAuthTenantInvalid) {
			t.Fatalf("expected ErrOAuthTenantInvalid, got %v", err)
		}
	})

	t.Run("untrusted tenant evicts existing oauth link and rejects callback", func(t *testing.T) {
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		sessSvc := mustNewSessionService(t, database, cfg)
		owner := db.User{ID: uuid.New(), Email: "victim@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &owner); err != nil {
			t.Fatalf("create owner: %v", err)
		}
		link := db.OAuthAccount{
			ID:               uuid.New(),
			UserID:           owner.ID,
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-untrusted",
			ProviderUserID:   "ms-untrusted-returning-sub",
			Email:            owner.Email,
			Verified:         true,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("create link: %v", err)
		}

		untrustedInfo := &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-untrusted",
			ProviderUserID:   "ms-untrusted-returning-sub",
			Email:            owner.Email,
			EmailVerified:    true,
			Name:             "Untrusted Returning User",
			RawClaims: map[string]any{
				"untrusted_tenant": true,
			},
		}
		mockMS := &stubProvider{
			id:   "microsoft",
			info: untrustedInfo,
		}
		msSvc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, msSvc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		sess, _, _, err := msSvc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if !errors.Is(err, autherr.ErrOAuthTenantInvalid) {
			t.Fatalf("expected ErrOAuthTenantInvalid, got %v", err)
		}
		if sess != nil {
			t.Fatalf("expected nil session, got %+v", sess)
		}

		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("expected 0 oauth links, got %d", n)
		}
	})
}

func TestHandleCallbackActiveSessionUntrustedTenant(t *testing.T) {
	t.Run("signed-in link with untrusted tenant fails closed", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, database, cfg)
		user := db.User{ID: uuid.New(), Email: "victim@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}
		_, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		untrusted := &stubProvider{id: "microsoft", info: &OAuthUser{
			ProviderID: "microsoft", ProviderTenantID: "tenant-attacker", ProviderUserID: "ms-attacker-sub",
			Email: "victim@example.com", EmailVerified: true, Name: "Attacker",
			RawClaims: map[string]any{"untrusted_tenant": true},
		}}
		svc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": untrusted}, cfg)

		initReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft?link=true", nil)
		initReq.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		initRec := httptest.NewRecorder()
		authURL, err := svc.InitiateFlow(initRec, initReq, "microsoft")
		if err != nil {
			t.Fatalf("initiate flow failed: %v", err)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("parse auth url: %v", err)
		}
		state := u.Query().Get("state")
		var stateCookie *http.Cookie
		for _, c := range initRec.Result().Cookies() {
			if c.Name == cfg.OAuth.StateCookieName {
				stateCookie = c
			}
		}
		if stateCookie == nil {
			t.Fatal("state cookie required")
		}
		cbReq := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		_, _, _, err = svc.HandleCallback(context.Background(), httptest.NewRecorder(), cbReq, "microsoft", "code-1", state, db.SessionTypeCookie)
		if !errors.Is(err, autherr.ErrOAuthTenantInvalid) {
			t.Fatalf("expected ErrOAuthTenantInvalid, got %v", err)
		}
		if n := database.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0", n)
		}
	})
}

func TestHandleCallback_MicrosoftLegacyOIDFallback(t *testing.T) {
	t.Run("resolves legacy oid link on unattested email and migrates to sub", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, database, cfg)

		user := db.User{
			ID:            uuid.New(),
			Email:         "ms-user@example.com",
			EmailVerified: true,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}
		legacyLink := db.OAuthAccount{
			ID:               uuid.New(),
			UserID:           user.ID,
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-migration",
			ProviderUserID:   "legacy-oid-guid-123",
			Email:            user.Email,
			Verified:         true,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &legacyLink); err != nil {
			t.Fatalf("create legacy link: %v", err)
		}

		msInfo := &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-migration",
			ProviderUserID:   "new-pairwise-sub-456",
			Email:            "ms-user@example.com",
			EmailVerified:    false,
			Name:             "MS User",
			RawClaims: map[string]any{
				"sub": "new-pairwise-sub-456",
				"oid": "legacy-oid-guid-123",
			},
		}
		mockMS := &stubProvider{id: "microsoft", info: msInfo}
		svc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, svc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		sess, _, _, err := svc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback failed: %v", err)
		}
		if sess == nil || sess.UserID != user.ID {
			t.Fatalf("expected session for user %s, got %v", user.ID, sess)
		}

		updatedLink, err := database.GetOAuthAccountByID(legacyLink.ID)
		if err != nil {
			t.Fatalf("failed to query updated link: %v", err)
		}
		if updatedLink.ProviderUserID != "new-pairwise-sub-456" {
			t.Fatalf("expected link to be migrated to new-pairwise-sub-456, got %s", updatedLink.ProviderUserID)
		}
		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("expected exactly 1 oauth_accounts row, found %d", n)
		}
	})

	t.Run("resolves link directly by sub when already migrated", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, database, cfg)

		user := db.User{
			ID:            uuid.New(),
			Email:         "ms-sub@example.com",
			EmailVerified: true,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}
		link := db.OAuthAccount{
			ID:               uuid.New(),
			UserID:           user.ID,
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-direct",
			ProviderUserID:   "direct-sub-789",
			Email:            user.Email,
			Verified:         true,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &link); err != nil {
			t.Fatalf("create link: %v", err)
		}

		msInfo := &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-direct",
			ProviderUserID:   "direct-sub-789",
			Email:            "ms-sub@example.com",
			EmailVerified:    true,
			Name:             "MS Sub User",
			RawClaims: map[string]any{
				"sub": "direct-sub-789",
				"oid": "directory-oid-999",
			},
		}
		mockMS := &stubProvider{id: "microsoft", info: msInfo}
		svc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, svc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		sess, _, _, err := svc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback failed: %v", err)
		}
		if sess == nil || sess.UserID != user.ID {
			t.Fatalf("expected session for user %s, got %v", user.ID, sess)
		}
	})

	t.Run("legacy oid fallback does not insert duplicate when email is attested", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, database, cfg)

		user := db.User{
			ID:            uuid.New(),
			Email:         "ms-attested@example.com",
			EmailVerified: true,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}
		legacyLink := db.OAuthAccount{
			ID:               uuid.New(),
			UserID:           user.ID,
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-attested",
			ProviderUserID:   "legacy-oid-attested",
			Email:            user.Email,
			Verified:         true,
		}
		if err := database.OAuthAccounts().Create(context.Background(), &legacyLink); err != nil {
			t.Fatalf("create legacy link: %v", err)
		}

		msInfo := &OAuthUser{
			ProviderID:       "microsoft",
			ProviderTenantID: "tenant-attested",
			ProviderUserID:   "sub-attested-new",
			Email:            "ms-attested@example.com",
			EmailVerified:    true,
			Name:             "MS Attested User",
			RawClaims: map[string]any{
				"sub": "sub-attested-new",
				"oid": "legacy-oid-attested",
			},
		}
		mockMS := &stubProvider{id: "microsoft", info: msInfo}
		svc := mustNewServiceWithProviders(t, database, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, svc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		sess, _, _, err := svc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback failed: %v", err)
		}
		if sess == nil || sess.UserID != user.ID {
			t.Fatalf("expected session for user %s, got %v", user.ID, sess)
		}

		if n := database.CountOAuthAccounts(); n != 1 {
			t.Fatalf("expected 1 row (migrated, not duplicated), got %d", n)
		}
	})

	t.Run("propagates 500 when legacy oid lookup fails with database error", func(t *testing.T) {
		t.Parallel()
		database, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, database, cfg)

		user := db.User{
			ID:            uuid.New(),
			Email:         "ms-err@example.com",
			EmailVerified: false,
		}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("create user: %v", err)
		}

		msInfo := &OAuthUser{
			ProviderID:     "microsoft",
			ProviderUserID: "new-sub-err",
			Email:          "ms-err@example.com",
			EmailVerified:  false,
			Name:           "MS Error User",
			RawClaims: map[string]any{
				"sub": "new-sub-err",
				"oid": "faulty-oid-123",
			},
		}
		mockMS := &stubProvider{id: "microsoft", info: msInfo}

		baseStore := database
		faultyAccounts := &faultyOAuthAccountStore{
			OAuthAccountStore: baseStore.OAuthAccounts(),
			errOnUID:          "faulty-oid-123",
		}
		faultyStore := &faultyStoreWrapper{
			Store:    baseStore,
			accounts: faultyAccounts,
		}

		svc := mustNewServiceWithProviders(t, faultyStore, sessSvc, map[string]Provider{"microsoft": mockMS}, cfg)

		state, cookie := mustInitiate(t, svc, cfg, "microsoft")
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/microsoft/callback", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		_, _, _, err := svc.HandleCallback(context.Background(), rec, req, "microsoft", "code", state, db.SessionTypeCookie)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var appErr *autherr.Error
		if !errors.As(err, &appErr) {
			t.Fatalf("expected *autherr.Error, got %T: %v", err, err)
		}
		if appErr.Code() != autherr.CodeInternalError {
			t.Fatalf("expected CodeInternalError (500), got %s", appErr.Code())
		}
	})
}

type faultyOAuthAccountStore struct {
	OAuthAccountStore db.OAuthAccountStore
	errOnUID          string
}

var _ db.OAuthAccountStore = (*faultyOAuthAccountStore)(nil)

func (s *faultyOAuthAccountStore) Create(ctx context.Context, a *db.OAuthAccount) error {
	return s.OAuthAccountStore.Create(ctx, a)
}
func (s *faultyOAuthAccountStore) GetByProvider(ctx context.Context, providerID, providerTenantID, providerUserID string) (*db.OAuthAccount, error) {
	if providerUserID == s.errOnUID {
		return nil, errors.New("simulated database failure")
	}
	return s.OAuthAccountStore.GetByProvider(ctx, providerID, providerTenantID, providerUserID)
}
func (s *faultyOAuthAccountStore) GetByUserID(ctx context.Context, userID uuid.UUID) ([]*db.OAuthAccount, error) {
	return s.OAuthAccountStore.GetByUserID(ctx, userID)
}
func (s *faultyOAuthAccountStore) UpdateProviderUserID(ctx context.Context, id uuid.UUID, u string) error {
	return s.OAuthAccountStore.UpdateProviderUserID(ctx, id, u)
}
func (s *faultyOAuthAccountStore) Delete(ctx context.Context, id uuid.UUID) error {
	return s.OAuthAccountStore.Delete(ctx, id)
}
func (s *faultyOAuthAccountStore) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	return s.OAuthAccountStore.DeleteByUserID(ctx, userID)
}
func (s *faultyOAuthAccountStore) SaveOAuthTokens(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return s.OAuthAccountStore.SaveOAuthTokens(ctx, id, rec)
}
func (s *faultyOAuthAccountStore) SaveOAuthTokensCAS(ctx context.Context, id uuid.UUID, fp string, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthTokensCAS(ctx, id, fp, rec)
}
func (s *faultyOAuthAccountStore) SaveOAuthTokensIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthTokensIfUnset(ctx, id, rec)
}
func (s *faultyOAuthAccountStore) SaveOAuthAccess(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) error {
	return s.OAuthAccountStore.SaveOAuthAccess(ctx, id, rec)
}
func (s *faultyOAuthAccountStore) ClearOAuthRefresh(ctx context.Context, id uuid.UUID, fp string) (bool, error) {
	return s.OAuthAccountStore.ClearOAuthRefresh(ctx, id, fp)
}
func (s *faultyOAuthAccountStore) SaveOAuthRefreshIfUnset(ctx context.Context, id uuid.UUID, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthRefreshIfUnset(ctx, id, rec)
}
func (s *faultyOAuthAccountStore) SaveOAuthAccessCAS(ctx context.Context, id uuid.UUID, ct string, rec db.OAuthTokenRecord) (bool, error) {
	return s.OAuthAccountStore.SaveOAuthAccessCAS(ctx, id, ct, rec)
}

type faultyStoreWrapper struct {
	Store    db.Store
	accounts db.OAuthAccountStore
}

var _ db.Store = (*faultyStoreWrapper)(nil)

func (w *faultyStoreWrapper) Users() db.UserStore       { return w.Store.Users() }
func (w *faultyStoreWrapper) Sessions() db.SessionStore { return w.Store.Sessions() }
func (w *faultyStoreWrapper) VerificationTokens() db.VerificationTokenStore {
	return w.Store.VerificationTokens()
}
func (w *faultyStoreWrapper) PasswordResetTokens() db.PasswordResetTokenStore {
	return w.Store.PasswordResetTokens()
}
func (w *faultyStoreWrapper) OAuthAccounts() db.OAuthAccountStore { return w.accounts }
func (w *faultyStoreWrapper) TOTP() db.TOTPStore                  { return w.Store.TOTP() }
func (w *faultyStoreWrapper) ClaimedEmails() db.ClaimedEmailStore { return w.Store.ClaimedEmails() }
func (w *faultyStoreWrapper) AuditLogs() db.AuditLogStore         { return w.Store.AuditLogs() }
func (w *faultyStoreWrapper) WebAuthn() db.WebAuthnStore          { return w.Store.WebAuthn() }
func (w *faultyStoreWrapper) MagicLinkTokens() db.MagicLinkTokenStore {
	return w.Store.MagicLinkTokens()
}
func (w *faultyStoreWrapper) Transaction(ctx context.Context, fn func(db.Store) error) error {
	return w.Store.Transaction(ctx, fn)
}
func (w *faultyStoreWrapper) Ping(ctx context.Context) error { return w.Store.Ping(ctx) }
func (w *faultyStoreWrapper) Close() error                   { return w.Store.Close() }

// TestFacebookFirstSignup drives the real Facebook adapter through the linking
// engine: the Graph email decides whether a first-time signup can complete.
func TestFacebookFirstSignup(t *testing.T) {
	const appID = "fb-test-app"

	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/access_token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			writeFixture(t, w, `{"access_token":%q,"token_type":"bearer"}`, "token-"+r.PostFormValue("code"))
		case "/debug_token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.PostFormValue("input_token") == "" {
				http.Error(w, "missing input_token", http.StatusBadRequest)
				return
			}
			writeFixture(t, w, `{"data":{"app_id":%q,"is_valid":true}}`, appID)
		case "/me":
			switch strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") {
			case "token-code-with-email":
				writeFixture(t, w, `{"id":"fb-1001","name":"Alice","email":"alice@fb-test.com"}`)
			case "token-code-without-email":
				writeFixture(t, w, `{"id":"fb-1002","name":"Bob"}`)
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(graph.Close)

	newService := func(t *testing.T) (*memstore.Store, *config.Config, Service) {
		t.Helper()
		database := serviceTestStore(t)
		cfg := serviceTestConfig()
		p := NewFacebookProvider(config.FacebookConfig{
			AppID:        appID,
			AppSecret:    "fb-test-secret",
			RedirectURI:  "https://example.com/callback",
			GraphVersion: "v19.0",
		})
		p.tokenURL = graph.URL + "/oauth/access_token"
		p.debugURL = graph.URL + "/debug_token"
		p.userInfoURL = graph.URL + "/me"
		return database, cfg, mustNewServiceWithProviders(t, database, mustNewSessionService(t, database, cfg),
			map[string]Provider{"facebook": p}, cfg)
	}

	t.Run("first signup with an unverified Graph email registers an unverified user", func(t *testing.T) {
		database, cfg, svc := newService(t)
		state, cookie := mustInitiate(t, svc, cfg, "facebook")
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "facebook", "code-with-email", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v; want first-time facebook signup", err)
		}
		user, err := database.Users().GetByID(context.Background(), sess.UserID)
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if user.Email != "alice@fb-test.com" || user.EmailVerified {
			t.Fatalf("user email=%q verified=%v; want alice@fb-test.com/false", user.Email, user.EmailVerified)
		}
		// The row records that Meta did not attest the address, which is what
		// keeps it out of merge, recovery, and email resolution.
		requireIdentityRows(t, database, 1, 1, 1)
		links, err := database.OAuthAccounts().GetByUserID(context.Background(), sess.UserID)
		if err != nil || len(links) != 1 || links[0].ProviderID != "facebook" {
			t.Fatalf("load link: err=%v links=%+v", err, links)
		}
		if links[0].Verified {
			t.Fatal("facebook graph email must persist verified=false")
		}
	})

	t.Run("first signup without a Graph email is rejected", func(t *testing.T) {
		database, cfg, svc := newService(t)
		state, cookie := mustInitiate(t, svc, cfg, "facebook")
		rec, req := callbackRequest(state, cookie)
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "facebook", "code-without-email", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthEmailRequired, http.StatusBadRequest)
		requireIdentityRows(t, database, 0, 0, 0)
	})
}

// TestProviderLookupCanonicalSlug pins the dynamic registry path: a registered
// provider must resolve under any casing, and the canonical slug is what reaches
// the store.
func TestProviderLookupCanonicalSlug(t *testing.T) {
	database := serviceTestStore(t)
	cfg := serviceTestConfig()
	info := &OAuthUser{ProviderID: "custom-idp", ProviderUserID: "custom-sub-1",
		Email: "custom@example.com", EmailVerified: true}
	reg := NewRegistry()
	if err := reg.Register(&stubProvider{id: "custom-idp", info: info}); err != nil {
		t.Fatalf("register dynamic provider: %v", err)
	}
	svc := mustNewServiceWithRegistry(t, database, mustNewSessionService(t, database, cfg), reg, cfg)
	inner := svc.(*service)

	p, err := inner.providerFor("  Custom-IDP ")
	if err != nil || p == nil || p.ID() != "custom-idp" {
		t.Fatalf("providerFor(non-canonical) = %v, err = %v; want custom-idp", p, err)
	}

	_, err = inner.providerFor("missing")
	requireCode(t, err, autherr.CodeOAuthProviderNotFound, http.StatusNotFound)

	state, cookie := mustInitiate(t, svc, cfg, "Custom-IDP")
	rec, req := callbackRequest(state, cookie)
	sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "Custom-IDP", "code-1", state, db.SessionTypeCookie)
	if err != nil {
		t.Fatalf("HandleCallback(non-canonical) = %v", err)
	}

	link, err := database.OAuthAccounts().GetByProvider(context.Background(), "custom-idp", "", "custom-sub-1")
	if err != nil {
		t.Fatalf("load link: %v", err)
	}
	if link.ProviderID != "custom-idp" {
		t.Fatalf("stored provider_id = %q; want canonical custom-idp", link.ProviderID)
	}

	// A later login through the canonical slug must resolve the same identity.
	state, cookie = mustInitiate(t, svc, cfg, "custom-idp")
	rec, req = callbackRequest(state, cookie)
	again, _, _, err := svc.HandleCallback(req.Context(), rec, req, "custom-idp", "code-1", state, db.SessionTypeCookie)
	if err != nil {
		t.Fatalf("HandleCallback(canonical) = %v", err)
	}
	if again.UserID != sess.UserID || link.UserID != sess.UserID {
		t.Fatalf("second login user = %v; want %v", again.UserID, sess.UserID)
	}
	requireIdentityRows(t, database, 1, 1, 2)
}

// TestCallbackStateReplayAcrossSessions pins the state-to-session binding: a
// completed state value can never be replayed against another live session.
func TestCallbackStateReplayAcrossSessions(t *testing.T) {
	database, cfg, _, svc := setupServiceTest(t, &OAuthUser{
		ProviderID: "google", ProviderUserID: "sub-replay-state",
		Email: "replay-state@example.com", EmailVerified: true,
	})
	sessSvc := mustNewSessionService(t, database, cfg)
	seedSession := func(t *testing.T, email string) string {
		t.Helper()
		user := db.User{ID: uuid.New(), Email: email, PasswordHash: "hash", EmailVerified: true}
		if err := database.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, raw, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		return raw
	}
	tokA := seedSession(t, "replay-a@example.com")
	tokB := seedSession(t, "replay-b@example.com")

	state, cookie := initiateLinked(t, svc, cfg, "google", tokA)
	rec, req := callbackRequestWithSession(state, cookie, cfg, tokA)
	if _, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie); err != nil {
		t.Fatalf("first callback = %v", err)
	}

	rec, req = callbackRequestWithSession(state, cookie, cfg, tokB)
	_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
	requireCode(t, err, autherr.CodeOAuthStateInvalid, http.StatusForbidden)
	requireIdentityRows(t, database, 2, 1, 3)
}

func TestNewService_ConstructorGuards(t *testing.T) {
	store := serviceTestStore(t)
	validCfg := serviceTestConfig()
	sessSvc := mustNewSessionService(t, store, validCfg)
	reg := NewRegistry()
	badKEKCfg := serviceTestConfig()
	badKEKCfg.OAuth.TokenKEK = "k1:invalid-base64"

	t.Run("nil store returns invalid config error", func(t *testing.T) {
		svc, err := NewServiceWithRegistry(nil, sessSvc, reg, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(nil store) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("typed-nil store returns invalid config error", func(t *testing.T) {
		var typedNil *memstore.Store
		svc, err := NewServiceWithRegistry(typedNil, sessSvc, reg, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(typedNil store) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("nil sessionSvc returns invalid config error", func(t *testing.T) {
		svc, err := NewServiceWithRegistry(store, nil, reg, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(nil sessionSvc) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("typed-nil sessionSvc returns invalid config error", func(t *testing.T) {
		var typedNil *failGetSessionSvc
		svc, err := NewServiceWithRegistry(store, typedNil, reg, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(typedNil sessionSvc) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("nil registry returns invalid config error", func(t *testing.T) {
		svc, err := NewServiceWithRegistry(store, sessSvc, nil, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(nil registry) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("typed-nil registry returns invalid config error", func(t *testing.T) {
		var typedNil *ProviderRegistry
		svc, err := NewServiceWithRegistry(store, sessSvc, typedNil, validCfg)
		var appErr *autherr.Error
		if !errors.As(err, &appErr) || appErr.Code() != autherr.CodeInvalidConfig {
			t.Fatalf("NewServiceWithRegistry(typedNil registry) err = %v, want CodeInvalidConfig", err)
		}
		if svc != nil {
			t.Fatalf("expected nil service, got %v", svc)
		}
	})

	t.Run("empty registry constructs service and returns ErrOAuthProviderNotFound on lookup", func(t *testing.T) {
		svc, err := NewServiceWithRegistry(store, sessSvc, NewRegistry(), validCfg)
		if err != nil {
			t.Fatalf("NewServiceWithRegistry(empty registry) err = %v, want nil", err)
		}
		if svc == nil {
			t.Fatal("expected non-nil service")
		}
		_, err = svc.(*service).providerFor("google")
		if !errors.Is(err, autherr.ErrOAuthProviderNotFound) {
			t.Fatalf("providerFor(google) err = %v, want ErrOAuthProviderNotFound", err)
		}
	})

	t.Run("nil cfg defaults and rejects missing TokenKEK", func(t *testing.T) {
		svc, err := NewServiceWithRegistry(store, sessSvc, reg, nil)
		if !errors.Is(err, autherr.ErrOAuthTokenKEKMissing) || svc != nil {
			t.Fatalf("NewServiceWithRegistry(nil cfg) = (%v, %v); want (nil, ErrOAuthTokenKEKMissing)", svc, err)
		}
	})

	t.Run("invalid TokenKEK returns ErrOAuthTokenKEKInvalid", func(t *testing.T) {
		regSvc, regErr := NewServiceWithRegistry(store, sessSvc, reg, badKEKCfg)
		if !errors.Is(regErr, autherr.ErrOAuthTokenKEKInvalid) || regSvc != nil {
			t.Fatalf("NewServiceWithRegistry(bad KEK) = (%v, %v); want (nil, ErrOAuthTokenKEKInvalid)", regSvc, regErr)
		}
	})
}

// TestResolveLinkUserID pins the guards that keep a broken session store loud
// and an absent context owner from becoming a link target.
func TestResolveLinkUserID(t *testing.T) {
	cfg := serviceTestConfig()
	newSvc := func(sessSvc session.Service) *service {
		return &service{store: serviceTestStore(t), sessionSvc: sessSvc, cfg: cfg}
	}
	sessionRequest := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google?link=true", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: "0123456789abcdef0123456789abcdef"})
		return req
	}
	contextRequest := func(v any) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google?link=true", nil)
		return req.WithContext(context.WithValue(context.Background(), ctxUserIDKey{}, v))
	}

	t.Run("store failure stays a 500", func(t *testing.T) {
		svc := newSvc(&failGetSessionSvc{err: autherr.New(autherr.CodeInternalError, "db down", nil)})
		_, err := svc.resolveLinkUserID(sessionRequest())
		requireCode(t, err, autherr.CodeInternalError, http.StatusInternalServerError)
	})

	t.Run("lapsed session degrades to login", func(t *testing.T) {
		svc := newSvc(&failGetSessionSvc{err: autherr.ErrSessionInvalid})
		uid, err := svc.resolveLinkUserID(sessionRequest())
		if err != nil || uid != "" {
			t.Fatalf("resolveLinkUserID = %q, %v; want empty owner and nil error", uid, err)
		}
	})

	t.Run("missing session service fails closed", func(t *testing.T) {
		_, err := newSvc(nil).resolveLinkUserID(sessionRequest())
		requireCode(t, err, autherr.CodeInternalError, http.StatusInternalServerError)
	})

	t.Run("nil uuid context owner degrades to login", func(t *testing.T) {
		svc := newSvc(&failGetSessionSvc{err: autherr.ErrSessionInvalid})
		uid, err := svc.resolveLinkUserID(contextRequest(uuid.Nil))
		if err != nil || uid != "" {
			t.Fatalf("resolveLinkUserID(nil uuid) = %q, %v; want empty owner and nil error", uid, err)
		}
	})

	t.Run("valid uuid context owner resolves", func(t *testing.T) {
		want := uuid.New()
		svc := newSvc(&failGetSessionSvc{err: autherr.ErrSessionInvalid})
		uid, err := svc.resolveLinkUserID(contextRequest(want))
		if err != nil || uid != want.String() {
			t.Fatalf("resolveLinkUserID = %q, %v; want %q", uid, err, want)
		}
	})

	t.Run("empty context owner degrades to login", func(t *testing.T) {
		svc := newSvc(&failGetSessionSvc{err: autherr.ErrSessionInvalid})
		uid, err := svc.resolveLinkUserID(contextRequest(""))
		if err != nil || uid != "" {
			t.Fatalf("resolveLinkUserID(empty) = %q, %v; want empty owner and nil error", uid, err)
		}
	})
}
