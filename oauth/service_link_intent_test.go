package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/session"
)

// failGetSessionSvc errors every session lookup to simulate a store outage.
type failGetSessionSvc struct {
	err error
}

var _ session.Service = (*failGetSessionSvc)(nil)

func (f *failGetSessionSvc) CreateSession(_ context.Context, _ uuid.UUID, _ uint32, _ db.SessionType, _, _ string) (*session.Session, string, error) {
	return nil, "", f.err
}

func (f *failGetSessionSvc) GetSession(_ context.Context, _ string) (*session.Session, error) {
	return nil, f.err
}

func (f *failGetSessionSvc) InvalidateSession(_ context.Context, _ string) error {
	return f.err
}

func (f *failGetSessionSvc) InvalidateAllUserSessions(_ context.Context, _ uuid.UUID) error {
	return f.err
}

func (f *failGetSessionSvc) RotateSession(_ context.Context, _, _, _ string) (*session.Session, string, error) {
	return nil, "", f.err
}

func (f *failGetSessionSvc) ListSessions(_ context.Context, _ uuid.UUID) ([]*session.Session, error) {
	return nil, f.err
}

func (f *failGetSessionSvc) PurgeExpired(_ context.Context) (int64, error) {
	return 0, f.err
}

func signedInitiate(t *testing.T, svc Service, cfg *config.Config, providerID, path, rawToken string) (string, *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if rawToken != "" {
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
	}
	rec := httptest.NewRecorder()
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

func TestInitiateFlowLinkIntent(t *testing.T) {
	t.Run("signed-in bare login stays login", func(t *testing.T) {
		t.Parallel()
		store, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-new", Email: "newuser@example.com", EmailVerified: true})
		sessSvc := mustNewSessionService(t, store, cfg)
		user := db.User{ID: uuid.New(), Email: "signedin@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := store.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google", rawToken)
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v", err)
		}
		if sess.UserID == user.ID {
			t.Fatalf("bare login linked ambient session user %v; want fresh registration", user.ID)
		}
		requireIdentityRows(t, store, 2, 1, 2)
	})

	t.Run("link without session stays login", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google?link=true", "")
		if state == "" || cookie == nil {
			t.Fatal("link initiation without session must still issue state")
		}
	})

	t.Run("link with failing store is 500", func(t *testing.T) {
		t.Parallel()
		store, cfg, _, _ := setupServiceTest(t, verifiedInfo())
		broken := &failGetSessionSvc{err: autherr.New(autherr.CodeInternalError, "db down", nil)}
		svc := mustNewServiceWithProviders(t, store, broken, map[string]Provider{"google": &stubProvider{id: "google", info: verifiedInfo()}}, cfg)
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google?link=true", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: "0123456789abcdef0123456789abcdef"})
		_, err := svc.InitiateFlow(httptest.NewRecorder(), req, "google")
		requireCode(t, err, autherr.CodeInternalError, http.StatusInternalServerError)
	})

	t.Run("link with bogus cookie degrades to login", func(t *testing.T) {
		t.Parallel()
		_, cfg, _, svc := setupServiceTest(t, verifiedInfo())
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google?link=true", "not-a-session")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/google/callback", nil)
		req.AddCookie(cookie)
		payload, err := ValidateState(rec, req, cfg, "google", state)
		if err != nil {
			t.Fatalf("ValidateState = %v", err)
		}
		if payload.UserID != "" {
			t.Fatalf("state user = %q; want empty (login, not link)", payload.UserID)
		}
	})
}

func TestLinkOrCreateFailClosed(t *testing.T) {
	// Merge premise (oauth sync): an unresolvable link owner maps to the
	// domain-level OAUTH_ACCOUNT_NOT_LINKED (404), not a 500: nothing is
	// broken server-side, the selected owner just cannot be confirmed.
	// Genuine store failures stay 500 ("store failure stays a domain error").
	t.Run("unparsable link user fails closed with zero writes", func(t *testing.T) {
		t.Parallel()
		store, _, _, svc := setupServiceTest(t, verifiedInfo())
		inner, ok := svc.(*service)
		if !ok {
			t.Fatal("NewServiceWithRegistry did not return *service")
		}
		_, _, _, err := inner.linkOrCreate(context.Background(), "google", verifiedInfo(), "not-a-uuid", nil)
		requireCode(t, err, autherr.CodeOAuthAccountNotLinked, http.StatusNotFound)
		requireIdentityRows(t, store, 0, 0, 0)
	})

	t.Run("missing link owner fails closed with zero writes", func(t *testing.T) {
		t.Parallel()
		store, _, _, svc := setupServiceTest(t, verifiedInfo())
		inner, ok := svc.(*service)
		if !ok {
			t.Fatal("NewServiceWithRegistry did not return *service")
		}
		_, _, _, err := inner.linkOrCreate(context.Background(), "google", verifiedInfo(), uuid.New().String(), nil)
		requireCode(t, err, autherr.CodeOAuthAccountNotLinked, http.StatusNotFound)
		requireIdentityRows(t, store, 0, 0, 0)
	})
}

func TestCallbackSessionRecheck(t *testing.T) {
	t.Run("swapped session rejects link with 409", func(t *testing.T) {
		t.Parallel()
		store, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-fix", Email: "fix@example.com", EmailVerified: true})
		sessSvc := mustNewSessionService(t, store, cfg)
		mkUser := func(email string) (db.User, string) {
			t.Helper()
			u := db.User{ID: uuid.New(), Email: email, PasswordHash: "hash", EmailVerified: true}
			if err := store.Users().Create(context.Background(), &u); err != nil {
				t.Fatalf("seed user: %v", err)
			}
			_, tok, err := sessSvc.CreateSession(context.Background(), u.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
			if err != nil {
				t.Fatalf("create session: %v", err)
			}
			return u, tok
		}
		_, tokA := mkUser("victim-a@example.com")
		_, tokB := mkUser("victim-b@example.com")
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google?link=true", tokA)
		rec, req := callbackRequest(state, cookie)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: tokB})
		_, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeOAuthAccountAlreadyLinked, http.StatusConflict)
		if n := store.CountOAuthAccounts(); n != 0 {
			t.Fatalf("oauth_accounts = %d; want 0 (no foreign link)", n)
		}
	})

	t.Run("expired session falls back to login", func(t *testing.T) {
		t.Parallel()
		store, cfg, _, svc := setupServiceTest(t,
			&OAuthUser{ProviderID: "google", ProviderUserID: "sub-fb", Email: "fallback@example.com", EmailVerified: true})
		sessSvc := mustNewSessionService(t, store, cfg)
		user := db.User{ID: uuid.New(), Email: "gone@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := store.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google?link=true", rawToken)
		// Session cookie withheld: expiry between initiate and callback.
		rec, req := callbackRequest(state, cookie)
		sess, _, _, err := svc.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		if err != nil {
			t.Fatalf("HandleCallback = %v; want login fallback, not rejection", err)
		}
		if sess.UserID == user.ID {
			t.Fatalf("fallback linked expired session user %v; want fresh login", user.ID)
		}
		requireIdentityRows(t, store, 2, 1, 2)
	})

	t.Run("failing store at callback is 500", func(t *testing.T) {
		t.Parallel()
		store, cfg, stub, svc := setupServiceTest(t, verifiedInfo())
		sessSvc := mustNewSessionService(t, store, cfg)
		user := db.User{ID: uuid.New(), Email: "cb500@example.com", PasswordHash: "hash", EmailVerified: true}
		if err := store.Users().Create(context.Background(), &user); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		_, rawToken, err := sessSvc.CreateSession(context.Background(), user.ID, 0, db.SessionTypeCookie, "127.0.0.1", "ua")
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		state, cookie := signedInitiate(t, svc, cfg, "google", "/auth/oauth/google?link=true", rawToken)
		broken := mustNewServiceWithProviders(t, store,
			&failGetSessionSvc{err: autherr.New(autherr.CodeInternalError, "db down", nil)},
			map[string]Provider{"google": stub}, cfg)
		rec, req := callbackRequest(state, cookie)
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: rawToken})
		_, _, _, err = broken.HandleCallback(req.Context(), rec, req, "google", "code-1", state, db.SessionTypeCookie)
		requireCode(t, err, autherr.CodeInternalError, http.StatusInternalServerError)
	})
}
