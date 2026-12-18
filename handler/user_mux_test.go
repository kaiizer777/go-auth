package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/memstore"
	"github.com/kaiizer777/go-auth/session"
)

type userMuxFixture struct {
	cfg       config.Config
	handler   http.Handler
	userSvc   *stubUserSvc
	auditSvc  *stubAuditSvc
	userID    uuid.UUID
	sessionID string
	csrfToken string
}

func (f *userMuxFixture) reset() {
	f.userSvc.getCalls = 0
	f.userSvc.updateCalls = 0
	f.userSvc.deleteCalls = 0
	f.auditSvc.calls = 0
	f.auditSvc.filter = db.AuditLogFilter{}
}

func (f *userMuxFixture) calls() (int, int, int, int) {
	return f.userSvc.getCalls, f.userSvc.updateCalls,
		f.userSvc.deleteCalls, f.auditSvc.calls
}

func (f *userMuxFixture) addSessionCookie(req *http.Request) {
	req.AddCookie(&http.Cookie{Name: f.cfg.Session.CookieName, Value: f.sessionID})
}

func (f *userMuxFixture) addCSRF(req *http.Request) {
	req.AddCookie(&http.Cookie{Name: f.cfg.CSRF.CookieName, Value: f.csrfToken})
	req.Header.Set(f.cfg.CSRF.HeaderName, f.csrfToken)
}

var userMuxPrefixes = []string{"/auth"}

func newUserMuxFixture(
	t *testing.T,
	withUser, withAudit, withSessionSvc, withSessionHandler bool,
) *userMuxFixture {
	t.Helper()
	cfg := config.DefaultConfig()
	store := memstore.New()
	sessSvc, err := session.NewServiceWithStore(store, &cfg)
	if err != nil {
		t.Fatalf("session.NewServiceWithStore: %v", err)
	}
	uid := uuid.New()
	seedSessionTestUser(t, store, uid)
	_, rawID, err := sessSvc.CreateSession(
		context.Background(), uid, 0, db.SessionTypeCookie, "127.0.0.1", "test-ua",
	)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	csrfToken, err := csrf.GenerateToken()
	if err != nil {
		t.Fatalf("csrf.GenerateToken: %v", err)
	}
	f := &userMuxFixture{
		cfg: cfg,
		userSvc: &stubUserSvc{view: &db.UserView{
			ID: uid, Email: "alice@example.com",
		}},
		auditSvc:  &stubAuditSvc{logs: []*db.AuditLog{}},
		userID:    uid,
		sessionID: rawID,
		csrfToken: csrfToken,
	}
	opts := []Option{WithStore(store)}
	if withSessionSvc {
		opts = append(opts, WithSessionService(sessSvc))
	}
	if withSessionHandler {
		opts = append(opts, WithSessionHandler(NewSessionHandler(sessSvc, &cfg)))
	}
	if withUser {
		opts = append(opts, WithUserService(f.userSvc))
	}
	if withAudit {
		opts = append(opts, WithAuditService(f.auditSvc))
	}
	f.handler = New(cfg, nil, opts...)
	return f
}

func TestUserMux_CanonicalReachStubs(t *testing.T) {
	t.Parallel()
	f := newUserMuxFixture(t, true, true, true, true)

	for _, prefix := range userMuxPrefixes {
		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   string
			want   [4]int
		}{
			{"get user", http.MethodGet, prefix + "/user", "", [4]int{1, 0, 0, 0}},
			{"patch user", http.MethodPatch, prefix + "/user", `{"email":"new@example.com"}`, [4]int{0, 1, 0, 0}},
			{"delete user", http.MethodDelete, prefix + "/user", "", [4]int{0, 0, 1, 0}},
			{"get audit", http.MethodGet, prefix + "/audit-logs", "", [4]int{0, 0, 0, 1}},
		} {
			t.Run(prefix+" "+tc.name, func(t *testing.T) {
				f.reset()
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				f.addSessionCookie(req)
				if tc.method != http.MethodGet {
					f.addCSRF(req)
				}
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
				}
				got := [4]int{}
				got[0], got[1], got[2], got[3] = f.calls()
				if got != tc.want {
					t.Fatalf("stub calls = %v, want %v", got, tc.want)
				}
				if tc.path == prefix+"/audit-logs" && f.auditSvc.filter.UserID != f.userID {
					t.Fatalf("audit filter user = %s, want %s", f.auditSvc.filter.UserID, f.userID)
				}
			})
		}
	}
}

func TestUserMux_AuditFilterCarriesContextUser(t *testing.T) {
	t.Parallel()
	f := newUserMuxFixture(t, true, true, true, true)
	other := uuid.New()

	for _, prefix := range userMuxPrefixes {
		path := prefix + "/audit-logs?event_type=login&limit=10&offset=20&user_id=" + other.String()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		f.addSessionCookie(req)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
		want := db.AuditLogFilter{UserID: f.userID, EventType: "login", Limit: 10, Offset: 20}
		if f.auditSvc.filter != want {
			t.Fatalf("%s: filter = %+v, want %+v", path, f.auditSvc.filter, want)
		}
		f.reset()
	}
}

func TestUserMux_UnauthenticatedSafeAndUnsafe(t *testing.T) {
	t.Parallel()
	f := newUserMuxFixture(t, true, true, true, true)

	t.Run("safe without session is 401", func(t *testing.T) {
		for _, prefix := range userMuxPrefixes {
			for _, path := range []string{prefix + "/user", prefix + "/audit-logs"} {
				f.reset()
				req := httptest.NewRequest(http.MethodGet, path, nil)
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("GET %s: expected 401, got %d (%s)", path, rec.Code, rec.Body.String())
				}
				if g, u, d, a := f.calls(); g+u+d+a != 0 {
					t.Errorf("GET %s: stubs called on 401: %v", path, []int{g, u, d, a})
				}
			}
		}
	})

	t.Run("unsafe with CSRF pair but no session is 401", func(t *testing.T) {
		for _, prefix := range userMuxPrefixes {
			for _, tc := range []struct{ method, path, body string }{
				{http.MethodPatch, prefix + "/user", `{"email":"new@example.com"}`},
				{http.MethodDelete, prefix + "/user", ""},
			} {
				f.reset()
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				f.addCSRF(req)
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("%s %s: expected 401, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
				}
				if g, u, d, a := f.calls(); g+u+d+a != 0 {
					t.Errorf("%s %s: stubs called on 401: %v", tc.method, tc.path, []int{g, u, d, a})
				}
			}
		}
	})

	t.Run("unsafe without CSRF checks auth before CSRF", func(t *testing.T) {
		// RequireAuth wraps CSRF: no session wins over no-CSRF
		// (401), while a valid session reaches CSRF (403).
		for _, tc := range []struct {
			withSession bool
			wantStatus  int
			wantCode    autherr.Code
		}{
			{false, http.StatusUnauthorized, autherr.CodeSessionInvalid},
			{true, http.StatusForbidden, autherr.CodeCSRFTokenMissing},
		} {
			f.reset()
			req := httptest.NewRequest(
				http.MethodPatch, "/auth/user",
				strings.NewReader(`{"email":"new@example.com"}`),
			)
			if tc.withSession {
				f.addSessionCookie(req)
			}
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf(
					"withSession=%v: expected %d, got %d (%s)",
					tc.withSession, tc.wantStatus,
					rec.Code, rec.Body.String(),
				)
			}
			if code := decodeErrCode(t, rec); code != tc.wantCode {
				t.Errorf(
					"withSession=%v: expected code %s, got %s",
					tc.withSession, tc.wantCode, code,
				)
			}
			if g, u, d, a := f.calls(); g+u+d+a != 0 {
				t.Errorf(
					"withSession=%v: stubs called on %d: %v",
					tc.withSession, tc.wantStatus, []int{g, u, d, a},
				)
			}
		}
	})
}

func TestUserMux_WrongMethodStandardized(t *testing.T) {
	t.Parallel()
	f := newUserMuxFixture(t, true, true, true, true)
	const wantBody = `{"code":"METHOD_NOT_ALLOWED","message":"method not allowed"}`

	for _, prefix := range userMuxPrefixes {
		cases := []struct{ method, path string }{
			{http.MethodPost, prefix + "/user"},
			{http.MethodPut, prefix + "/user"},
			{http.MethodPost, prefix + "/audit-logs"},
			{http.MethodPatch, prefix + "/audit-logs"},
			{http.MethodDelete, prefix + "/audit-logs"},
			{http.MethodPut, prefix + "/audit-logs"},
		}
		for _, withAuth := range []bool{false, true} {
			for _, tc := range cases {
				f.reset()
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
				if withAuth {
					f.addSessionCookie(req)
					f.addCSRF(req)
				}
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusMethodNotAllowed {
					t.Errorf("%s %s withAuth=%v: expected 405, got %d (%s)", tc.method, tc.path, withAuth, rec.Code, rec.Body.String())
					continue
				}
				if body := strings.TrimSpace(rec.Body.String()); body != wantBody {
					t.Errorf("%s %s withAuth=%v: body = %q, want %q", tc.method, tc.path, withAuth, body, wantBody)
				}
				if g, u, d, a := f.calls(); g+u+d+a != 0 {
					t.Errorf("%s %s withAuth=%v: stubs called on 405: %v", tc.method, tc.path, withAuth, []int{g, u, d, a})
				}
			}
		}
	}
}

func TestUserMux_AbsentServicesGate(t *testing.T) {
	t.Parallel()

	do := func(f *userMuxFixture, method, path, body string, auth bool) *httptest.ResponseRecorder {
		f.reset()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			f.addSessionCookie(req)
			if method != http.MethodGet {
				f.addCSRF(req)
			}
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}

	t.Run("user absent 404 audit serves", func(t *testing.T) {
		f := newUserMuxFixture(t, false, true, true, true)
		for _, prefix := range userMuxPrefixes {
			for _, tc := range []struct{ method, body string }{
				{http.MethodGet, ""},
				{http.MethodPatch, `{"email":"new@example.com"}`},
				{http.MethodDelete, ""},
			} {
				rec := do(f, tc.method, prefix+"/user", tc.body, true)
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s %s/user: expected 404, got %d", tc.method, prefix, rec.Code)
				}
			}
			if rec := do(f, http.MethodGet, prefix+"/audit-logs", "", true); rec.Code != http.StatusOK {
				t.Errorf("GET %s/audit-logs: expected 200, got %d", prefix, rec.Code)
			}
		}
	})

	t.Run("audit absent 404 user serves", func(t *testing.T) {
		f := newUserMuxFixture(t, true, false, true, true)
		for _, prefix := range userMuxPrefixes {
			if rec := do(f, http.MethodGet, prefix+"/audit-logs", "", true); rec.Code != http.StatusNotFound {
				t.Errorf("GET %s/audit-logs: expected 404, got %d", prefix, rec.Code)
			}
			if rec := do(f, http.MethodGet, prefix+"/user", "", true); rec.Code != http.StatusOK {
				t.Errorf("GET %s/user: expected 200, got %d", prefix, rec.Code)
			}
		}
	})

	for _, tc := range []struct {
		name                      string
		withSessionSvc, withSessH bool
	}{
		{"session service absent", false, true},
		{"session handler absent", true, false},
		{"both session pieces absent", false, false},
	} {
		t.Run(tc.name+" both groups 404", func(t *testing.T) {
			f := newUserMuxFixture(t, true, true, tc.withSessionSvc, tc.withSessH)
			for _, prefix := range userMuxPrefixes {
				if rec := do(f, http.MethodGet, prefix+"/user", "", true); rec.Code != http.StatusNotFound {
					t.Errorf("GET %s/user: expected 404, got %d", prefix, rec.Code)
				}
				if rec := do(f, http.MethodGet, prefix+"/audit-logs", "", true); rec.Code != http.StatusNotFound {
					t.Errorf("GET %s/audit-logs: expected 404, got %d", prefix, rec.Code)
				}
			}
		})
	}
}
