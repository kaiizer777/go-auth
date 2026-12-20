package csrf

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
)

func testConfig() *config.Config {
	cfg := config.DefaultConfig()
	return &cfg
}

func TestNewIPResolver_HonorsTrustedProxyHeader(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"auto prefers X-Forwarded-For", "", "198.51.100.2"},
		{"X-Forwarded-For", "X-Forwarded-For", "198.51.100.2"},
		{"Forwarded", "Forwarded", "192.0.2.60"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.TrustedProxies = []string{"203.0.113.9"}
			cfg.TrustedProxyHeader = tt.header

			req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
			req.RemoteAddr = "203.0.113.9:12345"
			req.Header.Set("X-Forwarded-For", "198.51.100.2")
			req.Header.Set("Forwarded", "for=192.0.2.60")

			if got := newIPResolver(cfg).Resolve(req); got != tt.want {
				t.Fatalf("resolved IP = %q, want %q", got, tt.want)
			}
		})
	}
}

func dummyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}

func TestCSRF_SafeMethod_NoCookieSet(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	res := rec.Result()
	cookies := res.Cookies()
	var csrfCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.CSRF.CookieName {
			csrfCookie = c
			break
		}
	}

	if csrfCookie == nil {
		t.Fatalf("expected CSRF cookie %q to be set", cfg.CSRF.CookieName)
	}

	if len(csrfCookie.Value) != 64 {
		t.Errorf("expected 64 hex chars token, got len=%d: %s", len(csrfCookie.Value), csrfCookie.Value)
	}
	if _, err := hex.DecodeString(csrfCookie.Value); err != nil {
		t.Errorf("expected valid hex string, got err: %v", err)
	}
}

func TestCSRF_SafeMethod_ExistingCookie(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	existingToken := "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.CSRF.CookieName,
		Value: existingToken,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CSRF.CookieName {
			t.Errorf("expected existing CSRF cookie to not be rewritten, but got set-cookie: %v", c)
		}
	}
}

func TestCSRF_StateChanging_ValidToken(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	token := "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	req := httptest.NewRequest(http.MethodPost, "/resource", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.CSRF.CookieName,
		Value: token,
	})
	req.Header.Set(cfg.CSRF.HeaderName, token)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestCSRF_StateChanging_MissingCookie(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	token := "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	req := httptest.NewRequest(http.MethodPost, "/resource", nil)
	req.Header.Set(cfg.CSRF.HeaderName, token)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
}

func TestCSRF_StateChanging_MissingHeader(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	token := "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	req := httptest.NewRequest(http.MethodPost, "/resource", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.CSRF.CookieName,
		Value: token,
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
}

func TestCSRF_StateChanging_MismatchedToken(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	cookieToken := "1111111111111111111111111111111111111111111111111111111111111111"
	headerToken := "2222222222222222222222222222222222222222222222222222222222222222"
	req := httptest.NewRequest(http.MethodPost, "/resource", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.CSRF.CookieName,
		Value: cookieToken,
	})
	req.Header.Set(cfg.CSRF.HeaderName, headerToken)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
}

func TestCSRF_BearerAuth_SkipsCSRF(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	req := httptest.NewRequest(http.MethodPost, "/resource", nil)
	req.Header.Set("Authorization", "Bearer some-bearer-token")
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestCSRF_ZeroMaxAgeDefaultsToDay(t *testing.T) {
	cfg := testConfig()
	cfg.CSRF.CookieMaxAge = 0
	rec := httptest.NewRecorder()
	setCSRFCookie(rec, "dummytoken", cfg)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	if cookies[0].MaxAge != 86400 {
		t.Errorf("expected default MaxAge 86400, got %d", cookies[0].MaxAge)
	}
	if time.Until(cookies[0].Expires) < 23*time.Hour {
		t.Errorf("expected Expires ~24h out, got %v", cookies[0].Expires)
	}
}

func TestCSRF_ExplicitMaxAgePreserved(t *testing.T) {
	cfg := testConfig()
	cfg.CSRF.CookieMaxAge = time.Hour
	rec := httptest.NewRecorder()
	setCSRFCookie(rec, "dummytoken", cfg)
	if got := rec.Result().Cookies()[0].MaxAge; got != 3600 {
		t.Errorf("expected MaxAge 3600, got %d", got)
	}
}

func TestCSRF_CookieFlags(t *testing.T) {
	cfg := testConfig()
	rec := httptest.NewRecorder()

	setCSRFCookie(rec, "dummytoken", cfg)

	res := rec.Result()
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]

	if c.HttpOnly {
		t.Errorf("expected HttpOnly to be false for CSRF cookie, got true")
	}
	if !c.Secure {
		t.Errorf("expected Secure to be true, got false")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("expected SameSite=Strict (%v), got %v", http.SameSiteStrictMode, c.SameSite)
	}
	if c.Path != "/" {
		t.Errorf("expected Path='/', got %q", c.Path)
	}
}

func TestCSRF_ClearCookiePath(t *testing.T) {
	cfg := testConfig()

	issueRec := httptest.NewRecorder()
	setCSRFCookie(issueRec, "dummytoken", cfg)
	issued := issueRec.Result().Cookies()
	if len(issued) != 1 {
		t.Fatalf("expected 1 issued cookie, got %d", len(issued))
	}

	rec := httptest.NewRecorder()
	ClearCookie(rec, cfg)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 clear cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != cfg.CSRF.CookieName {
		t.Errorf("clear cookie Name = %q; want %q", c.Name, cfg.CSRF.CookieName)
	}
	if c.Path != "/" || c.Path != issued[0].Path {
		t.Errorf("clear cookie Path = %q; want %q (issuer path)", c.Path, issued[0].Path)
	}
	if c.Value != "" {
		t.Errorf("clear cookie Value = %q; want empty", c.Value)
	}
	if c.MaxAge >= 0 {
		t.Errorf("clear cookie MaxAge = %d; want negative", c.MaxAge)
	}

	t.Run("nil cfg still emits root path", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ClearCookie(rec, nil)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 clear cookie, got %d", len(cookies))
		}
		if cookies[0].Path != "/" {
			t.Errorf("nil cfg clear Path = %q; want /", cookies[0].Path)
		}
	})
}

func TestCSRF_TimingAttack(t *testing.T) {
	if !secureCompare("abc", "abc") {
		t.Errorf("expected secureCompare('abc', 'abc') == true")
	}
	if secureCompare("abc", "abd") {
		t.Errorf("expected secureCompare('abc', 'abd') == false")
	}
	if secureCompare("ab", "abc") {
		t.Errorf("expected secureCompare('ab', 'abc') == false")
	}
	if secureCompare("", "a") {
		t.Errorf("expected secureCompare('', 'a') == false")
	}
	if !secureCompare("", "") {
		t.Errorf("expected secureCompare('', '') == true")
	}
}

func TestCSRF_AllStatefulMethods(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	methods := []string{http.MethodPut, http.MethodPatch, http.MethodDelete}

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/resource", nil)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("method %s: expected status 403, got %d", method, rec.Code)
			}
		})
	}
}

func TestCSRF_InvalidHexCookie(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	cases := []struct {
		name        string
		cookieVal   string
		headerVal   string
		expectedErr string
	}{
		{
			name:      "short cookie",
			cookieVal: "1",
			headerVal: "1",
		},
		{
			name:      "non-hex 64 chars",
			cookieVal: "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
			headerVal: "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/resource", nil)
			req.AddCookie(&http.Cookie{
				Name:  cfg.CSRF.CookieName,
				Value: tc.cookieVal,
			})
			req.Header.Set(cfg.CSRF.HeaderName, tc.headerVal)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected status 403, got %d", rec.Code)
			}
		})
	}
}

func TestCSRF_SafeMethod_InvalidCookieRegenerated(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.AddCookie(&http.Cookie{
		Name:  cfg.CSRF.CookieName,
		Value: "invalid-cookie-value",
	})
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	cookies := rec.Result().Cookies()
	var csrfCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == cfg.CSRF.CookieName {
			csrfCookie = c
			break
		}
	}

	if csrfCookie == nil {
		t.Fatalf("expected invalid cookie to be replaced with new CSRF cookie")
	}
	if len(csrfCookie.Value) != 64 {
		t.Fatalf("expected 64-char hex token, got %d chars", len(csrfCookie.Value))
	}
}

func TestCSRF_EmptyBearerToken_DoesNotBypass(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	cases := []string{
		"Bearer ",
		"Bearer    ",
		"bearer ",
		"Bearer",
	}

	for _, authHeader := range cases {
		t.Run(authHeader, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/resource", nil)
			req.Header.Set("Authorization", authHeader)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected status 403 for header %q, got %d", authHeader, rec.Code)
			}
		})
	}
}

func TestCSRF_NilConfigFallback(t *testing.T) {
	// Middleware with nil cfg
	mw := Middleware(nil)(dummyHandler())
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from nil cfg middleware, got %d", rec.Code)
	}

	// SetCookie with nil cfg
	rec2 := httptest.NewRecorder()
	SetCookie(rec2, "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff", nil)
	if len(rec2.Result().Cookies()) == 0 {
		t.Fatal("expected cookie to be set with nil cfg")
	}

	// IssueCookie with nil cfg
	rec3 := httptest.NewRecorder()
	token, err := IssueCookie(rec3, nil)
	if err != nil || len(token) != 64 {
		t.Fatalf("IssueCookie failed with nil cfg: token=%q err=%v", token, err)
	}
}

func TestCSRF_InvalidHeaderToken(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	validCookieToken := "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"

	invalidHeaders := []struct {
		name        string
		headerToken string
	}{
		{name: "short header token", headerToken: "abcdef"},
		{name: "non-hex chars in 64 char token", headerToken: strings.Repeat("z", 64)},
		{name: "65 char token", headerToken: strings.Repeat("a", 65)},
	}

	for _, tc := range invalidHeaders {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/resource", nil)
			req.AddCookie(&http.Cookie{
				Name:  cfg.CSRF.CookieName,
				Value: validCookieToken,
			})
			req.Header.Set(cfg.CSRF.HeaderName, tc.headerToken)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected status 403 Forbidden for invalid header token, got %d", rec.Code)
			}
		})
	}
}

func TestCSRF_BearerAuthAmbiguousTransportRejected(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	newReq := func(method string) *http.Request {
		req := httptest.NewRequest(method, "/resource", nil)
		req.Header.Set("Authorization", "Bearer [REDACTED]")
		req.Header.Set("X-Auth-Type", "bearer")
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: "0123456789abcdef0123456789abcdef"})
		return req
	}

	t.Run("unsafe rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, newReq(http.MethodPost))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 ambiguous transport, got %d", rec.Code)
		}
	})

	t.Run("unsafe without session cookie exempt", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("Authorization", "Bearer [REDACTED]")
		req.Header.Set("X-Auth-Type", "bearer")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 cookie-free bearer, got %d", rec.Code)
		}
	})

	t.Run("safe with combo skipped", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, newReq(http.MethodGet))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 safe method, got %d", rec.Code)
		}
	})
}

func TestCSRF_XAuthTypeCaseMismatchNotExempt(t *testing.T) {
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())

	t.Run("capitalized bearer requires pair", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("X-Auth-Type", "Bearer")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-canonical declaration, got %d", rec.Code)
		}
	})

	t.Run("exact bearer requires pair", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("X-Auth-Type", "bearer")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for declaration-only bearer, got %d", rec.Code)
		}
	})
}

func TestPreAuthMiddleware_BearerHeaderNotExempt(t *testing.T) {
	cfg := testConfig()
	mw := PreAuthMiddleware(cfg)(dummyHandler())

	t.Run("authorization bearer requires pair", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("Authorization", "Bearer [REDACTED]")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("pre-auth must not honor Authorization exemption, got %d", rec.Code)
		}
	})

	t.Run("header declaration requires pair", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("X-Auth-Type", "bearer")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 declaration-only on pre-auth, got %d", rec.Code)
		}
	})

	t.Run("ambiguous declaration still rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/resource", nil)
		req.Header.Set("Authorization", "Bearer [REDACTED]")
		req.Header.Set("X-Auth-Type", "bearer")
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: "0123456789abcdef0123456789abcdef"})
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 ambiguous transport, got %d", rec.Code)
		}
	})
}

func TestCSRF_EntropyFailure(t *testing.T) {
	origRand := randReader
	defer func() { randReader = origRand }()

	randReader = iotest.ErrReader(io.ErrUnexpectedEOF)

	// generateCSRFToken failure via GenerateToken
	_, err := GenerateToken()
	if err == nil {
		t.Fatal("expected error on CSPRNG read failure in GenerateToken, got nil")
	}

	// Failed IssueCookie must not emit a CSRF Set-Cookie.
	issueCfg := testConfig()
	issueRec := httptest.NewRecorder()
	if _, err := IssueCookie(issueRec, issueCfg); err == nil {
		t.Fatal("expected error on CSPRNG read failure in IssueCookie, got nil")
	}
	for _, c := range issueRec.Result().Cookies() {
		if c.Name == issueCfg.CSRF.CookieName {
			t.Fatalf("expected no CSRF cookie on IssueCookie failure, got %q", c.Name)
		}
	}

	// Middleware safe method failure on token generation
	cfg := testConfig()
	mw := Middleware(cfg)(dummyHandler())
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500 when token generation fails, got %d", rec.Code)
	}
}

func TestCSRF_TransportDecisionTable(t *testing.T) {
	cfg := testConfig()
	validSession := "0123456789abcdef0123456789abcdef"

	tests := []struct {
		name          string
		preAuth       bool
		method        string
		target        string
		authHeader    string
		authType      string
		sessionCookie string
		wantStatus    int
	}{
		// Safe methods always pass
		{name: "standard GET cookie-only", method: http.MethodGet, target: "/res", sessionCookie: validSession, wantStatus: http.StatusOK},
		{name: "standard GET header-only", method: http.MethodGet, target: "/res", authHeader: "Bearer tok", wantStatus: http.StatusOK},
		{name: "standard GET both", method: http.MethodGet, target: "/res", authHeader: "Bearer tok", authType: "bearer", sessionCookie: validSession, wantStatus: http.StatusOK},
		{name: "pre-auth GET both", preAuth: true, method: http.MethodGet, target: "/login", authHeader: "Bearer tok", authType: "bearer", sessionCookie: validSession, wantStatus: http.StatusOK},

		// Unsafe methods on standard Middleware
		{name: "standard POST cookie-only without CSRF", method: http.MethodPost, target: "/res", sessionCookie: validSession, wantStatus: http.StatusForbidden},
		{name: "standard POST Authorization bearer-only", method: http.MethodPost, target: "/res", authHeader: "Bearer tok", wantStatus: http.StatusOK},
		{name: "standard POST X-Auth-Type bearer-only", method: http.MethodPost, target: "/res", authType: "bearer", wantStatus: http.StatusForbidden},
		{name: "standard POST X-Auth-Type bearer + cookie", method: http.MethodPost, target: "/res", authType: "bearer", sessionCookie: validSession, wantStatus: http.StatusForbidden},
		{name: "standard POST Authorization + X-Auth-Type + cookie", method: http.MethodPost, target: "/res", authHeader: "Bearer tok", authType: "bearer", sessionCookie: validSession, wantStatus: http.StatusForbidden},
		{name: "standard POST query type=bearer never exempts", method: http.MethodPost, target: "/res?type=bearer", wantStatus: http.StatusForbidden},

		// Unsafe methods on PreAuthMiddleware
		{name: "pre-auth POST cookie-only without CSRF", preAuth: true, method: http.MethodPost, target: "/login", sessionCookie: validSession, wantStatus: http.StatusForbidden},
		{name: "pre-auth POST Authorization bearer not exempt", preAuth: true, method: http.MethodPost, target: "/login", authHeader: "Bearer tok", wantStatus: http.StatusForbidden},
		{name: "pre-auth POST X-Auth-Type bearer-only", preAuth: true, method: http.MethodPost, target: "/login", authType: "bearer", wantStatus: http.StatusForbidden},
		{name: "pre-auth POST X-Auth-Type bearer + cookie", preAuth: true, method: http.MethodPost, target: "/login", authType: "bearer", sessionCookie: validSession, wantStatus: http.StatusForbidden},
		{name: "pre-auth POST query type=bearer never exempts", preAuth: true, method: http.MethodPost, target: "/login?type=bearer", wantStatus: http.StatusForbidden},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mw := Middleware(cfg)(dummyHandler())
			if tc.preAuth {
				mw = PreAuthMiddleware(cfg)(dummyHandler())
			}

			req := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			if tc.authType != "" {
				req.Header.Set("X-Auth-Type", tc.authType)
			}
			if tc.sessionCookie != "" {
				req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: tc.sessionCookie})
			}

			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d", rec.Code, tc.wantStatus)
			}
		})
	}
}

const originTestToken = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"

func originRequest(t *testing.T, cfg *config.Config, tc struct {
	method, host, origin, referer string
	origins, referers             []string
	hasOrigin, hasReferer, pair   bool
	authHeader, authType          string
	sessionCookie                 bool
	preAuth                       bool
}) *httptest.ResponseRecorder {
	t.Helper()
	mw := Middleware(cfg)(dummyHandler())
	if tc.preAuth {
		mw = PreAuthMiddleware(cfg)(dummyHandler())
	}
	req := httptest.NewRequest(tc.method, "/resource", nil)
	if tc.host != "" {
		req.Host = tc.host
	}
	for _, o := range tc.origins {
		req.Header.Add("Origin", o)
	}
	if len(tc.origins) == 0 && tc.hasOrigin {
		req.Header.Set("Origin", tc.origin)
	}
	for _, r := range tc.referers {
		req.Header.Add("Referer", r)
	}
	if len(tc.referers) == 0 && tc.hasReferer {
		req.Header.Set("Referer", tc.referer)
	}
	if tc.authHeader != "" {
		req.Header.Set("Authorization", tc.authHeader)
	}
	if tc.authType != "" {
		req.Header.Set("X-Auth-Type", tc.authType)
	}
	if tc.sessionCookie {
		req.AddCookie(&http.Cookie{Name: cfg.Session.CookieName, Value: "0123456789abcdef0123456789abcdef"})
	}
	if tc.pair {
		req.AddCookie(&http.Cookie{Name: cfg.CSRF.CookieName, Value: originTestToken})
		req.Header.Set(cfg.CSRF.HeaderName, originTestToken)
	}
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	return rec
}

func TestOriginInAllowlist(t *testing.T) {
	tests := []struct {
		name    string
		origin  string
		allowed []string
		want    bool
	}{
		{"explicit", "https://app.example.com", []string{"https://app.example.com"}, true},
		{"trailing slash entry", "https://app.example.com", []string{"https://app.example.com/"}, true},
		{"trailing slash origin", "https://app.example.com/", []string{"https://app.example.com"}, true},
		{"case fold", "https://APP.example.com", []string{"https://app.example.com"}, true},
		{"wildcard only", "https://app.example.com", []string{"*"}, false},
		{"wildcard plus explicit", "https://app.example.com", []string{"*", "https://app.example.com"}, true},
		{"null", "null", []string{"null", "https://app.example.com"}, false},
		{"null trailing slash", "null/", []string{"null"}, false},
		{"case-folded null trailing slash", "NULL/", []string{"null"}, false},
		{"case-folded null", "Null", []string{"null"}, false},
		{"non-ascii", "https://APP.EXAMPL\u212A.COM", []string{"https://app.example.com"}, false},
		{"suffix attack", "https://app.example.com.evil.com", []string{"https://app.example.com"}, false},
		{"empty", "", []string{"https://app.example.com"}, false},
		{"no match", "https://evil.example", []string{"https://app.example.com"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := OriginInAllowlist(tc.origin, tc.allowed); got != tc.want {
				t.Fatalf("OriginInAllowlist(%q,%v)=%v want %v", tc.origin, tc.allowed, got, tc.want)
			}
		})
	}
}

func TestMiddleware_OriginValidation(t *testing.T) {
	type reqSpec struct {
		method, host, origin, referer string
		origins, referers             []string
		hasOrigin, hasReferer, pair   bool
		authHeader, authType          string
		sessionCookie                 bool
		preAuth                       bool
	}
	tests := []struct {
		name    string
		allowed []string
		spec    reqSpec
		want    int
		wantErr string
	}{
		{name: "allowlisted valid pair", allowed: []string{"https://app.example.com"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "same-host empty allowlist", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "same-host case fold", spec: reqSpec{method: http.MethodPost, host: "APP.example.com", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "https default port origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com:443", hasOrigin: true, pair: true}, want: 200},
		{name: "http default port origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "http://app.example.com:80", hasOrigin: true, pair: true}, want: 200},
		{name: "https default port host", spec: reqSpec{method: http.MethodPost, host: "app.example.com:443", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "http default port host", spec: reqSpec{method: http.MethodPost, host: "app.example.com:80", origin: "http://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 default port", spec: reqSpec{method: http.MethodPost, host: "[::1]", origin: "https://[::1]:443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 non-default port same-host", spec: reqSpec{method: http.MethodPost, host: "[::1]:8443", origin: "https://[::1]:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 non-default port mismatch no port host", spec: reqSpec{method: http.MethodPost, host: "[::1]", origin: "https://[::1]:8443", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 non-default port mismatch origin no port", spec: reqSpec{method: http.MethodPost, host: "[::1]:8443", origin: "https://[::1]", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 hostport vs bare ipv6 final group collision", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]:8443", origin: "https://[2001:db8::1:8443]", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 bare host vs origin hostport collision", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1:8443]", origin: "https://[2001:db8::1]:8443", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 loopback hostport vs bare final group collision", spec: reqSpec{method: http.MethodPost, host: "[::1]:8443", origin: "https://[::1:8443]", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 default port hostport vs bare final group collision", spec: reqSpec{method: http.MethodPost, host: "[::1]:443", origin: "https://[::1:443]", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 genuine non-default port same-host", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]:8443", origin: "https://[2001:db8::1]:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 default port cleared origin side", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]", origin: "https://[2001:db8::1]:443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 default port cleared host side", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]:443", origin: "https://[2001:db8::1]", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 hex case fold same-host", spec: reqSpec{method: http.MethodPost, host: "[2001:DB8::1]:8443", origin: "https://[2001:db8::1]:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 referer hostport vs bare collision", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]:8443", referer: "https://[2001:db8::1:8443]/page", hasReferer: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv6 referer genuine same-host", spec: reqSpec{method: http.MethodPost, host: "[2001:db8::1]:8443", referer: "https://[2001:db8::1]:8443/page", hasReferer: true, pair: true}, want: 200},
		{name: "ipv4 non-default port same-host", spec: reqSpec{method: http.MethodPost, host: "192.0.2.10:8443", origin: "https://192.0.2.10:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv4 non-default port mismatch", spec: reqSpec{method: http.MethodPost, host: "192.0.2.10", origin: "https://192.0.2.10:8443", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "ipv4 default port same-host", spec: reqSpec{method: http.MethodPost, host: "192.0.2.10", origin: "https://192.0.2.10:443", hasOrigin: true, pair: true}, want: 200},
		{name: "ipv6 allowlisted different bare address rejected", allowed: []string{"https://[2001:db8::1]:8443"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", origin: "https://[2001:db8::1:8443]", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "referer fallback same-host path stripped", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referer: "https://app.example.com/some/path?x=1#frag", hasReferer: true, pair: true}, want: 200},
		{name: "referer allowlisted", allowed: []string{"https://app.example.com"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", referer: "https://app.example.com/page", hasReferer: true, pair: true}, want: 200},
		{name: "evil origin valid pair rejected pre-pair", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "wildcard only rejects", allowed: []string{"*"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "mixed wildcard explicit governs pass", allowed: []string{"*", "https://app.example.com"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", origin: "https://app.example.com", hasOrigin: true, pair: true}, want: 200},
		{name: "referer evil rejected", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referer: "https://evil.example/page", hasReferer: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "origin precedence evil over trusted referer", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, referer: "https://app.example.com/", hasReferer: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "null origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "null", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "upper-case NULL origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "NULL", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "mixed-case Null origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "Null", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "multiple origins trusted then evil", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origins: []string{"https://app.example.com", "https://evil.example"}, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "multiple origins evil then trusted", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origins: []string{"https://evil.example", "https://app.example.com"}, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "multiple referers trusted then evil", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referers: []string{"https://app.example.com/page", "https://evil.example/page"}, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "multiple referers evil then trusted", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referers: []string{"https://evil.example/page", "https://app.example.com/page"}, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "non-ascii origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://APP.EXAMPL\u212A.COM", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "unparseable origin", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "://example.com", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "non-http scheme", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "ftp://app.example.com", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "empty host", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https:///path", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "origin with path", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com/path", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "origin with userinfo", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://user@app.example.com", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "origin with query", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com?x=1", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "origin with fragment", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com#frag", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "referer with userinfo", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referer: "https://user@app.example.com/page", hasReferer: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "suffix attack", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com.evil.com", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "port mismatch", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://app.example.com:8443", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "exact non-default port allowlisted", allowed: []string{"https://app.example.com:8443"}, spec: reqSpec{method: http.MethodPost, host: "api.example.com", origin: "https://app.example.com:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "exact non-default port same-host", spec: reqSpec{method: http.MethodPost, host: "app.example.com:8443", origin: "https://app.example.com:8443", hasOrigin: true, pair: true}, want: 200},
		{name: "whitespace-only origin invalid", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "   ", hasOrigin: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "whitespace-only referer invalid", spec: reqSpec{method: http.MethodPost, host: "app.example.com", referer: "  ", hasReferer: true, pair: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "absent both valid pair proceeds", spec: reqSpec{method: http.MethodPost, host: "app.example.com", pair: true}, want: 200},
		{name: "absent both missing pair reaches pair check", spec: reqSpec{method: http.MethodPost, host: "app.example.com"}, want: 403, wantErr: string(autherr.CodeCSRFTokenMissing)},
		{name: "safe GET evil origin ignored", spec: reqSpec{method: http.MethodGet, host: "app.example.com", origin: "https://evil.example", hasOrigin: true}, want: 200},
		{name: "bearer Authorization evil origin exempt", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, authHeader: "Bearer tok"}, want: 200},
		{name: "x-auth-type bearer no session evil origin rejected", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, authType: "bearer"}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "x-auth-type bearer with session evil origin rejected ambiguous first", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, authType: "bearer", sessionCookie: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "pre-auth valid pair evil origin rejected", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, pair: true, preAuth: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
		{name: "pre-auth bearer header still rejected at origin or pair", spec: reqSpec{method: http.MethodPost, host: "app.example.com", origin: "https://evil.example", hasOrigin: true, authHeader: "Bearer tok", preAuth: true}, want: 403, wantErr: string(autherr.CodeCSRFTokenInvalid)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.AllowedOrigins = tc.allowed
			rec := originRequest(t, cfg, tc.spec)
			if rec.Code != tc.want {
				t.Fatalf("status %d want %d body %s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.wantErr != "" && !strings.Contains(rec.Body.String(), tc.wantErr) {
				t.Fatalf("body %s want code %s", rec.Body.String(), tc.wantErr)
			}
			if tc.spec.method == http.MethodGet && tc.want == 200 {
				found := false
				for _, c := range rec.Result().Cookies() {
					if c.Name == cfg.CSRF.CookieName && len(c.Value) == 64 {
						found = true
					}
				}
				if !found {
					t.Fatal("safe GET must still issue CSRF cookie")
				}
			}
		})
	}
}
