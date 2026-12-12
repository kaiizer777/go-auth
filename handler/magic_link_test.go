package handler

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

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/magiclink"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

type stubMagicLinkService struct {
	requestFn func(ctx context.Context, emailAddr, ip, userAgent string) error
	verifyFn  func(ctx context.Context, rawToken string, sessionType db.SessionType, ip, userAgent string) (*magiclink.VerifyResult, error)
}

func (s *stubMagicLinkService) Request(ctx context.Context, emailAddr, ip, userAgent string) error {
	if s.requestFn != nil {
		return s.requestFn(ctx, emailAddr, ip, userAgent)
	}
	return nil
}

func (s *stubMagicLinkService) Verify(ctx context.Context, rawToken string, sessionType db.SessionType, ip, userAgent string) (*magiclink.VerifyResult, error) {
	if s.verifyFn != nil {
		return s.verifyFn(ctx, rawToken, sessionType, ip, userAgent)
	}
	return nil, autherr.New(autherr.CodeInvalidToken, "invalid token", nil)
}

func TestMagicLinkHandler_Initiate(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.MagicLink.Enabled = true

	var calledEmail string
	svc := &stubMagicLinkService{
		requestFn: func(_ context.Context, emailAddr, _, _ string) error {
			calledEmail = emailAddr
			return nil
		},
	}

	emailLimiter := ratelimit.NewLimiter(time.Minute, 1)
	defer emailLimiter.Close()

	h := New(cfg, nil,
		WithMagicLinkService(svc),
		WithMagicLinkLimiters(emailLimiter, nil),
	)

	// 1. Missing CSRF token is rejected.
	req := httptest.NewRequest(http.MethodPost, "/auth/magic-link", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}

	// Acquire CSRF token.
	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/csrf, got %d", csrfRec.Code)
	}
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(csrfRec.Body).Decode(&csrfBody); err != nil {
		t.Fatalf("decode csrf response: %v", err)
	}
	csrfCookies := csrfRec.Result().Cookies()

	sendWithCSRF := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(cfg.CSRFHeaderName, csrfBody.CSRFToken)
		for _, c := range csrfCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 2. Malformed JSON.
	if w := sendWithCSRF(http.MethodPost, "/auth/magic-link", `{bad`); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %d", w.Code)
	}

	// 3. Empty email.
	if w := sendWithCSRF(http.MethodPost, "/auth/magic-link", `{"email":"  "}`); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty email, got %d", w.Code)
	}

	// 4. Valid request succeeds and normalizes email.
	w := sendWithCSRF(http.MethodPost, "/auth/magic-link", `{"email":"  User@Example.com "}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid initiate, got %d: %s", w.Code, w.Body.String())
	}
	if calledEmail != "user@example.com" {
		t.Fatalf("expected normalized email user@example.com, got %q", calledEmail)
	}

	// 5. Second request hits rate limit (alias route).
	w = sendWithCSRF(http.MethodPost, "/api/auth/magic-link", `{"email":"user@example.com"}`)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on rate limit, got %d", w.Code)
	}
}

func TestMagicLinkHandler_LandingAndVerify(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://example.com"
	cfg.MagicLink.Enabled = true
	cfg.TOTP.ChallengeTokenTTL = 5 * time.Minute

	userID := uuid.New()
	svc := &stubMagicLinkService{
		verifyFn: func(_ context.Context, rawToken string, _ db.SessionType, _, _ string) (*magiclink.VerifyResult, error) {
			switch rawToken {
			case "valid-token":
				return &magiclink.VerifyResult{
					User: &db.UserView{ID: userID, Email: "user@example.com"},
					Session: &session.Session{
						ID:     uuid.New(),
						UserID: userID,
					},
					RawSessionToken: "raw-session-token",
				}, nil
			case "totp-token":
				return &magiclink.VerifyResult{
					RequiresTOTP:   true,
					ChallengeToken: "totp-challenge-123",
				}, nil
			default:
				return nil, autherr.New(autherr.CodeInvalidToken, "invalid token", nil)
			}
		},
	}

	h := New(cfg, nil, WithMagicLinkService(svc))

	// 1. GET /auth/magic-link/verify serves static shell with Cache-Control: no-store.
	getReq := httptest.NewRequest(http.MethodGet, "/auth/magic-link/verify", nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /auth/magic-link/verify, got %d", getRec.Code)
	}
	if cc := getRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	if !strings.Contains(getRec.Body.String(), `data-flow="magic-link"`) {
		t.Fatalf("expected magic-link data-flow in HTML shell")
	}

	// Acquire CSRF token.
	csrfReq := httptest.NewRequest(http.MethodGet, "/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(csrfRec.Body).Decode(&csrfBody)
	csrfCookies := csrfRec.Result().Cookies()

	postVerify := func(path string, payload map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(cfg.CSRFHeaderName, csrfBody.CSRFToken)
		for _, c := range csrfCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 2. Empty token -> 400.
	w := postVerify("/auth/magic-link/verify", map[string]string{"token": ""})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty token, got %d", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store on verify, got %q", cc)
	}

	// 3. Valid token -> 200 + session cookie.
	w = postVerify("/auth/magic-link/verify", map[string]string{"token": "valid-token"})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid token, got %d: %s", w.Code, w.Body.String())
	}
	var foundSessionCookie bool
	for _, c := range w.Result().Cookies() {
		if c.Name == cfg.SessionCookieName && c.Value == "raw-session-token" {
			foundSessionCookie = true
		}
	}
	if !foundSessionCookie {
		t.Fatalf("expected session cookie %q to be set", cfg.SessionCookieName)
	}

	// 4. TOTP challenge -> 200 with two_factor_required.
	w = postVerify("/api/auth/magic-link/verify", map[string]string{"token": "totp-token"})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for totp token, got %d: %s", w.Code, w.Body.String())
	}
	var totpResp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&totpResp); err != nil {
		t.Fatalf("decode totp response: %v", err)
	}
	if totpResp["two_factor_required"] != true || totpResp["challenge_token"] != "totp-challenge-123" {
		t.Fatalf("unexpected totp response: %#v", totpResp)
	}
}

type denyMagicLinkLimiter struct{}

func (denyMagicLinkLimiter) Allow(string) bool               { return false }
func (denyMagicLinkLimiter) Reset(string)                    {}
func (denyMagicLinkLimiter) RetryAfter(string) time.Duration { return time.Minute }

func TestMagicLinkHandler_VerifyRateLimited(t *testing.T) {
	t.Parallel()

	mlHandler := NewMagicLinkHandler(
		&stubMagicLinkService{},
		WithMagicLinkHandlerLimiters(nil, denyMagicLinkLimiter{}),
	)
	body, _ := json.Marshal(map[string]string{"token": "valid-token"})
	req := httptest.NewRequest(http.MethodPost, "/auth/magic-link/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mlHandler.Verify(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when ipLimiter denies, got %d: %s", rec.Code, rec.Body.String())
	}
}
