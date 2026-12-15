package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/totp"
)

type mockTotpService struct {
	confirmFn    func(ctx context.Context, userID uuid.UUID, code string) ([]string, error)
	disableFn    func(ctx context.Context, userID uuid.UUID, password, code string) error
	enrollFn     func(ctx context.Context, userID uuid.UUID) (*totp.EnrollmentResponse, error)
	statusFn     func(ctx context.Context, userID uuid.UUID) (bool, error)
	retryAfterFn func(userID uuid.UUID) time.Duration
}

func (m *mockTotpService) RetryAfter(userID uuid.UUID) time.Duration {
	if m.retryAfterFn != nil {
		return m.retryAfterFn(userID)
	}
	return 0
}

var _ totp.Service = (*mockTotpService)(nil)

func (m *mockTotpService) Enroll(ctx context.Context, userID uuid.UUID) (*totp.EnrollmentResponse, error) {
	if m.enrollFn != nil {
		return m.enrollFn(ctx, userID)
	}
	return &totp.EnrollmentResponse{Secret: "JBSWY3DPEHPK3PXP"}, nil
}

func (m *mockTotpService) ConfirmEnrollment(ctx context.Context, userID uuid.UUID, code string) ([]string, error) {
	if m.confirmFn != nil {
		return m.confirmFn(ctx, userID, code)
	}
	return []string{"CODE1", "CODE2"}, nil
}

func (m *mockTotpService) CreateChallengeToken(context.Context, uuid.UUID) (string, error) {
	return "", nil
}

func (m *mockTotpService) ValidateChallengeToken(context.Context, string) (*db.TwoFactorToken, error) {
	return nil, nil
}

func (m *mockTotpService) RecordTokenAttempt(context.Context, string) (int, error) {
	return 0, nil
}

func (m *mockTotpService) VerifyCode(context.Context, uuid.UUID, string, string) error {
	return nil
}

func (m *mockTotpService) VerifyBackupCode(context.Context, uuid.UUID, string, string) error {
	return nil
}

func (m *mockTotpService) ConsumeChallengeToken(context.Context, string) (*db.UserView, error) {
	return nil, nil
}

func (m *mockTotpService) DisableTOTP(ctx context.Context, userID uuid.UUID, password, code string) error {
	if m.disableFn != nil {
		return m.disableFn(ctx, userID, password, code)
	}
	return nil
}

func (m *mockTotpService) Status(ctx context.Context, userID uuid.UUID) (bool, error) {
	if m.statusFn != nil {
		return m.statusFn(ctx, userID)
	}
	return false, nil
}

func TestHandleTotpConfirm_RateLimiting(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	mockSvc := &mockTotpService{
		confirmFn: func(ctx context.Context, uID uuid.UUID, code string) ([]string, error) {
			if code == "123456" {
				return []string{"BACKUP1"}, nil
			}
			return nil, autherr.ErrTOTPCodeInvalid
		},
	}

	h := &Handler{
		totpSvc:     mockSvc,
		totpLimiter: limiter,
	}

	callConfirm := func(ip, code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"code": code})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/confirm", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if ip != "" {
			req.RemoteAddr = ip + ":12345"
		}
		ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
		req = req.WithContext(ctx)

		rec := httptest.NewRecorder()
		h.HandleTOTPConfirm(rec, req)
		return rec
	}

	// Attempt 1: invalid code -> 400 Bad Request
	rec1 := callConfirm("192.168.1.1", "000000")
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 on attempt 1, got %d", rec1.Code)
	}

	// Attempt 2: invalid code -> 400 Bad Request
	rec2 := callConfirm("192.168.1.1", "000001")
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 on attempt 2, got %d", rec2.Code)
	}

	// Attempt 3: Rate limit exceeded -> 429 Too Many Requests
	rec3 := callConfirm("192.168.1.1", "000002")
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected status 429 on attempt 3, got %d", rec3.Code)
	}
}

func TestHandleTotpConfirm_RateLimitResetOnSuccess(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	mockSvc := &mockTotpService{
		confirmFn: func(ctx context.Context, uID uuid.UUID, code string) ([]string, error) {
			if code == "654321" {
				return []string{"BACKUP1"}, nil
			}
			return nil, autherr.ErrTOTPCodeInvalid
		},
	}

	h := &Handler{
		totpSvc:     mockSvc,
		totpLimiter: limiter,
	}

	callConfirm := func(ip, code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"code": code})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/confirm", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip + ":12345"
		ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
		req = req.WithContext(ctx)

		rec := httptest.NewRecorder()
		h.HandleTOTPConfirm(rec, req)
		return rec
	}

	// 1 failure
	rec1 := callConfirm("192.168.1.2", "000000")
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failure, got %d", rec1.Code)
	}

	// Successful confirm resets rate limits
	rec2 := callConfirm("192.168.1.2", "654321")
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on success, got %d", rec2.Code)
	}

	// Following failure can succeed again without hitting 429 immediately because limits were reset
	rec3 := callConfirm("192.168.1.2", "000000")
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 after reset, got %d", rec3.Code)
	}
}

func TestHandleTotpDisable_RateLimiting_IP(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	mockSvc := &mockTotpService{
		disableFn: func(ctx context.Context, uID uuid.UUID, password, code string) error {
			return autherr.ErrInvalidCredentials
		},
	}

	h := &Handler{
		totpSvc:     mockSvc,
		totpLimiter: limiter,
	}

	callDisable := func(ip string, uID uuid.UUID, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": password})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/disable", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if ip != "" {
			req.RemoteAddr = ip + ":12345"
		}
		ctx := context.WithValue(req.Context(), contextKeyUserID, uID)
		req = req.WithContext(ctx)

		rec := httptest.NewRecorder()
		h.HandleTOTPDisable(rec, req)
		return rec
	}

	// 1. IP rate limiting test: same IP, 2 attempts allowed, 3rd blocked
	rec1 := callDisable("192.168.10.1", userID, "wrong1")
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on attempt 1, got %d", rec1.Code)
	}
	rec2 := callDisable("192.168.10.1", userID, "wrong2")
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on attempt 2, got %d", rec2.Code)
	}
	rec3 := callDisable("192.168.10.1", userID, "wrong3")
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on IP rate limit exceed, got %d", rec3.Code)
	}
}

func TestHandleTotpDisable_RateLimiting_UserRetryAfter(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	var retryAfterUserID uuid.UUID
	mockSvc := &mockTotpService{
		disableFn: func(ctx context.Context, uID uuid.UUID, password, code string) error {
			return autherr.ErrTOTPRateLimitExceeded
		},
		retryAfterFn: func(uID uuid.UUID) time.Duration {
			retryAfterUserID = uID
			return 42 * time.Second
		},
	}

	h := &Handler{
		totpSvc:     mockSvc,
		totpLimiter: limiter,
	}

	for _, ip := range []string{"192.168.11.1", "192.168.11.2"} {
		body, _ := json.Marshal(map[string]string{"password": "any-password"})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/disable", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip + ":12345"
		ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
		req = req.WithContext(ctx)

		rec := httptest.NewRecorder()
		h.HandleTOTPDisable(rec, req)

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d: %s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Retry-After"); got != "42" {
			t.Fatalf("expected Retry-After 42, got %q", got)
		}
		if !strings.Contains(rec.Body.String(), "TOTP_RATE_LIMIT_EXCEEDED") {
			t.Fatalf("expected TOTP_RATE_LIMIT_EXCEEDED body, got %s", rec.Body.String())
		}
	}
	if retryAfterUserID != userID {
		t.Fatalf("RetryAfter called with %v, want %v", retryAfterUserID, userID)
	}
}

func TestHandleTotpDisable_RateLimitResetOnSuccess(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	limiter := ratelimit.NewLimiter(time.Minute, 2)
	mockSvc := &mockTotpService{
		disableFn: func(ctx context.Context, uID uuid.UUID, password, code string) error {
			if password == "correct-pass" {
				return nil
			}
			return autherr.ErrInvalidCredentials
		},
	}

	h := &Handler{
		totpSvc:     mockSvc,
		totpLimiter: limiter,
	}

	callDisable := func(ip, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": password})
		req := httptest.NewRequest(http.MethodPost, "/auth/totp/disable", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip + ":12345"
		ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
		req = req.WithContext(ctx)

		rec := httptest.NewRecorder()
		h.HandleTOTPDisable(rec, req)
		return rec
	}

	// 1 failure
	rec1 := callDisable("192.168.20.1", "bad-pass")
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on failure, got %d", rec1.Code)
	}

	// Success resets limiters
	rec2 := callDisable("192.168.20.1", "correct-pass")
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on success, got %d", rec2.Code)
	}

	// Next failure does not hit 429 because counter was reset
	rec3 := callDisable("192.168.20.1", "bad-pass")
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after reset, got %d", rec3.Code)
	}
}

func TestHandleTotpDisable_PreservesPasswordWhitespace(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	var capturedPassword string
	mockSvc := &mockTotpService{
		disableFn: func(ctx context.Context, uID uuid.UUID, password, code string) error {
			capturedPassword = password
			return nil
		},
	}

	h := &Handler{
		totpSvc: mockSvc,
	}

	inputPass := "  secret password with spaces  "
	body, _ := json.Marshal(map[string]string{"password": inputPass})
	req := httptest.NewRequest(http.MethodPost, "/auth/totp/disable", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := context.WithValue(req.Context(), contextKeyUserID, userID)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.HandleTOTPDisable(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if capturedPassword != inputPass {
		t.Fatalf("expected exact password %q, got %q", inputPass, capturedPassword)
	}
}

func TestHandleTotp_CacheControlHeaders(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	mockSvc := &mockTotpService{
		enrollFn: func(ctx context.Context, uID uuid.UUID) (*totp.EnrollmentResponse, error) {
			return &totp.EnrollmentResponse{Secret: "SECRET"}, nil
		},
		confirmFn: func(ctx context.Context, uID uuid.UUID, code string) ([]string, error) {
			return []string{"BACKUP1"}, nil
		},
	}
	h := &Handler{totpSvc: mockSvc}

	// Enroll endpoint
	reqEnroll := httptest.NewRequest(http.MethodPost, "/auth/totp/enroll", nil)
	reqEnroll = reqEnroll.WithContext(context.WithValue(reqEnroll.Context(), contextKeyUserID, userID))
	recEnroll := httptest.NewRecorder()
	h.HandleTOTPEnroll(recEnroll, reqEnroll)

	if recEnroll.Code != http.StatusOK {
		t.Fatalf("enroll expected 200, got %d", recEnroll.Code)
	}
	if cc := recEnroll.Header().Get("Cache-Control"); cc != "no-store, private" {
		t.Errorf("enroll Cache-Control expected 'no-store, private', got %q", cc)
	}
	if pragma := recEnroll.Header().Get("Pragma"); pragma != "no-cache" {
		t.Errorf("enroll Pragma expected 'no-cache', got %q", pragma)
	}

	// Confirm endpoint
	bodyConfirm, _ := json.Marshal(map[string]string{"code": "123456"})
	reqConfirm := httptest.NewRequest(http.MethodPost, "/auth/totp/confirm", bytes.NewReader(bodyConfirm))
	reqConfirm.Header.Set("Content-Type", "application/json")
	reqConfirm = reqConfirm.WithContext(context.WithValue(reqConfirm.Context(), contextKeyUserID, userID))
	recConfirm := httptest.NewRecorder()
	h.HandleTOTPConfirm(recConfirm, reqConfirm)

	if recConfirm.Code != http.StatusOK {
		t.Fatalf("confirm expected 200, got %d", recConfirm.Code)
	}
	if cc := recConfirm.Header().Get("Cache-Control"); cc != "no-store, private" {
		t.Errorf("confirm Cache-Control expected 'no-store, private', got %q", cc)
	}
	if pragma := recConfirm.Header().Get("Pragma"); pragma != "no-cache" {
		t.Errorf("confirm Pragma expected 'no-cache', got %q", pragma)
	}
}

func TestHandleTOTPStatus_CacheControlNoStore(t *testing.T) {
	t.Parallel()
	userID := uuid.New()
	authCtx := context.WithValue(context.Background(), contextKeyUserID, userID)
	cases := []struct {
		name     string
		handler  *Handler
		ctx      context.Context
		wantCode int
	}{
		{"success", &Handler{totpSvc: &mockTotpService{
			statusFn: func(context.Context, uuid.UUID) (bool, error) { return true, nil },
		}}, authCtx, http.StatusOK},
		{"unauthenticated", &Handler{totpSvc: &mockTotpService{}},
			context.Background(), http.StatusUnauthorized},
		{"nil service", &Handler{}, authCtx, http.StatusInternalServerError},
		{"service error", &Handler{totpSvc: &mockTotpService{
			statusFn: func(context.Context, uuid.UUID) (bool, error) {
				return false, errors.New("boom")
			},
		}}, authCtx, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/auth/totp/status", nil).
				WithContext(tc.ctx)
			rec := httptest.NewRecorder()
			tc.handler.HandleTOTPStatus(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want %q", got, "no-store")
			}
			if tc.name == "success" {
				var body struct {
					Enabled bool `json:"enabled"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("unmarshal status: %v", err)
				}
				if !body.Enabled {
					t.Fatal("enabled = false, want true")
				}
			}
		})
	}
}
