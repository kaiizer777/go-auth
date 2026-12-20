//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/kaiizer777/go-auth"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

type capturedEmail struct {
	to    string
	token string
	url   string
}

func TestWiring_EndToEndEmailDispatchAndClose(t *testing.T) {
	database, baseCfg := setupDB(t)

	var emailMu sync.Mutex
	verificationEmails := make([]capturedEmail, 0)
	passwordResetEmails := make([]capturedEmail, 0)
	verificationChan := make(chan capturedEmail, 10)
	passwordResetChan := make(chan capturedEmail, 10)

	cfg := baseCfg
	cfg.DisableAsyncEmailDispatch = true
	cfg.EmailHooks.SendVerificationEmail = func(ctx context.Context, recipient, token string) error {
		email := capturedEmail{
			to:    recipient,
			token: token,
			url:   fmt.Sprintf("%s/auth/verify/email#token=%s", cfg.BaseURL, token),
		}
		emailMu.Lock()
		verificationEmails = append(verificationEmails, email)
		emailMu.Unlock()
		select {
		case verificationChan <- email:
		default:
		}
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(ctx context.Context, recipient, token string) error {
		email := capturedEmail{
			to:    recipient,
			token: token,
			url:   fmt.Sprintf("%s/auth/password/reset#token=%s", cfg.BaseURL, token),
		}
		emailMu.Lock()
		passwordResetEmails = append(passwordResetEmails, email)
		emailMu.Unlock()
		select {
		case passwordResetChan <- email:
		default:
		}
		return nil
	}

	store, err := gormstore.New(database)
	if err != nil {
		t.Fatalf("gormstore.New failed: %v", err)
	}
	authInst, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		t.Fatalf("goauth.NewWithStore failed: %v", err)
	}

	server := httptest.NewServer(authInst.Handler())
	defer server.Close()

	// Bearer transport still satisfies the double-submit check on
	// pre-auth routes; fetch one pair and attach it to every POST.
	csrfResp, err := http.Get(server.URL + "/auth/csrf")
	if err != nil {
		t.Fatalf("GET /auth/csrf: %v", err)
	}
	var csrfBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(csrfResp.Body).Decode(&csrfBody); err != nil {
		t.Fatalf("decode csrf token: %v", err)
	}
	_ = csrfResp.Body.Close()
	var csrfCookie *http.Cookie
	for _, c := range csrfResp.Cookies() {
		if c.Value == csrfBody.CSRFToken {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("no CSRF cookie matching JSON token")
	}

	postJSON := func(path string, body []byte) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Auth-Type", "bearer")
		req.AddCookie(csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfBody.CSRFToken)
		return http.DefaultClient.Do(req)
	}

	// 1. POST /auth/signup via HTTP
	signupBody, _ := json.Marshal(map[string]string{
		"email":    "wiring@example.com",
		"password": "CorrectHorseBatteryStaple123!",
	})
	resp, err := postJSON("/auth/signup", signupBody)
	if err != nil {
		t.Fatalf("signup HTTP request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on signup, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Verify verification email dispatched with bounded timeout
	var vEmail capturedEmail
	select {
	case vEmail = <-verificationChan:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for verification email dispatch")
	}

	if vEmail.to != "wiring@example.com" {
		t.Fatalf("expected email recipient wiring@example.com, got %s", vEmail.to)
	}
	if vEmail.token == "" {
		t.Fatal("expected non-empty verification token in email payload")
	}
	expectedVerifyURL := fmt.Sprintf("%s/auth/verify/email#token=%s", cfg.BaseURL, vEmail.token)
	if vEmail.url != expectedVerifyURL {
		t.Fatalf("expected verification URL %s, got %s", expectedVerifyURL, vEmail.url)
	}
	parsedVerifyURL, err := url.Parse(vEmail.url)
	if err != nil {
		t.Fatalf("parse verification URL: %v", err)
	}
	if parsedVerifyURL.RawQuery != "" {
		t.Fatalf("verification URL must not carry a query, got %q", parsedVerifyURL.RawQuery)
	}
	// A mail client requests only the path; the landing must resolve and stay inert.
	linkReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+parsedVerifyURL.RequestURI(), nil)
	if err != nil {
		t.Fatalf("build verification link request: %v", err)
	}
	linkResp, err := http.DefaultClient.Do(linkReq)
	if err != nil {
		t.Fatalf("GET verification link: %v", err)
	}
	linkBody, err := io.ReadAll(linkResp.Body)
	_ = linkResp.Body.Close()
	if err != nil {
		t.Fatalf("read verification link body: %v", err)
	}
	if linkResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on verification link, got %d", linkResp.StatusCode)
	}
	if strings.Contains(string(linkBody), vEmail.token) {
		t.Fatal("verification landing echoed the token")
	}

	// 2. POST /auth/verify via HTTP using token from dispatched email
	verifyBody, _ := json.Marshal(map[string]string{
		"token": vEmail.token,
	})
	resp, err = postJSON("/auth/verify", verifyBody)
	if err != nil {
		t.Fatalf("verify HTTP request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on verify, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 3. POST /auth/password/reset-request via HTTP
	resetReqBody, _ := json.Marshal(map[string]string{
		"email": "wiring@example.com",
	})
	resp, err = postJSON("/auth/password/reset-request", resetReqBody)
	if err != nil {
		t.Fatalf("password reset request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on reset request, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Verify reset email dispatched with bounded timeout
	var prEmail capturedEmail
	select {
	case prEmail = <-passwordResetChan:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for password reset email dispatch")
	}

	if prEmail.to != "wiring@example.com" {
		t.Fatalf("expected reset recipient wiring@example.com, got %s", prEmail.to)
	}
	if prEmail.token == "" {
		t.Fatal("expected non-empty reset token in email payload")
	}
	expectedResetURL := fmt.Sprintf("%s/auth/password/reset#token=%s", cfg.BaseURL, prEmail.token)
	if prEmail.url != expectedResetURL {
		t.Fatalf("expected reset URL %s, got %s", expectedResetURL, prEmail.url)
	}
	parsedResetURL, err := url.Parse(prEmail.url)
	if err != nil {
		t.Fatalf("parse reset URL: %v", err)
	}
	if parsedResetURL.RawQuery != "" {
		t.Fatalf("reset URL must not carry a query, got %q", parsedResetURL.RawQuery)
	}
	resetLinkReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+parsedResetURL.RequestURI(), nil)
	if err != nil {
		t.Fatalf("build reset link request: %v", err)
	}
	resetLinkResp, err := http.DefaultClient.Do(resetLinkReq)
	if err != nil {
		t.Fatalf("GET reset link: %v", err)
	}
	resetLinkBody, err := io.ReadAll(resetLinkResp.Body)
	_ = resetLinkResp.Body.Close()
	if err != nil {
		t.Fatalf("read reset link body: %v", err)
	}
	if resetLinkResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on reset link, got %d", resetLinkResp.StatusCode)
	}
	if strings.Contains(string(resetLinkBody), prEmail.token) {
		t.Fatal("reset landing echoed the token")
	}

	// 4. POST /auth/password/reset via HTTP using token from dispatched reset email
	resetConfirmBody, _ := json.Marshal(map[string]string{
		"token":        prEmail.token,
		"new_password": "NewWiredPassword123!",
	})
	resp, err = postJSON("/auth/password/reset", resetConfirmBody)
	if err != nil {
		t.Fatalf("password reset confirmation failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on reset confirm, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 5. POST /auth/login with new password
	loginBody, _ := json.Marshal(map[string]string{
		"email":    "wiring@example.com",
		"password": "NewWiredPassword123!",
	})
	resp, err = postJSON("/auth/login", loginBody)
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on login, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 6. Close() functionality
	if err := authInst.Close(); err != nil {
		t.Fatalf("auth.Close() failed: %v", err)
	}

	// Double close should succeed idempotently or return closed
	_ = authInst.Close()
}
