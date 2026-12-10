//go:build e2e

package e2e

import (
	"net/http"
	"testing"
	"time"
)

// TestConfigDefaults_UnverifiedLoginBlocked runs the shipped DefaultConfig: the
// harness fills connection and test-speed fields but never sets the
// verification gate, so the 401 proves the default and not an explicit opt-in.
func TestConfigDefaults_UnverifiedLoginBlocked(t *testing.T) {
	server, client, capture, _ := setupE2EServer(t)

	credentials := map[string]string{
		"email":    "default-gate@example.com",
		"password": "Default-Gate-Pass-123!",
	}

	resp, body := postJSON(t, client, server.URL+"/auth/signup", credentials)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on signup, got %d: %v", resp.StatusCode, body)
	}

	token := capture.nextVerificationToken(t, 2*time.Second)

	resp, body = postJSON(t, client, server.URL+"/auth/login", credentials)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before email verification, got %d: %v", resp.StatusCode, body)
	}
	if body["code"] != "INVALID_CREDENTIALS" {
		t.Fatalf("expected INVALID_CREDENTIALS, got %v", body)
	}

	resp, body = postJSON(t, client, server.URL+"/auth/verify", map[string]string{"token": token})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on verify, got %d: %v", resp.StatusCode, body)
	}

	resp, body = postJSON(t, client, server.URL+"/auth/login", credentials)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after verification, got %d: %v", resp.StatusCode, body)
	}
	if id, ok := body["user_id"].(string); !ok || id == "" {
		t.Fatalf("expected user_id in login response, got %v", body)
	}
}
