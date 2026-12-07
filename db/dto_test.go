package db

import (
	"errors"
	"strings"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
)

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		name      string
		email     string
		wantError bool
		wantCode  autherr.Code
	}{
		{name: "valid standard email", email: "user@example.com", wantError: false},
		{name: "valid with tag and subdomain", email: "user+tag@sub.domain.co", wantError: false},
		{name: "valid with multiple subdomains", email: "alice.smith+filter@mail.internal.example.org", wantError: false},
		{name: "valid numeric local part", email: "12345@domain.com", wantError: false},
		{name: "quoted local-part with @", email: "\"foo@bar\"@example.com", wantError: false},
		{name: "empty email", email: "", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "missing at symbol", email: "userexample.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "spaces in email", email: "user @example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "spaces around email", email: " user@example.com ", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "spaces in domain", email: "user@exam ple.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "no dot in domain", email: "user@localhost", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "trailing dot in domain", email: "user@example.", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "leading dot in domain", email: "user@.example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "consecutive dots in domain", email: "user@example..com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "missing local part", email: "@example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "whitespace only spaces", email: "   ", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "whitespace only tabs", email: "\t\t", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "whitespace only mixed", email: " \t \r\n ", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "tab in email", email: "user\t@example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "newline in email", email: "user\n@example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
		{name: "exceeds max length of 255", email: strings.Repeat("a", 250) + "@example.com", wantError: true, wantCode: autherr.CodeInvalidEmail},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateEmail(tc.email)
			if !tc.wantError {
				if err != nil {
					t.Fatalf("ValidateEmail(%q) unexpected error: %v", tc.email, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateEmail(%q) expected error, got nil", tc.email)
			}
			var appErr *autherr.Error
			if !errors.As(err, &appErr) {
				t.Fatalf("ValidateEmail(%q) expected *autherr.Error, got %T", tc.email, err)
			}
			if appErr.Code() != tc.wantCode {
				t.Fatalf("ValidateEmail(%q) error code = %v; want %v", tc.email, appErr.Code(), tc.wantCode)
			}
		})
	}
}

func TestValidateToken(t *testing.T) {
	valid64Hex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name      string
		token     string
		wantError bool
	}{
		{name: "valid 64 hex characters", token: valid64Hex, wantError: false},
		{name: "uppercase valid 64 hex characters", token: strings.ToUpper(valid64Hex), wantError: false},
		{name: "empty token", token: "", wantError: true},
		{name: "too short token (63 chars)", token: valid64Hex[:63], wantError: true},
		{name: "too long token (65 chars)", token: valid64Hex + "a", wantError: true},
		{name: "non-hex character g", token: "g" + valid64Hex[1:], wantError: true},
		{name: "non-hex character z", token: valid64Hex[:63] + "z", wantError: true},
		{name: "special symbols in token", token: valid64Hex[:60] + "!@#$", wantError: true},
		{name: "spaces in token", token: valid64Hex[:63] + " ", wantError: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateToken(tc.token)
			if !tc.wantError {
				if err != nil {
					t.Fatalf("ValidateToken(%q) unexpected error: %v", tc.token, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateToken(%q) expected error, got nil", tc.token)
			}
			var appErr *autherr.Error
			if !errors.As(err, &appErr) {
				t.Fatalf("ValidateToken(%q) expected *autherr.Error, got %T", tc.token, err)
			}
			if appErr.Code() != autherr.CodeInvalidToken {
				t.Fatalf("ValidateToken(%q) error code = %v; want %v", tc.token, appErr.Code(), autherr.CodeInvalidToken)
			}
		})
	}
}

func TestNormalizeEmail(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "trims leading and trailing whitespace", input: "   user@example.com  ", want: "user@example.com"},
		{name: "lowercases uppercase email", input: "USER@EXAMPLE.COM", want: "user@example.com"},
		{name: "trims whitespace and lowercases mixed case", input: " \t User.Name+Tag@Sub.Domain.Co \n ", want: "user.name+tag@sub.domain.co"},
		{name: "preserves already normalized email", input: "user@example.com", want: "user@example.com"},
		{name: "handles empty string", input: "", want: ""},
		{name: "handles whitespace-only string", input: "   \t\n  ", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeEmail(tc.input)
			if got != tc.want {
				t.Fatalf("NormalizeEmail(%q) = %q; want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestLookupKey(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "lowercases mixed case", input: "Alice@Example.COM", want: "alice@example.com"},
		{name: "trims whitespace", input: "  Bob@Example.com  ", want: "bob@example.com"},
		{name: "single policy matches NormalizeEmail", input: "User.Name+Tag@Sub.Domain.Co", want: NormalizeEmail("User.Name+Tag@Sub.Domain.Co")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := LookupKey(tc.input); got != tc.want {
				t.Fatalf("LookupKey(%q) = %q; want %q", tc.input, got, tc.want)
			}
		})
	}
}
