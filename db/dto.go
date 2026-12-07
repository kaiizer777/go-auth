package db

import (
	"encoding/hex"
	"fmt"
	"net/mail"
	"strings"
	"unicode"

	"github.com/kaiizer777/go-auth/autherr"
)

// ValidateEmail validates an email address according to Phase 3 requirements.
// It enforces non-empty, max 255 length, no spaces, RFC 5322 compliance via net/mail,
// and domain structure (at least one dot, no empty labels, no trailing/leading dots).
//
// This is the authenticity rule: login and password-reset requests only need to
// recognise an existing address, so they must keep accepting a stored address even
// if it would no longer fit a new claim key. Use ValidateClaimableEmail where a
// claim is about to be created.
func ValidateEmail(email string) error {
	if email == "" || strings.TrimSpace(email) == "" {
		return autherr.New(autherr.CodeInvalidEmail, "email is required", nil)
	}
	if len(email) > 255 {
		return autherr.New(autherr.CodeInvalidEmail, "email exceeds maximum length of 255 characters", nil)
	}
	if strings.IndexFunc(email, unicode.IsSpace) >= 0 {
		return autherr.New(autherr.CodeInvalidEmail, "email cannot contain spaces", nil)
	}

	parsed, err := mail.ParseAddress(email)
	if err != nil {
		return autherr.New(autherr.CodeInvalidEmail, "invalid email format", err)
	}

	lastAt := strings.LastIndex(parsed.Address, "@")
	if lastAt == -1 || lastAt == 0 || lastAt == len(parsed.Address)-1 {
		return autherr.New(autherr.CodeInvalidEmail, "invalid email format", nil)
	}

	localPart := parsed.Address[:lastAt]
	domainPart := parsed.Address[lastAt+1:]

	if parsed.Address != email && email != fmt.Sprintf("%q@%s", localPart, domainPart) {
		return autherr.New(autherr.CodeInvalidEmail, "invalid email format", nil)
	}

	if !strings.Contains(domainPart, ".") {
		return autherr.New(autherr.CodeInvalidEmail, "invalid email domain", nil)
	}

	labels := strings.Split(domainPart, ".")
	for _, label := range labels {
		if label == "" {
			return autherr.New(autherr.CodeInvalidEmail, "invalid email domain", nil)
		}
	}

	return nil
}

// ValidateClaimableEmail is ValidateEmail plus the claim key's folded-length
// limit. Go's unicode case folding can expand a character (U+023A is 2 bytes and
// folds to U+2C65, 3 bytes), so an address that fits raw can exceed the key limit
// once normalised. An address accepted here can always be claimed; an existing
// account whose stored address no longer fits keeps logging in because login paths
// use ValidateEmail.
func ValidateClaimableEmail(email string) error {
	if err := ValidateEmail(email); err != nil {
		return err
	}
	if key := NormalizeEmail(email); len(key) > claimKeyMaxLength {
		return autherr.New(autherr.CodeInvalidEmail, "email exceeds maximum length of 255 characters after case folding", nil)
	}
	return nil
}

// NormalizeEmail trims leading and trailing whitespace and lowercases the address
// with Go's locale-independent folding. Stored account emails keep their original
// case for delivery (RFC 5321 local parts can be case-sensitive).
//
// It is the claim key: claimed_emails stores this value and compares it byte for
// byte, so a reservation never depends on a database collation. Account lookups
// still fold in SQL (LOWER(email)), which agrees for ASCII and is not guaranteed
// to for non-ASCII; the claim key, not the lookup key, is what both writers agree
// on.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// LookupKey returns the canonical case-insensitive key for an email address.
func LookupKey(email string) string {
	return NormalizeEmail(email)
}

// ValidateToken validates a 64-character hexadecimal token string.
func ValidateToken(token string) error {
	if len(token) != 64 {
		return autherr.New(autherr.CodeInvalidToken, "token must be 64 hex characters", nil)
	}
	var buf [32]byte
	if _, err := hex.Decode(buf[:], []byte(token)); err != nil {
		return autherr.New(autherr.CodeInvalidToken, "token must be valid hexadecimal", err)
	}
	return nil
}
