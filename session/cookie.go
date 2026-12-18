package session

import (
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
)

// ensureSessionConfig returns a copy of cfg with cookie name and path
// defaulted so writers never panic on nil cfg or emit unusable cookies.
// Only Name and Path are altered; all other fields pass through. Writers read
// the inverted Disable* opt-outs, so a non-nil zero cfg stays secure.
func ensureSessionConfig(cfg *config.Config) *config.Config {
	if cfg == nil {
		defaultCfg := config.DefaultConfig()
		return &defaultCfg
	}
	cp := *cfg
	if cp.Session.CookieName == "" {
		cp.Session.CookieName = "sid"
	}
	cp.Session.CookiePath = config.EffectiveSessionCookiePath(&cp)
	return &cp
}

// SetSessionCookie writes the session cookie to the response.
// HttpOnly is HARDCODED to true — callers cannot opt out.
// This is intentional: a session cookie must never be readable by JavaScript.
func SetSessionCookie(w http.ResponseWriter, rawID string, cfg *config.Config) {
	cfg = ensureSessionConfig(cfg)
	// #nosec G124 -- HttpOnly is hardcoded true; Secure and SameSite are intentionally configurable for local HTTP dev.
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.Session.CookieName,
		Value:    rawID,
		Path:     cfg.Session.CookiePath,
		Domain:   cfg.Session.CookieDomain,
		MaxAge:   int(cfg.Session.AbsoluteMaxAge / time.Second),
		HttpOnly: true,                                    // HARDCODED — prevents JS access; not configurable
		Secure:   !cfg.Session.DisableSessionCookieSecure, // secure unless the explicit opt-out is set
		SameSite: cfg.Session.CookieSameSite,              // Lax minimum
	})
}

// SetSessionCookieWithExpiry writes the session cookie with MaxAge dynamically matching expiresAt.
// HttpOnly is HARDCODED to true — callers cannot opt out.
func SetSessionCookieWithExpiry(w http.ResponseWriter, rawID string, expiresAt time.Time, cfg *config.Config) {
	cfg = ensureSessionConfig(cfg)
	remaining := int(time.Until(expiresAt).Seconds())
	if remaining <= 0 {
		remaining = -1
	}
	// #nosec G124 -- HttpOnly is hardcoded true; Secure and SameSite are intentionally configurable for local HTTP dev.
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.Session.CookieName,
		Value:    rawID,
		Path:     cfg.Session.CookiePath,
		Domain:   cfg.Session.CookieDomain,
		MaxAge:   remaining,
		Expires:  expiresAt,
		HttpOnly: true,                                    // HARDCODED — prevents JS access; not configurable
		Secure:   !cfg.Session.DisableSessionCookieSecure, // secure unless the explicit opt-out is set
		SameSite: cfg.Session.CookieSameSite,              // Lax minimum
	})
}

// ClearSessionCookie sets the session cookie to empty with MaxAge=-1,
// which instructs the browser to delete it immediately.
// MaxAge=-1 means "delete now". MaxAge=0 means "session cookie" in some browsers — never use 0 for deletion.
func ClearSessionCookie(w http.ResponseWriter, cfg *config.Config) {
	cfg = ensureSessionConfig(cfg)
	// #nosec G124 -- HttpOnly is hardcoded true; Secure and SameSite match the issued session cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.Session.CookieName,
		Value:    "",
		Path:     cfg.Session.CookiePath,
		Domain:   cfg.Session.CookieDomain,
		MaxAge:   -1, // -1 = delete immediately; 0 = session cookie (wrong for logout)
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		Secure:   !cfg.Session.DisableSessionCookieSecure,
		SameSite: cfg.Session.CookieSameSite,
	})
}

// ReadSessionCookie extracts the raw session ID from the cookie.
// Returns autherr.ErrSessionNotFound (wrapping http.ErrNoCookie) if the cookie is absent or empty.
// Returns autherr.ErrSessionInvalid if the cookie value is malformed (not 32 hex characters).
func ReadSessionCookie(r *http.Request, cfg *config.Config) (string, error) {
	cfg = ensureSessionConfig(cfg)
	c, err := r.Cookie(cfg.Session.CookieName)
	if err != nil {
		return "", autherr.New(autherr.CodeSessionNotFound, "Session is invalid or has expired", http.ErrNoCookie)
	}
	val := strings.TrimSpace(c.Value)
	if val == "" {
		return "", autherr.New(autherr.CodeSessionNotFound, "Session is invalid or has expired", http.ErrNoCookie)
	}
	if len(val) != 32 {
		return "", autherr.ErrSessionInvalid
	}
	if _, err := hex.DecodeString(val); err != nil {
		return "", autherr.ErrSessionInvalid
	}
	return strings.ToLower(val), nil
}
