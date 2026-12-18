package csrf

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/ratelimit"
)

// randReader is the CSPRNG entropy source for CSRF token generation, package-scoped for unit test injection.
var randReader = rand.Reader

var safeMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodOptions: true,
	http.MethodTrace:   true,
}

// ensureConfig returns cfg if non-nil or a pointer to default config if nil.
func ensureConfig(cfg *config.Config) *config.Config {
	if cfg == nil {
		defaultCfg := config.DefaultConfig()
		return &defaultCfg
	}
	return cfg
}

// generateCSRFToken creates a 32-byte (256-bit) CSPRNG token, hex-encoded to 64 chars.
func generateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(randReader, b); err != nil {
		return "", err
	}
	defer func() {
		clear(b)
		runtime.KeepAlive(b)
	}()
	return hex.EncodeToString(b), nil
}

// isValidHexToken verifies that s is exactly 64 hexadecimal characters.
func isValidHexToken(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// Middleware enforces Double Submit Cookie CSRF protection.
func Middleware(cfg *config.Config) func(http.Handler) http.Handler {
	return middleware(cfg, true)
}

// PreAuthMiddleware enforces CSRF on pre-auth routes (login, signup, …)
// without the Authorization-bearer exemption: pre-auth handlers never
// consume the Authorization header, so any non-empty bearer value would
// bypass CSRF there. The X-Auth-Type declaration path below is unchanged.
func PreAuthMiddleware(cfg *config.Config) func(http.Handler) http.Handler {
	return middleware(cfg, false)
}

func hasBearerAuth(r *http.Request) bool {
	trimmed := strings.TrimSpace(r.Header.Get("Authorization"))
	return len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "bearer ") && strings.TrimSpace(trimmed[7:]) != ""
}

func hasSessionCookie(r *http.Request, name string) bool {
	c, err := r.Cookie(name)
	return err == nil && c.Value != ""
}

func newIPResolver(cfg *config.Config) *ratelimit.IPResolver {
	ipResolver, err := ratelimit.NewIPResolverWithHeader(
		cfg.TrustedProxies,
		ratelimit.ProxyHeader(cfg.TrustedProxyHeader),
	)
	if err != nil {
		slog.Warn("invalid trusted proxies; falling back to socket peer", "error", err)
		return &ratelimit.IPResolver{}
	}
	return ipResolver
}

func middleware(cfg *config.Config, bearerExemption bool) func(http.Handler) http.Handler {
	cfg = ensureConfig(cfg)
	ipResolver := newIPResolver(cfg)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearerAuth := bearerExemption && hasBearerAuth(r)

			// Safe methods ensure a valid 64-char hex cookie exists unless
			// authenticated via Authorization: Bearer.
			if safeMethods[r.Method] {
				if !bearerAuth {
					csrfCookie, err := r.Cookie(cfg.CSRF.CookieName)
					if err != nil || !isValidHexToken(csrfCookie.Value) {
						token, genErr := generateCSRFToken()
						if genErr != nil {
							autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "failed to generate CSRF token", genErr))
							return
						}
						setCSRFCookie(w, token, cfg)
					}
				}
				next.ServeHTTP(w, r)
				return
			}

			// Bearer transport exemption contract (unsafe methods):
			// 1. X-Auth-Type: bearer with a non-empty session cookie is ambiguous
			//    transport and is rejected outright.
			// 2. X-Auth-Type: bearer without a session cookie is exempt (query
			//    parameters never confer exemption).
			// 3. Otherwise, Authorization: Bearer <token> is exempt when
			//    bearerExemption is enabled (disabled on pre-auth routes).
			if r.Header.Get("X-Auth-Type") == "bearer" {
				if hasSessionCookie(r, cfg.Session.CookieName) {
					logViolation(r, string(autherr.CodeCSRFTokenInvalid), ipResolver)
					autherr.WriteHTTP(w, autherr.ErrCSRFTokenInvalid)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if bearerAuth {
				next.ServeHTTP(w, r)
				return
			}

			if !originTrusted(r, cfg) {
				logViolation(r, string(autherr.CodeCSRFTokenInvalid), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenInvalid)
				return
			}

			csrfCookie, err := r.Cookie(cfg.CSRF.CookieName)

			// State-changing methods (POST, PUT, PATCH, DELETE) enforce cookie and header.
			if err != nil || csrfCookie.Value == "" {
				logViolation(r, string(autherr.CodeCSRFTokenMissing), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenMissing)
				return
			}

			if !isValidHexToken(csrfCookie.Value) {
				logViolation(r, string(autherr.CodeCSRFTokenInvalid), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenInvalid)
				return
			}

			headerToken := r.Header.Get(cfg.CSRF.HeaderName)
			if headerToken == "" {
				logViolation(r, string(autherr.CodeCSRFTokenMissing), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenMissing)
				return
			}

			if !isValidHexToken(headerToken) {
				logViolation(r, string(autherr.CodeCSRFTokenInvalid), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenInvalid)
				return
			}

			if !secureCompare(csrfCookie.Value, headerToken) {
				logViolation(r, string(autherr.CodeCSRFTokenInvalid), ipResolver)
				autherr.WriteHTTP(w, autherr.ErrCSRFTokenInvalid)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// GenerateToken creates a 32-byte (256-bit) CSPRNG token, hex-encoded to 64 chars.
func GenerateToken() (string, error) {
	return generateCSRFToken()
}

// SetCookie writes the CSRF token cookie to the response writer.
func SetCookie(w http.ResponseWriter, token string, cfg *config.Config) {
	setCSRFCookie(w, token, ensureConfig(cfg))
}

// IssueCookie generates a new CSRF token and sets the CSRF cookie on w.
func IssueCookie(w http.ResponseWriter, cfg *config.Config) (string, error) {
	token, err := generateCSRFToken()
	if err != nil {
		return "", err
	}
	setCSRFCookie(w, token, ensureConfig(cfg))
	return token, nil
}

// setCSRFCookie writes the CSRF token cookie.
// HttpOnly: false is intentional and mandatory so client JavaScript can read it to set X-CSRF-Token.
// SameSite: Strict ensures maximum isolation.
func setCSRFCookie(w http.ResponseWriter, token string, cfg *config.Config) {
	cfg = ensureConfig(cfg)
	maxAge := cfg.CSRF.CookieMaxAge
	if maxAge == 0 {
		maxAge = 24 * time.Hour // documented default; writers may bypass Validate
	}
	// #nosec G124 -- HttpOnly=false is required for Double Submit Cookie; Secure unless cfg.Session.DisableSessionCookieSecure.
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.CSRF.CookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		Expires:  time.Now().Add(maxAge),
		HttpOnly: false, // Mandatory false for Double Submit Cookie pattern
		Secure:   !cfg.Session.DisableSessionCookieSecure,
		SameSite: http.SameSiteStrictMode, // Strict for CSRF cookie
	})
}

// ClearCookie invalidates the CSRF token cookie immediately.
func ClearCookie(w http.ResponseWriter, cfg *config.Config) {
	cfg = ensureConfig(cfg)
	// #nosec G124 -- HttpOnly=false matches the issued CSRF cookie; Secure unless cfg.Session.DisableSessionCookieSecure.
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.CSRF.CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: false,
		Secure:   !cfg.Session.DisableSessionCookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

// ValidToken reports whether s is a well-formed 64-char hex CSRF token.
func ValidToken(s string) bool {
	return isValidHexToken(s)
}

// OriginInAllowlist reports explicit-entry match only: non-ASCII never
// matches, both sides trimmed of trailing "/", ASCII case-fold,
// "*" and "null" never match.
func OriginInAllowlist(origin string, allowed []string) bool {
	if origin == "" || !isASCII(origin) {
		return false
	}
	cleanOrigin := strings.TrimRight(origin, "/")
	if equalASCIIFold(cleanOrigin, "null") {
		return false
	}
	for _, o := range allowed {
		if o != "*" && isASCII(o) && equalASCIIFold(cleanOrigin, strings.TrimRight(o, "/")) {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func equalASCIIFold(s1, s2 string) bool {
	if len(s1) != len(s2) {
		return false
	}
	for i := 0; i < len(s1); i++ {
		c1 := s1[i]
		c2 := s2[i]
		if c1 >= 'A' && c1 <= 'Z' {
			c1 += 'a' - 'A'
		}
		if c2 >= 'A' && c2 <= 'Z' {
			c2 += 'a' - 'A'
		}
		if c1 != c2 {
			return false
		}
	}
	return true
}

func hostPortParts(host, scheme string) (hostname, port string) {
	hostname = host
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname = h
		port = p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		hostname = host[1 : len(host)-1]
	}
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		port = ""
	}
	return hostname, port
}

func sameHost(candidateHost, scheme, requestHost string) bool {
	candidateName, candidatePort := hostPortParts(candidateHost, scheme)
	hostName, hostPort := hostPortParts(requestHost, scheme)
	return candidatePort == hostPort &&
		equalASCIIFold(candidateName, hostName)
}

func originCandidate(raw string, isOrigin bool) (string, string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !isASCII(trimmed) {
		return "", "", "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	if u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", "", "", false
	}
	if isOrigin {
		if u.Path != "" && u.Path != "/" {
			return "", "", "", false
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
			strings.ContainsAny(trimmed, "?#") {
			return "", "", "", false
		}
	}
	candidate := scheme + "://" + u.Host
	return candidate, u.Host, scheme, true
}

// originTrusted reports whether a present Origin (or Referer when Origin
// is raw-absent) is allowlisted or same-host. Both raw-absent proceeds
// to pair validation (true). Raw-present trimming to empty is invalid.
func originTrusted(r *http.Request, cfg *config.Config) bool {
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) > 1 {
			return false
		}
		candidate, host, scheme, ok := originCandidate(origins[0], true)
		if !ok {
			return false
		}
		if OriginInAllowlist(candidate, cfg.AllowedOrigins) {
			return true
		}
		return sameHost(host, scheme, r.Host)
	}
	if referers := r.Header.Values("Referer"); len(referers) > 0 {
		if len(referers) > 1 {
			return false
		}
		candidate, host, scheme, ok := originCandidate(referers[0], false)
		if !ok {
			return false
		}
		if OriginInAllowlist(candidate, cfg.AllowedOrigins) {
			return true
		}
		return sameHost(host, scheme, r.Host)
	}
	return true
}

// logViolation records a CSRF rejection. Token values are never emitted.
func logViolation(r *http.Request, reason string, ipResolver *ratelimit.IPResolver) {
	slog.WarnContext(r.Context(), "csrf_violation",
		"ip", ipResolver.Resolve(r),
		"user_agent", r.UserAgent(),
		"path", r.URL.Path,
		"reason", reason,
	)
}

// secureCompare executes constant-time string comparison to prevent timing leaks.
func secureCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
