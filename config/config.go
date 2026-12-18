package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/email"
)

// Argon2Config defines cryptographic parameters for Argon2id password hashing.
type Argon2Config struct {
	Memory      uint32 // KiB per hash. Min: 19456. Max: 262144. Default: 65536 (64 MiB)
	Time        uint32 // Iterations. Min: 2. Max: 10. Default: 3
	Parallelism uint8  // Threads. Min: 1. Max: 16. Default: 4
	SaltLength  uint32 // Bytes. Min: 16. Max: 64. Default: 16
	KeyLength   uint32 // Output bytes. Min: 32. Max: 128. Default: 32
}

// PasswordConfig groups password policy, verification and reset-token settings.
type PasswordConfig struct {
	// MinLength specifies minimum allowed password length in Unicode code points. Min: 8. Default: 8.
	MinLength uint
	// MaxLength specifies maximum allowed password length in Unicode code points. Max: 128. Default: 128.
	MaxLength uint
	// DisableEmailVerification opts out of the email-verification gate that
	// blocks password login until the address is verified. The zero value
	// keeps the gate on. Setting it to true permits password login for
	// unverified accounts; it is honored as given and only logs a warning at
	// validation. Named risk: an unverified address can take over an account.
	DisableEmailVerification bool
	// VerificationTokenExpiry defines the lifetime of email verification tokens [15m..60m]. Default: 30m.
	VerificationTokenExpiry time.Duration
	// ResetTokenExpiry defines the lifetime of password reset tokens [15m..60m]. Default: 30m.
	ResetTokenExpiry time.Duration
}

// SessionConfig groups session lifetime and cookie settings.
type SessionConfig struct {
	IdleTimeout    time.Duration // max inactivity before session expires; default 30m
	AbsoluteMaxAge time.Duration // hard cap regardless of activity; default 24h
	CookieName     string        // cookie name; default "sid"
	CookieDomain   string        // cookie Domain attribute; default "" (omit -> current host)
	CookiePath     string        // cookie Path attribute; default "/"
	// DisableSessionCookieSecure opts out of the Secure attribute on the
	// session cookie (issue, rotation, logout), the CSRF cookie (issue,
	// rotation, clearing), and the OAuth state cookie on GET-redirect flows;
	// a state cookie that resolves to SameSite=None keeps Secure. The zero
	// value keeps Secure. Named risk: cookies can leak over plain HTTP;
	// plain-HTTP local dev only.
	DisableSessionCookieSecure bool
	CookieSameSite             http.SameSite // default http.SameSiteLaxMode
}

// CSRFConfig groups CSRF double-submit cookie settings.
type CSRFConfig struct {
	CookieName string // default "csrf_token"
	HeaderName string // default "X-CSRF-Token"
	// CookieMaxAge is the lifetime of the CSRF double-submit cookie; default 24h.
	CookieMaxAge time.Duration
}

// RateLimitConfig groups sliding-window rate limit settings.
type RateLimitConfig struct {
	LoginWindow  time.Duration // sliding window duration; default 15m
	LoginMax     int           // max attempts in window; default 10
	LoginIPMax   int           // max login attempts per IP in window; default 100
	ResetWindow  time.Duration // for password reset requests; default 15m
	ResetMax     int           // default 5
	ResetIPMax   int           // max reset requests per IP in window; default 20
	SignupWindow time.Duration // for signup; default 15m
	SignupMax    int           // default 10
	SignupIPMax  int           // max signups per IP in window; default 50
	OAuthWindow  time.Duration // for oauth initiate/callback; default 15m
	OAuthIPMax   int           // max oauth calls per IP in window; default 100
	CleanupTick  time.Duration // how often to prune expired entries; default 5m
}

// AppleConfig groups Apple-specific credentials for dynamic ES256
// client_secret JWT signing.
type AppleConfig struct {
	TeamID     string // 10-character Apple Developer Team ID
	KeyID      string // 10-character Apple Developer Key ID
	PrivateKey string `json:"-"` // PEM-encoded PKCS#8 ECDSA private key (.p8 content)
}

// LogValue implements slog.LogValuer to ensure PrivateKey is masked in logs.
func (a AppleConfig) LogValue() slog.Value {
	keyMasked := "[REDACTED]"
	if a.PrivateKey == "" {
		keyMasked = ""
	}
	return slog.GroupValue(
		slog.String("team_id", a.TeamID),
		slog.String("key_id", a.KeyID),
		slog.String("private_key", keyMasked),
	)
}

// String implements fmt.Stringer to ensure PrivateKey is masked when printed.
func (a AppleConfig) String() string {
	key := "[REDACTED]"
	if a.PrivateKey == "" {
		key = ""
	}
	return fmt.Sprintf("AppleConfig{TeamID: %s, KeyID: %s, PrivateKey: %s}", a.TeamID, a.KeyID, key)
}

// GoString implements fmt.GoStringer so %#v masks PrivateKey.
func (a AppleConfig) GoString() string { return "config." + a.String() }

// EntraConfig groups authority settings shared across adapters; currently
// consumed only by Microsoft Entra ID. Tenant has no default: an enabled
// Microsoft provider must name "common", "organizations", "consumers", a tenant
// GUID, or a domain, and validation rejects an empty effective tenant. A
// non-positive JWKSCacheTTL falls back to the provider default (24h). Empty
// TrustedTenants means no allowlist: every tenant the configured authority
// admits stays trusted. A non-empty allowlist marks unlisted tenants untrusted
// and evicts their existing links on the next callback.
type EntraConfig struct {
	Tenant         string        `json:"tenant,omitempty"`
	TrustedTenants []string      `json:"trusted_tenants,omitempty"`
	JWKSCacheTTL   time.Duration `json:"jwks_cache_ttl,omitempty"`
}

// LogValue implements slog.LogValuer so the group logs as named fields.
func (e EntraConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("tenant", e.Tenant),
		slog.Any("trusted_tenants", e.TrustedTenants),
		slog.Duration("jwks_cache_ttl", e.JWKSCacheTTL),
	)
}

// FacebookProviderConfig groups Facebook Graph API settings; ignored by every
// other adapter.
type FacebookProviderConfig struct {
	// GraphVersion pins the Graph API version (e.g. "v19.0").
	GraphVersion string `json:"graph_version,omitempty"`
	// AssertEmailVerified declares that the operator trusts a non-empty email
	// from the Facebook Graph API as provider-verified, which enables the
	// existing-account merge. Default false keeps the address unattested.
	AssertEmailVerified bool `json:"assert_email_verified,omitempty"`
}

// LogValue implements slog.LogValuer so the group logs as named fields.
func (f FacebookProviderConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("graph_version", f.GraphVersion),
		slog.Bool("assert_email_verified", f.AssertEmailVerified),
	)
}

// ProviderConfig defines client credentials and scopes for a single OAuth provider.
type ProviderConfig struct {
	ClientID     string
	ClientSecret string `json:"-"`
	RedirectURL  string
	Scopes       []string
	Enabled      bool

	Apple    AppleConfig
	Entra    EntraConfig
	Facebook FacebookProviderConfig
}

// LogValue implements slog.LogValuer to ensure ClientSecret and PrivateKey are masked in logs.
func (p ProviderConfig) LogValue() slog.Value {
	secretMasked := "[REDACTED]"
	if p.ClientSecret == "" {
		secretMasked = ""
	}
	return slog.GroupValue(
		slog.String("client_id", p.ClientID),
		slog.String("client_secret", secretMasked),
		slog.String("redirect_url", p.RedirectURL),
		slog.Any("scopes", p.Scopes),
		slog.Bool("enabled", p.Enabled),
		slog.Any("apple", p.Apple),
		slog.Any("entra", p.Entra),
		slog.Any("facebook", p.Facebook),
	)
}

// String implements fmt.Stringer to ensure ClientSecret is masked when printed.
func (p ProviderConfig) String() string {
	secret := "[REDACTED]"
	if p.ClientSecret == "" {
		secret = ""
	}
	return fmt.Sprintf("ProviderConfig{ClientID: %s, ClientSecret: %s, RedirectURL: %s}", p.ClientID, secret, p.RedirectURL)
}

// GoString implements fmt.GoStringer so %#v masks ClientSecret and PrivateKey.
func (p ProviderConfig) GoString() string { return "config." + p.String() }

// OAuthConfig groups configurations for all external identity providers.
type OAuthConfig struct {
	// Providers maps provider ID ("google", "github", "apple", "microsoft", "facebook", "discord", "x") to provider configuration.
	// Validate merges the typed sections below into this map and applies provider
	// defaults there, so after validation this map is the authoritative source.
	Providers       map[string]ProviderConfig
	Microsoft       *MicrosoftConfig `json:"microsoft,omitempty"`
	Facebook        *FacebookConfig  `json:"facebook,omitempty"`
	Discord         *DiscordConfig   `json:"discord,omitempty"`
	X               *XConfig         `json:"x,omitempty"`
	StateCookieName string           // Default: "oauth_state"
	StateCookiePath string           // Default: "/" (ensures cookies are sent on /auth/oauth/*)
	StateTTL        time.Duration    // Default: 10 * time.Minute
	StateSecret     string           // Required when any OAuth provider is enabled; empty fails closed at startup. Min 32 bytes.
	// TokenKEK is the comma-separated `kid:base64key` keyring that encrypts
	// stored OAuth tokens. The first entry encrypts, every entry decrypts, each
	// key must decode to 32 bytes. Required when any provider is enabled; empty
	// fails closed at startup. Never logged.
	TokenKEK        string
	CallbackBaseURL string // e.g. "https://api.example.com"
	// StateCookieSameSite is the base SameSite policy for the OAuth state
	// cookie on GET-redirect flows. Default: Lax. form_post providers (Apple)
	// always escalate to None+Secure regardless, since browsers withhold Lax
	// on cross-site POST navigations.
	StateCookieSameSite http.SameSite
}

// LogValue implements slog.LogValuer to ensure StateSecret, TokenKEK and nested provider secrets are redacted.
func (o OAuthConfig) LogValue() slog.Value {
	secretMasked := "[REDACTED]"
	if o.StateSecret == "" {
		secretMasked = ""
	}
	kekMasked := "[REDACTED]"
	if o.TokenKEK == "" {
		kekMasked = ""
	}
	providerAttrs := make([]slog.Attr, 0, len(o.Providers))
	for name, provider := range o.Providers {
		providerAttrs = append(providerAttrs, slog.Any(name, provider.LogValue()))
	}
	attrs := []slog.Attr{
		slog.String("state_secret", secretMasked),
		slog.String("token_kek", kekMasked),
		slog.String("state_cookie_name", o.StateCookieName),
		slog.String("state_cookie_path", o.StateCookiePath),
		slog.Duration("state_ttl", o.StateTTL),
		slog.String("callback_base_url", o.CallbackBaseURL),
	}
	if len(providerAttrs) > 0 {
		attrs = append(attrs, slog.Attr{Key: "providers", Value: slog.GroupValue(providerAttrs...)})
	}
	if o.Microsoft != nil {
		attrs = append(attrs, slog.Any("microsoft", o.Microsoft.LogValue()))
	}
	if o.Facebook != nil {
		attrs = append(attrs, slog.Any("facebook", o.Facebook.LogValue()))
	}
	if o.Discord != nil {
		attrs = append(attrs, slog.Any("discord", o.Discord.LogValue()))
	}
	if o.X != nil {
		attrs = append(attrs, slog.Any("x", o.X.LogValue()))
	}
	return slog.GroupValue(attrs...)
}

// String implements fmt.Stringer to ensure StateSecret and TokenKEK are masked when printed.
func (o OAuthConfig) String() string {
	secret := "[REDACTED]"
	if o.StateSecret == "" {
		secret = ""
	}
	kek := "[REDACTED]"
	if o.TokenKEK == "" {
		kek = ""
	}
	return fmt.Sprintf("OAuthConfig{Providers: %v, Microsoft: %v, Facebook: %v, Discord: %v, X: %v, StateSecret: %s, TokenKEK: %s, CallbackBaseURL: %s}",
		o.Providers, o.Microsoft, o.Facebook, o.Discord, o.X, secret, kek, o.CallbackBaseURL)
}

// GoString implements fmt.GoStringer so %#v masks StateSecret, TokenKEK and the
// nested provider credentials.
func (o OAuthConfig) GoString() string { return "config." + o.String() }

// SecurityHeadersConfig groups HTTP security header policies.
// Struct fields are ordered largest-to-smallest to eliminate memory alignment padding.
type SecurityHeadersConfig struct {
	FrameOptions                 string        // Default: "DENY" ("DENY" or "SAMEORIGIN")
	ReferrerPolicy               string        // Default: "strict-origin-when-cross-origin"
	ContentSecurityPolicy        string        // Default: "default-src 'self'; frame-ancestors 'none'"
	HSTSMaxAge                   time.Duration // Default: 365 * 24 * time.Hour (1 year)
	DisableHSTS                  bool          // Opt-out: true stops HSTS emission; zero emits it
	DisableHSTSIncludeSubdomains bool          // Opt-out: true drops includeSubDomains; zero emits it
	HSTSPreload                  bool          // Default: false
}

// TOTPConfig groups configuration settings for RFC 6238 TOTP two-factor authentication.
type TOTPConfig struct {
	EncryptionKey        string        // 64-hex AES-256 key (32 bytes)
	Keyring              string        // Optional `kid:base64key[,…]` ring; the hex key joins it under kid "legacy"
	Issuer               string        // App name / issuer for OTP URI; default "go-auth"
	ChallengeTokenTTL    time.Duration // Default: 10m; valid range: 1m–30m
	AttemptWindow        time.Duration // Default: 5m; min: 1m
	MaxAttemptsPerWindow int           // Default: 5; min: 1
}

// LogValue implements slog.LogValuer to prevent secret encryption key leakage in logs.
func (t TOTPConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("encryption_key", maskSecret(t.EncryptionKey)),
		slog.String("keyring", maskSecret(t.Keyring)),
		slog.String("issuer", t.Issuer),
		slog.Duration("challenge_token_ttl", t.ChallengeTokenTTL),
		slog.Duration("attempt_window", t.AttemptWindow),
		slog.Int("max_attempts_per_window", t.MaxAttemptsPerWindow),
	)
}

// String implements fmt.Stringer to ensure EncryptionKey is masked when formatted.
func (t TOTPConfig) String() string {
	return fmt.Sprintf("TOTPConfig{EncryptionKey: %s, Keyring: %s, Issuer: %s, ChallengeTokenTTL: %v, AttemptWindow: %v, MaxAttemptsPerWindow: %d}",
		maskSecret(t.EncryptionKey), maskSecret(t.Keyring), t.Issuer, t.ChallengeTokenTTL, t.AttemptWindow, t.MaxAttemptsPerWindow)
}

// GoString implements fmt.GoStringer so %#v masks EncryptionKey.
func (t TOTPConfig) GoString() string { return "config." + t.String() }

// MagicLinkConfig groups configuration settings for passwordless magic link authentication.
type MagicLinkConfig struct {
	Enabled         bool          // Enables passwordless magic link login
	TokenTTL        time.Duration // Default: 15m; valid range: 5m–60m
	RateLimitWindow time.Duration // Sliding window duration; default: 15m
	RateLimitMax    int           // Max requests per email in window; default: 5
	RateLimitIPMax  int           // Max requests per IP in window; default: 20
}

// DefaultMagicLinkConfig returns safe production defaults for magic link configuration.
func DefaultMagicLinkConfig() MagicLinkConfig {
	return MagicLinkConfig{
		TokenTTL:        15 * time.Minute,
		RateLimitWindow: 15 * time.Minute,
		RateLimitMax:    5,
		RateLimitIPMax:  20,
	}
}

// Validate checks MagicLinkConfig invariants and applies safe defaults.
func (m *MagicLinkConfig) Validate() error {
	if m.TokenTTL == 0 {
		m.TokenTTL = 15 * time.Minute
	}
	if m.RateLimitWindow == 0 {
		m.RateLimitWindow = 15 * time.Minute
	}
	if m.RateLimitMax == 0 {
		m.RateLimitMax = 5
	}
	if m.RateLimitIPMax == 0 {
		m.RateLimitIPMax = 20
	}
	if m.TokenTTL < 5*time.Minute || m.TokenTTL > 60*time.Minute {
		return autherr.New(autherr.CodeInvalidConfig, "magic_link token_ttl must be between 5m and 60m", nil)
	}
	if m.RateLimitWindow < 0 {
		return autherr.New(autherr.CodeInvalidConfig, "magic_link rate_limit_window must be non-negative", nil)
	}
	if m.RateLimitMax < 0 {
		return autherr.New(autherr.CodeInvalidConfig, "magic_link rate_limit_max must be non-negative", nil)
	}
	if m.RateLimitIPMax < 0 {
		return autherr.New(autherr.CodeInvalidConfig, "magic_link rate_limit_ip_max must be non-negative", nil)
	}
	return nil
}

// LogValue implements slog.LogValuer for structured logging.
func (m MagicLinkConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("enabled", m.Enabled),
		slog.Duration("token_ttl", m.TokenTTL),
		slog.Duration("rate_limit_window", m.RateLimitWindow),
		slog.Int("rate_limit_max", m.RateLimitMax),
		slog.Int("rate_limit_ip_max", m.RateLimitIPMax),
	)
}

// WebAuthnConfig groups configuration settings for WebAuthn / Passkey authentication.
type WebAuthnConfig struct {
	Enabled          bool          // Enables WebAuthn / Passkey registration and login
	RPID             string        // Relying Party ID (e.g. "example.com")
	RPDisplayName    string        // Human-readable Relying Party name
	RPOrigins        []string      // Allowed WebAuthn origins (e.g. "https://example.com"); wildcards forbidden
	ChallengeTTL     time.Duration // Default: 5m; valid range: 1m–30m
	UserVerification string        // Default: "preferred"; allowed: "preferred", "required"
}

// DefaultWebAuthnConfig returns safe production defaults for WebAuthn configuration.
func DefaultWebAuthnConfig() WebAuthnConfig {
	return WebAuthnConfig{
		ChallengeTTL:     5 * time.Minute,
		UserVerification: "preferred",
	}
}

// Validate checks WebAuthnConfig invariants and applies safe defaults.
func (w *WebAuthnConfig) Validate() error {
	if w.ChallengeTTL == 0 {
		w.ChallengeTTL = 5 * time.Minute
	}
	if w.UserVerification == "" {
		w.UserVerification = "preferred"
	}
	if !w.Enabled {
		return nil
	}
	if strings.TrimSpace(w.RPID) == "" || strings.Contains(w.RPID, "*") || strings.Contains(w.RPID, "://") {
		return autherr.New(autherr.CodeInvalidConfig, "webauthn rp_id must be a valid non-empty domain", nil)
	}
	if strings.TrimSpace(w.RPDisplayName) == "" {
		return autherr.New(autherr.CodeInvalidConfig, "webauthn rp_display_name must be non-empty", nil)
	}
	if len(w.RPOrigins) == 0 {
		return autherr.New(autherr.CodeInvalidConfig, "webauthn rp_origins must not be empty", nil)
	}
	for _, origin := range w.RPOrigins {
		if strings.Contains(origin, "*") {
			return autherr.New(autherr.CodeInvalidConfig, "webauthn rp_origins must not contain wildcards", nil)
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return autherr.New(autherr.CodeInvalidConfig, "webauthn rp_origins must contain valid http or https URLs", nil)
		}
	}
	if w.ChallengeTTL < time.Minute || w.ChallengeTTL > 30*time.Minute {
		return autherr.New(autherr.CodeInvalidConfig, "webauthn challenge_ttl must be between 1m and 30m", nil)
	}
	if w.UserVerification != "preferred" && w.UserVerification != "required" {
		return autherr.New(autherr.CodeInvalidConfig, "webauthn user_verification must be preferred or required", nil)
	}
	return nil
}

// LogValue implements slog.LogValuer for structured logging.
func (w WebAuthnConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("enabled", w.Enabled),
		slog.String("rp_id", w.RPID),
		slog.String("rp_display_name", w.RPDisplayName),
		slog.Int("rp_origins_count", len(w.RPOrigins)),
		slog.Duration("challenge_ttl", w.ChallengeTTL),
		slog.String("user_verification", w.UserVerification),
	)
}

func maskSecret(value string) string {
	if value == "" {
		return ""
	}
	return "[REDACTED]"
}

// DefaultTOTPConfig returns safe production defaults for TOTP configuration.
func DefaultTOTPConfig() TOTPConfig {
	return TOTPConfig{
		Issuer:               "go-auth",
		ChallengeTokenTTL:    10 * time.Minute,
		MaxAttemptsPerWindow: 5,
		AttemptWindow:        5 * time.Minute,
	}
}

// legacyTOTPKeyID is the kid the hex EncryptionKey joins the TOTP ring under.
// Stored envelopes and the secret_kid hint record it, so it is fixed.
const legacyTOTPKeyID = "legacy"

// KeyringSpec returns the exact ring spec the TOTP service builds: Keyring
// followed by the hex EncryptionKey under kid "legacy". That entry only decrypts
// when a Keyring precedes it; with an empty Keyring it is the ring head and
// encrypts. An empty result means neither key surface is configured.
func (t TOTPConfig) KeyringSpec() (string, error) {
	if t.EncryptionKey == "" {
		return t.Keyring, nil
	}
	key, err := hex.DecodeString(t.EncryptionKey)
	if err != nil || len(key) != 32 {
		return "", autherr.ErrTOTPEncryptionKeyInvalid
	}
	entry := legacyTOTPKeyID + ":" + base64.StdEncoding.EncodeToString(key)
	if t.Keyring == "" {
		return entry, nil
	}
	return t.Keyring + "," + entry, nil
}

// DatabaseType specifies the supported persistence backend dialect.
type DatabaseType string

// Supported persistence backend dialects.
const (
	DatabaseTypePostgres DatabaseType = "postgres"
	DatabaseTypeMySQL    DatabaseType = "mysql"
	DatabaseTypeMongoDB  DatabaseType = "mongodb"
)

// MySQLConfig holds dialect-specific settings for MySQL/MariaDB connections.
type MySQLConfig struct {
	Collation string
}

// MongoDBConfig holds dialect-specific settings for MongoDB connections.
type MongoDBConfig struct {
	Database                   string
	DatabaseName               string
	ConnectTimeout             time.Duration
	ServerSelectionTimeout     time.Duration
	MaxConnIdleTime            time.Duration
	AllowNonTransactionalMongo bool
}

// Bounds for Config.RequestTimeout, the per-request execution deadline in
// the default handler chain. MaxRequestTimeout is a security bound: a larger
// value would let configuration effectively delete the guard.
const (
	DefaultRequestTimeout = 30 * time.Second
	MinRequestTimeout     = 1 * time.Second
	MaxRequestTimeout     = 60 * time.Second
)

// Config holds all database, CORS, connection pool, and email hook settings.
type Config struct {
	// DatabaseType specifies the persistence backend ("postgres", "mysql", "mongodb").
	// Default is "postgres".
	DatabaseType DatabaseType
	// DatabaseURL is the database connection string or DSN.
	DatabaseURL string
	// MySQL holds configuration specific to MySQL.
	MySQL MySQLConfig
	// MongoDB holds configuration specific to MongoDB.
	MongoDB MongoDBConfig
	// MigrationsPath is the path to database migration files or empty for embedded defaults.
	MigrationsPath string

	// AllowedOrigins specifies trusted origins for CORS headers.
	AllowedOrigins []string
	// AllowedMethods specifies HTTP methods permitted during CORS preflight.
	AllowedMethods []string
	// AllowedHeaders specifies HTTP headers permitted during CORS preflight.
	AllowedHeaders []string

	// MaxOpenConns sets the maximum number of open connections to the database.
	MaxOpenConns int
	// MaxIdleConns sets the maximum number of connections in the idle pool.
	MaxIdleConns int
	// ConnMaxLifetime sets the maximum amount of time a connection may be reused.
	ConnMaxLifetime time.Duration
	// ConnMaxIdleTime sets the maximum amount of time a connection may remain idle.
	ConnMaxIdleTime time.Duration

	// BaseURL is the public URL used to construct verification and password reset links.
	// Must be non-empty; Config.Validate() returns ErrBaseURLRequired if empty and
	// ErrBaseURLInvalid if it is not a well-formed http/https URL.
	BaseURL string

	// DisableAsyncEmailDispatch opts out of background non-blocking execution.
	DisableAsyncEmailDispatch bool
	// EmailDispatchTimeout max duration for email callback execution (default: 10s).
	EmailDispatchTimeout time.Duration
	// RequestTimeout bounds one request's execution in the default handler
	// chain (default: 30s; validated range 1s-60s). Zero resolves to the
	// default; no value disables the guard.
	RequestTimeout time.Duration

	// Argon2 holds parameters for password hashing.
	Argon2 Argon2Config

	// Password holds password policy, verification and reset-token settings.
	Password PasswordConfig

	// EmailHooks holds optional callbacks for transactional email events.
	EmailHooks email.Hooks

	// Session holds session lifetime and cookie settings.
	Session SessionConfig

	// CSRF holds CSRF double-submit cookie settings.
	CSRF CSRFConfig

	// SecurityHeaders groups HTTP security header policies.
	SecurityHeaders SecurityHeadersConfig

	// OAuth holds optional third-party OAuth2/OIDC provider configurations.
	OAuth OAuthConfig

	// TOTP holds RFC 6238 TOTP two-factor authentication configuration.
	TOTP TOTPConfig

	// WebAuthn holds WebAuthn / Passkey authentication configuration.
	WebAuthn WebAuthnConfig

	// MagicLink holds passwordless magic link authentication configuration.
	MagicLink MagicLinkConfig

	// RateLimit holds sliding-window rate limit settings.
	RateLimit RateLimitConfig

	// TrustedProxies lists trusted reverse-proxy IPs or CIDRs (e.g. "10.0.0.0/8",
	// "127.0.0.1"). Empty by default: forwarding headers are ignored unless the
	// immediate socket peer matches an entry.
	TrustedProxies []string

	// TrustedProxyHeader restricts client IP extraction to a single header
	// ("X-Forwarded-For" or "Forwarded") when TrustedProxies is non-empty.
	// Empty defaults to checking X-Forwarded-For then Forwarded.
	TrustedProxyHeader string
}

// DefaultConfig returns safe default settings. AllowedOrigins is intentionally
// empty so callers must explicitly declare trusted origins.
func DefaultConfig() Config {
	return Config{
		DatabaseType:         DatabaseTypePostgres,
		MigrationsPath:       "db/migrations",
		MaxOpenConns:         25,
		MaxIdleConns:         10,
		ConnMaxLifetime:      time.Hour,
		ConnMaxIdleTime:      30 * time.Minute,
		AllowedMethods:       []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:       []string{"Authorization", "Content-Type", "X-CSRF-Token", "X-Auth-Type"},
		EmailDispatchTimeout: 10 * time.Second,
		RequestTimeout:       DefaultRequestTimeout,
		Argon2: Argon2Config{
			Memory:      65536,
			Time:        3,
			Parallelism: 4,
			SaltLength:  16,
			KeyLength:   32,
		},
		Password: PasswordConfig{
			MinLength:               8,
			MaxLength:               128,
			VerificationTokenExpiry: 30 * time.Minute,
			ResetTokenExpiry:        30 * time.Minute,
		},

		Session: SessionConfig{
			IdleTimeout:    30 * time.Minute,
			AbsoluteMaxAge: 24 * time.Hour,
			CookieName:     "sid",
			CookieDomain:   "",
			CookiePath:     "/",
			CookieSameSite: http.SameSiteLaxMode,
		},

		CSRF: CSRFConfig{
			CookieName:   "csrf_token",
			HeaderName:   "X-CSRF-Token",
			CookieMaxAge: 24 * time.Hour,
		},

		SecurityHeaders: SecurityHeadersConfig{
			FrameOptions:          "DENY",
			ReferrerPolicy:        "strict-origin-when-cross-origin",
			ContentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'",
			HSTSMaxAge:            365 * 24 * time.Hour,
			HSTSPreload:           false,
		},

		MongoDB: MongoDBConfig{},

		OAuth: OAuthConfig{
			StateCookieName:     "oauth_state",
			StateCookiePath:     "/",
			StateTTL:            10 * time.Minute,
			StateCookieSameSite: http.SameSiteLaxMode,
		},

		TOTP: DefaultTOTPConfig(),

		WebAuthn:  DefaultWebAuthnConfig(),
		MagicLink: DefaultMagicLinkConfig(),

		RateLimit: RateLimitConfig{
			LoginWindow:  15 * time.Minute,
			LoginMax:     10,
			LoginIPMax:   100,
			ResetWindow:  15 * time.Minute,
			ResetMax:     5,
			ResetIPMax:   20,
			SignupWindow: 15 * time.Minute,
			SignupMax:    10,
			SignupIPMax:  50,
			OAuthWindow:  15 * time.Minute,
			OAuthIPMax:   100,
			CleanupTick:  5 * time.Minute,
		},
	}
}

// Validate ensures required fields are set and connection parameters are sane.
// It commits the normalization only after every check passes: a rejected config
// keeps its original values instead of the half-applied defaults that were
// written before the failing check.
func (c *Config) Validate() error {
	return c.validateWithOptions(true)
}

// ValidateForExternalStore validates and normalizes configuration for callers
// injecting a pre-built db.Store, skipping DatabaseURL validation.
func (c *Config) ValidateForExternalStore() error {
	return c.validateWithOptions(false)
}

func (c *Config) validateWithOptions(requireDB bool) error {
	working := c.clone()
	if err := working.validate(requireDB); err != nil {
		return err
	}
	*c = *working
	switch c.TrustedProxyHeader {
	case "", "X-Forwarded-For", "Forwarded":
	default:
		return fmt.Errorf("%w: invalid trusted proxy header %q", autherr.ErrInvalidConfig, c.TrustedProxyHeader)
	}

	return nil
}

// clone isolates the sections validate writes into, so a failed validation
// cannot reach the caller through the typed provider pointers or the
// AllowedOrigins backing array.
func (c *Config) clone() *Config {
	cp := *c
	// validate normalizes origins in place; a shared backing array would mutate
	// the caller's slice even when the config is rejected.
	if c.AllowedOrigins != nil {
		cp.AllowedOrigins = append([]string(nil), c.AllowedOrigins...)
	}
	if c.OAuth.Microsoft != nil {
		v := *c.OAuth.Microsoft
		cp.OAuth.Microsoft = &v
	}
	if c.OAuth.Facebook != nil {
		v := *c.OAuth.Facebook
		cp.OAuth.Facebook = &v
	}
	if c.OAuth.Discord != nil {
		v := *c.OAuth.Discord
		cp.OAuth.Discord = &v
	}
	if c.OAuth.X != nil {
		v := *c.OAuth.X
		cp.OAuth.X = &v
	}
	return &cp
}

// validate is the mutating body of Validate: it defaults and normalizes c in
// place and reports the first failing check.
func (c *Config) validate(requireDB bool) error {
	if c.DatabaseType == "" {
		c.DatabaseType = DatabaseTypePostgres
	}
	if requireDB {
		switch c.DatabaseType {
		case DatabaseTypePostgres:
			if c.DatabaseURL == "" {
				return autherr.ErrDatabaseURLRequired
			}
			lowerURL := strings.ToLower(c.DatabaseURL)
			if strings.HasPrefix(lowerURL, "postgres://") || strings.HasPrefix(lowerURL, "postgresql://") {
				parsedDBURL, err := url.Parse(c.DatabaseURL)
				if err != nil || (parsedDBURL.Host == "" && parsedDBURL.Query().Get("host") == "") || parsedDBURL.Query().Has("socket") {
					return autherr.ErrDatabaseURLInvalid
				}
			} else if urlSchemePrefixRegex.MatchString(c.DatabaseURL) || !dsnParamRegex.MatchString(c.DatabaseURL) {
				return autherr.ErrDatabaseURLInvalid
			}
		case DatabaseTypeMySQL:
			if c.DatabaseURL == "" {
				return autherr.ErrDatabaseURLRequired
			}
			if !strings.Contains(strings.ToLower(c.DatabaseURL), "parsetime=true") {
				return autherr.ErrDatabaseURLInvalid
			}
			if c.MaxOpenConns == 0 {
				c.MaxOpenConns = 25
			}
			if c.MaxOpenConns < 1 {
				return autherr.ErrMaxOpenConnsNegative
			}
		case DatabaseTypeMongoDB:
			if c.DatabaseURL == "" {
				return autherr.ErrDatabaseURLRequired
			}
			lowerURL := strings.ToLower(c.DatabaseURL)
			if !strings.HasPrefix(lowerURL, "mongodb://") && !strings.HasPrefix(lowerURL, "mongodb+srv://") {
				return autherr.ErrDatabaseURLInvalid
			}
			parsedURL, err := url.Parse(c.DatabaseURL)
			if err != nil {
				return autherr.ErrDatabaseURLInvalid
			}

			q := parsedURL.Query()
			for _, param := range []string{"connectTimeoutMS", "serverSelectionTimeoutMS", "timeoutMS", "wtimeoutMS"} {
				if val := q.Get(param); val != "" {
					parsedVal, err := strconv.Atoi(val)
					if err != nil || parsedVal <= 0 {
						return autherr.ErrInvalidConfig
					}
				}
			}
			if val := q.Get("maxIdleTimeMS"); val != "" {
				parsedVal, err := strconv.Atoi(val)
				if err != nil || parsedVal < 0 {
					return autherr.ErrInvalidConfig
				}
			}

			if c.MongoDB.Database == "" {
				if c.MongoDB.DatabaseName != "" {
					c.MongoDB.Database = c.MongoDB.DatabaseName
				} else if dbName := strings.Trim(parsedURL.Path, "/"); dbName != "" {
					c.MongoDB.Database = dbName
				}
			}

			if c.MongoDB.ConnectTimeout == 0 {
				c.MongoDB.ConnectTimeout = 10 * time.Second
			}
			if c.MongoDB.ServerSelectionTimeout == 0 {
				c.MongoDB.ServerSelectionTimeout = 10 * time.Second
			}
			if c.MongoDB.MaxConnIdleTime == 0 {
				c.MongoDB.MaxConnIdleTime = 30 * time.Minute
			}

			if c.MongoDB.Database == "" {
				return autherr.ErrInvalidConfig
			}
			if c.MongoDB.ConnectTimeout <= 0 {
				return autherr.ErrInvalidConfig
			}
			if c.MongoDB.ServerSelectionTimeout <= 0 {
				return autherr.ErrInvalidConfig
			}
			if c.MongoDB.MaxConnIdleTime < 0 {
				return autherr.ErrInvalidConfig
			}

		default:
			return autherr.ErrDatabaseUnsupported
		}
	}
	if c.BaseURL == "" {
		return autherr.ErrBaseURLRequired
	}
	baseURL, err := url.Parse(c.BaseURL)
	if err != nil || baseURL.Host == "" || (baseURL.Scheme != "http" && baseURL.Scheme != "https") {
		return autherr.ErrBaseURLInvalid
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	for i, origin := range c.AllowedOrigins {
		origin = strings.TrimSpace(origin)
		if origin == "*" {
			c.AllowedOrigins[i] = "*"
			continue
		}
		origin = strings.TrimRight(origin, "/")
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return autherr.ErrAllowedOriginInvalid
		}
		c.AllowedOrigins[i] = origin
	}
	if c.MigrationsPath == "" {
		c.MigrationsPath = "db/migrations"
	}
	if c.MaxOpenConns < 0 {
		return autherr.ErrMaxOpenConnsNegative
	}
	if c.MaxIdleConns < 0 {
		return autherr.ErrMaxIdleConnsNegative
	}
	if c.MaxOpenConns > 0 && c.MaxIdleConns > c.MaxOpenConns {
		return autherr.ErrMaxIdleExceedsOpen
	}
	if c.ConnMaxLifetime < 0 {
		return autherr.ErrConnMaxLifetimeNegative
	}
	if c.ConnMaxIdleTime < 0 {
		return autherr.ErrConnMaxIdleTimeNegative
	}
	if c.EmailDispatchTimeout < 0 {
		return autherr.ErrEmailDispatchTimeoutNegative
	}
	if c.EmailDispatchTimeout == 0 {
		c.EmailDispatchTimeout = 10 * time.Second
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = DefaultRequestTimeout
	} else if c.RequestTimeout < MinRequestTimeout ||
		c.RequestTimeout > MaxRequestTimeout {
		return fmt.Errorf(
			"%w: request timeout must be between %s and %s",
			autherr.ErrInvalidConfig,
			MinRequestTimeout, MaxRequestTimeout,
		)
	}

	if c.Argon2.Memory == 0 {
		c.Argon2.Memory = 65536
	}
	if c.Argon2.Time == 0 {
		c.Argon2.Time = 3
	}
	if c.Argon2.Parallelism == 0 {
		c.Argon2.Parallelism = 4
	}
	if c.Argon2.SaltLength == 0 {
		c.Argon2.SaltLength = 16
	}
	if c.Argon2.KeyLength == 0 {
		c.Argon2.KeyLength = 32
	}
	if c.Argon2.Memory < 19456 {
		return autherr.ErrArgon2MemoryTooLow
	}
	if c.Argon2.Memory > crypto.MaxMemory {
		return fmt.Errorf("%w: argon2 memory must be at most %d KiB", autherr.ErrInvalidConfig, crypto.MaxMemory)
	}
	if c.Argon2.Time < 2 {
		return autherr.ErrArgon2TimeTooLow
	}
	if c.Argon2.Time > crypto.MaxTime {
		return fmt.Errorf("%w: argon2 time must be at most %d", autherr.ErrInvalidConfig, crypto.MaxTime)
	}
	if c.Argon2.Parallelism > crypto.MaxParallelism {
		return fmt.Errorf("%w: argon2 parallelism must be at most %d", autherr.ErrInvalidConfig, crypto.MaxParallelism)
	}
	if c.Argon2.SaltLength < 16 {
		return autherr.ErrArgon2SaltLengthTooShort
	}
	if c.Argon2.SaltLength > crypto.MaxSaltLength {
		return fmt.Errorf("%w: argon2 salt length must be at most %d bytes", autherr.ErrInvalidConfig, crypto.MaxSaltLength)
	}
	if c.Argon2.KeyLength < 32 {
		return autherr.ErrArgon2KeyLengthTooShort
	}
	if c.Argon2.KeyLength > crypto.MaxKeyLength {
		return fmt.Errorf("%w: argon2 key length must be at most %d bytes", autherr.ErrInvalidConfig, crypto.MaxKeyLength)
	}

	if c.Password.MinLength == 0 {
		c.Password.MinLength = 8
	}
	if c.Password.MaxLength == 0 {
		c.Password.MaxLength = 128
	}
	if c.Password.MinLength < 8 {
		return autherr.ErrPasswordMinLengthTooShort
	}
	if c.Password.MaxLength <= c.Password.MinLength || c.Password.MaxLength > 128 {
		return autherr.ErrPasswordMaxLengthInvalid
	}

	if c.Password.VerificationTokenExpiry == 0 {
		c.Password.VerificationTokenExpiry = 30 * time.Minute
	} else if c.Password.VerificationTokenExpiry < 15*time.Minute || c.Password.VerificationTokenExpiry > 60*time.Minute {
		return autherr.ErrVerificationTokenExpiryInvalid
	}

	if c.Password.ResetTokenExpiry == 0 {
		c.Password.ResetTokenExpiry = 30 * time.Minute
	} else if c.Password.ResetTokenExpiry < 15*time.Minute || c.Password.ResetTokenExpiry > 60*time.Minute {
		return autherr.ErrPasswordResetTokenExpiryInvalid
	}

	if c.Session.CookieName == "" {
		c.Session.CookieName = "sid"
	}
	if c.Session.CookiePath == "" {
		c.Session.CookiePath = "/"
	}
	if c.CSRF.CookieName == "" {
		c.CSRF.CookieName = "csrf_token"
	}
	if c.CSRF.HeaderName == "" {
		c.CSRF.HeaderName = "X-CSRF-Token"
	}

	if !isToken(c.Session.CookieName) {
		return autherr.ErrSessionCookieNameInvalid
	}
	if !isCookiePath(c.Session.CookiePath) ||
		!cookiePathCoversMounts(c.Session.CookiePath) {
		return autherr.ErrSessionCookiePathInvalid
	}
	if !isCookieDomain(c.Session.CookieDomain) {
		return autherr.ErrSessionCookieDomainInvalid
	}
	if !isToken(c.CSRF.CookieName) {
		return autherr.ErrCSRFCookieNameInvalid
	}
	if !isToken(c.CSRF.HeaderName) {
		return autherr.ErrCSRFHeaderNameInvalid
	}
	if c.CSRF.CookieName == c.Session.CookieName {
		return autherr.ErrCSRFCookieNameCollision
	}
	if c.CSRF.CookieMaxAge == 0 {
		c.CSRF.CookieMaxAge = 24 * time.Hour
	}
	// Sub-second ages truncate to MaxAge=0 on the wire and the cookie is discarded.
	if c.CSRF.CookieMaxAge < time.Second {
		return autherr.ErrCSRFCookieMaxAgeInvalid
	}
	if c.SecurityHeaders.FrameOptions == "" {
		c.SecurityHeaders.FrameOptions = "DENY"
	}
	if c.SecurityHeaders.FrameOptions != "DENY" && c.SecurityHeaders.FrameOptions != "SAMEORIGIN" {
		return autherr.ErrFrameOptionsInvalid
	}
	if c.SecurityHeaders.ReferrerPolicy == "" {
		c.SecurityHeaders.ReferrerPolicy = "strict-origin-when-cross-origin"
	}
	switch c.SecurityHeaders.ReferrerPolicy {
	case "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
		"same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url":
	default:
		return autherr.ErrReferrerPolicyInvalid
	}
	if c.SecurityHeaders.ContentSecurityPolicy == "" {
		c.SecurityHeaders.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'"
	}
	if c.SecurityHeaders.HSTSMaxAge == 0 {
		c.SecurityHeaders.HSTSMaxAge = 365 * 24 * time.Hour
	}
	if c.SecurityHeaders.HSTSMaxAge < 0 {
		return autherr.ErrHSTSMaxAgeNegative
	}
	// Sub-second ages truncate to max-age=0 and strip the HSTS policy.
	// Zero was defaulted above, so any remaining sub-second value is explicit.
	if c.SecurityHeaders.HSTSMaxAge < time.Second {
		return autherr.ErrHSTSMaxAgeTooSmall
	}

	if c.Session.IdleTimeout == 0 {
		c.Session.IdleTimeout = 30 * time.Minute
	}
	if c.Session.AbsoluteMaxAge == 0 {
		c.Session.AbsoluteMaxAge = 24 * time.Hour
	}
	if c.Session.IdleTimeout <= 0 {
		return autherr.ErrSessionIdleTimeoutInvalid
	}
	if c.Session.AbsoluteMaxAge <= c.Session.IdleTimeout {
		return autherr.ErrSessionAbsoluteMaxAgeInvalid
	}
	if c.Session.CookieSameSite == 0 {
		c.Session.CookieSameSite = http.SameSiteLaxMode
	}
	if c.Session.CookieSameSite == http.SameSiteNoneMode && c.Session.DisableSessionCookieSecure {
		return autherr.ErrSessionSameSiteNoneInsecure
	}

	if c.OAuth.StateCookieName == "" {
		c.OAuth.StateCookieName = "oauth_state"
	}
	if c.OAuth.StateCookiePath == "" {
		c.OAuth.StateCookiePath = "/"
	}
	if c.OAuth.StateTTL == 0 {
		c.OAuth.StateTTL = 10 * time.Minute
	}
	if c.OAuth.StateCookieSameSite == 0 {
		c.OAuth.StateCookieSameSite = http.SameSiteLaxMode
	}
	// Sub-second TTLs truncate to MaxAge=0 on the wire while Expires stays ahead — reject like CSRF.
	if c.OAuth.StateTTL < time.Second {
		return autherr.ErrOAuthStateTTLInvalid
	}
	// Explicit secrets shorter than 32 bytes are brute-forceable. Empty is
	// fail-closed whenever any provider is enabled: the state HMAC must
	// verify across replicas and restarts, which a per-process fallback key
	// cannot do. With no providers enabled OAuth is inert and empty stays valid.
	if c.OAuth.StateSecret == "" {
		if c.OAuth.anyProviderEnabled() {
			return autherr.ErrOAuthStateSecretRequired
		}
	} else if len(c.OAuth.StateSecret) < 32 {
		return autherr.ErrOAuthStateSecretTooShort
	}
	// A non-empty keyring must parse here so a typo fails at startup rather than
	// on the first token write. Empty stays valid: this function performs no
	// environment reads, and the constructors enforce the provider-enabled
	// requirement after resolving GOAUTH_TOKEN_KEK.
	if c.OAuth.TokenKEK != "" {
		if _, err := crypto.ParseKeyring(c.OAuth.TokenKEK); err != nil {
			return autherr.ErrOAuthTokenKEKInvalid
		}
	}
	if !isToken(c.OAuth.StateCookieName) {
		return autherr.ErrOAuthStateCookieNameInvalid
	}
	// Same name + same default path as the session or CSRF cookie means one
	// cookie slot: issuance overwrites the session cookie and post-success
	// cleanup wipes the just-minted session. Mirrors the session-vs-CSRF
	// collision precedent above with a dedicated sentinel.
	if c.OAuth.StateCookieName == c.Session.CookieName || c.OAuth.StateCookieName == c.CSRF.CookieName {
		return autherr.ErrOAuthStateCookieNameCollision
	}
	if !isCookiePath(c.OAuth.StateCookiePath) ||
		!cookiePathCoversMounts(c.OAuth.StateCookiePath) {
		return autherr.ErrOAuthStateCookiePathInvalid
	}
	// Normalized entries land in a fresh map: writing back into the map under
	// range leaves a partially normalized map behind on a later entry's error.
	normalizedProviders := make(map[string]ProviderConfig, len(c.OAuth.Providers))
	for id, provider := range c.OAuth.Providers {
		switch id {
		case "google", "github", "apple", "microsoft", "discord", "facebook", "x":
		default:
			return autherr.ErrOAuthProviderUnknown
		}
		if id == "microsoft" {
			tenant, err := normalizeMicrosoftTenant(provider.Entra.Tenant)
			if err != nil {
				return err
			}
			provider.Entra.Tenant = tenant
		}
		normalizedProviders[id] = provider
	}
	c.OAuth.Providers = normalizedProviders

	if c.OAuth.Microsoft != nil {
		// Merge rule: typed defaults materialise only without a map entry for
		// this provider. A pre-merge scope/TTL default reads as an explicit
		// typed value and would otherwise shadow explicit map config. Tenant is
		// never defaulted: empty means unset on this surface, so the map entry
		// can still supply it.
		_, msMapEntry := c.OAuth.Providers["microsoft"]
		normalized, err := normalizeMicrosoftTenant(c.OAuth.Microsoft.Tenant)
		if err != nil {
			return err
		}
		c.OAuth.Microsoft.Tenant = normalized
		trusted := make([]string, 0, len(c.OAuth.Microsoft.TrustedTenants))
		for _, t := range c.OAuth.Microsoft.TrustedTenants {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				trusted = append(trusted, t)
			}
		}
		c.OAuth.Microsoft.TrustedTenants = trusted
		if len(c.OAuth.Microsoft.Scopes) == 0 && !msMapEntry {
			c.OAuth.Microsoft.Scopes = []string{"openid", "profile", "email", "offline_access"}
		}
		if c.OAuth.Microsoft.JWKSCacheTTL == 0 && !msMapEntry {
			c.OAuth.Microsoft.JWKSCacheTTL = 24 * time.Hour
		}
	}

	if c.OAuth.X != nil {
		// Same merge rule as Microsoft above: no pre-merge default when a map
		// entry carries explicit scopes. X scopes the profile endpoint with both
		// users.read and tweet.read, so the default requests both.
		_, xMapEntry := c.OAuth.Providers["x"]
		if len(c.OAuth.X.Scopes) == 0 && !xMapEntry {
			c.OAuth.X.Scopes = []string{"tweet.read", "users.read", "offline.access"}
		}
	}

	// Resolve folds typed sections into Providers and defaults merged entries.
	c.OAuth.resolveProviders()

	// Validate credentials on the resolved providers. Every check routes through
	// the resolved enabled state (resolveEnabled).
	for id, provider := range c.OAuth.Providers {
		if !provider.Enabled {
			continue
		}
		if provider.ClientID == "" {
			return autherr.ErrOAuthClientIDRequired
		}
		switch id {
		case "google", "github", "microsoft", "discord", "facebook", "x":
			if provider.ClientSecret == "" {
				return autherr.ErrOAuthClientSecretRequired
			}
		case "apple":
			if provider.ClientSecret == "" &&
				(provider.Apple.TeamID == "" || provider.Apple.KeyID == "" || provider.Apple.PrivateKey == "") {
				return autherr.ErrOAuthClientSecretRequired
			}
		}
		if provider.RedirectURL == "" {
			return autherr.ErrOAuthRedirectURLRequired
		}
		if id == "facebook" {
			if err := ValidateGraphVersion(provider.Facebook.GraphVersion); err != nil {
				return err
			}
		}
	}
	// An empty effective tenant used to default to "common", which admits every
	// personal and work/school tenant. Checked after the credential loop so a
	// half-configured provider still reports its missing credential first.
	if microsoft := c.OAuth.Providers["microsoft"]; microsoft.Enabled && microsoft.Entra.Tenant == "" {
		return autherr.ErrOAuthTenantRequired
	}

	if c.TOTP.Issuer == "" {
		c.TOTP.Issuer = "go-auth"
	}
	if c.TOTP.ChallengeTokenTTL == 0 {
		c.TOTP.ChallengeTokenTTL = 10 * time.Minute
	}
	if c.TOTP.MaxAttemptsPerWindow == 0 {
		c.TOTP.MaxAttemptsPerWindow = 5
	}
	if c.TOTP.AttemptWindow == 0 {
		c.TOTP.AttemptWindow = 5 * time.Minute
	}

	if c.TOTP.EncryptionKey != "" {
		if len(c.TOTP.EncryptionKey) != 64 {
			return autherr.ErrTOTPEncryptionKeyInvalid
		}
		if _, err := hex.DecodeString(c.TOTP.EncryptionKey); err != nil {
			return autherr.ErrTOTPEncryptionKeyInvalid
		}
	}
	// Validate the composed ring, not just the configured keyring: the service
	// appends the hex key under kid "legacy", so a keyring already claiming that
	// kid would pass here and then fail every TOTP operation at runtime.
	spec, err := c.TOTP.KeyringSpec()
	if err != nil {
		return err
	}
	if spec != "" {
		if _, err := crypto.ParseKeyring(spec); err != nil {
			return autherr.ErrTOTPKeyringInvalid
		}
	}

	if c.TOTP.ChallengeTokenTTL < time.Minute || c.TOTP.ChallengeTokenTTL > 30*time.Minute {
		return autherr.ErrTOTPChallengeTokenTTLInvalid
	}
	if c.TOTP.MaxAttemptsPerWindow < 1 {
		return autherr.ErrTOTPMaxAttemptsInvalid
	}
	if c.TOTP.AttemptWindow < time.Minute {
		return autherr.ErrTOTPAttemptWindowInvalid
	}

	if err := c.WebAuthn.Validate(); err != nil {
		return err
	}
	if err := c.MagicLink.Validate(); err != nil {
		return err
	}
	if c.Password.DisableEmailVerification {
		slog.Warn("DisableEmailVerification is true — password login is permitted before the email address is verified")
	}
	if c.Session.DisableSessionCookieSecure {
		slog.Warn("DisableSessionCookieSecure is true — not safe for production")
	}

	if c.RateLimit.LoginWindow < 0 || c.RateLimit.ResetWindow < 0 || c.RateLimit.SignupWindow < 0 || c.RateLimit.OAuthWindow < 0 || c.RateLimit.CleanupTick < 0 {
		return autherr.ErrRateLimitWindowInvalid
	}
	if c.RateLimit.LoginWindow == 0 {
		c.RateLimit.LoginWindow = 15 * time.Minute
	}
	if c.RateLimit.ResetWindow == 0 {
		c.RateLimit.ResetWindow = 15 * time.Minute
	}
	if c.RateLimit.SignupWindow == 0 {
		c.RateLimit.SignupWindow = 15 * time.Minute
	}
	if c.RateLimit.OAuthWindow == 0 {
		c.RateLimit.OAuthWindow = 15 * time.Minute
	}
	if c.RateLimit.CleanupTick == 0 {
		c.RateLimit.CleanupTick = 5 * time.Minute
	}

	if c.RateLimit.LoginMax == 0 {
		c.RateLimit.LoginMax = 10
	}
	if c.RateLimit.ResetMax == 0 {
		c.RateLimit.ResetMax = 5
	}
	if c.RateLimit.SignupMax == 0 {
		c.RateLimit.SignupMax = 10
	}
	if c.RateLimit.LoginIPMax == 0 {
		c.RateLimit.LoginIPMax = c.RateLimit.LoginMax * 10
	}
	if c.RateLimit.ResetIPMax == 0 {
		c.RateLimit.ResetIPMax = c.RateLimit.ResetMax * 4
	}
	if c.RateLimit.SignupIPMax == 0 {
		c.RateLimit.SignupIPMax = c.RateLimit.SignupMax * 5
	}
	if c.RateLimit.OAuthIPMax == 0 {
		c.RateLimit.OAuthIPMax = 100
	}
	if c.RateLimit.LoginMax < 1 || c.RateLimit.ResetMax < 1 || c.RateLimit.SignupMax < 1 ||
		c.RateLimit.LoginIPMax < 1 || c.RateLimit.ResetIPMax < 1 || c.RateLimit.SignupIPMax < 1 ||
		c.RateLimit.OAuthIPMax < 1 {
		return autherr.ErrRateLimitMaxInvalid
	}

	for _, entry := range c.TrustedProxies {
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return fmt.Errorf("%w: invalid trusted proxy %q", autherr.ErrInvalidConfig, entry)
			}
			// Mirror ratelimit.NewIPResolverWithHeader: unmap
			// IPv4-mapped entries before measuring length, so a
			// mapped catch-all cannot slip past this check.
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return fmt.Errorf("%w: invalid trusted proxy %q", autherr.ErrInvalidConfig, entry)
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if prefix.Bits() == 0 {
				return fmt.Errorf("%w: overly broad trusted proxy %q matches every address", autherr.ErrInvalidConfig, entry)
			}
		} else {
			if _, err := netip.ParseAddr(entry); err != nil {
				return fmt.Errorf("%w: invalid trusted proxy %q", autherr.ErrInvalidConfig, entry)
			}
		}
	}

	switch c.TrustedProxyHeader {
	case "", "X-Forwarded-For", "Forwarded":
	default:
		return fmt.Errorf("%w: invalid trusted proxy header %q", autherr.ErrInvalidConfig, c.TrustedProxyHeader)
	}

	return nil
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 33 || b > 126 || strings.IndexByte("()<>@,;:\"/[]?={}\\", b) >= 0 {
			return false
		}
	}
	return true
}

// ValidateGraphVersion reports whether version is an acceptable Facebook Graph
// API version: a lowercase "v" prefix followed by "<major>.<minor>", no leading
// zeros, and a major of at least 19. The empty string is rejected; callers that
// accept an unset version must default it to "v19.0" before validating. It is
// the single grammar shared by Config.Validate and the oauth Facebook adapter,
// so the two cannot drift; do not reimplement it.
func ValidateGraphVersion(version string) error {
	if !graphVersionRegex.MatchString(version) {
		return autherr.ErrOAuthGraphVersionInvalid
	}
	// Compare integers, not floats: float64 rounds a long fractional minor such as
	// 18.9999999999999999 up to 19.0. The minor never lifts the floor (it is always
	// >= 0) and is left unparsed, so an oversized minor cannot overflow into an accept.
	major, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
	n, err := strconv.Atoi(major)
	if err != nil || n < 19 {
		return autherr.ErrOAuthGraphVersionInvalid
	}

	return nil
}

func isCookiePath(s string) bool {
	if s == "" || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 32 || b >= 127 || b == ';' {
			return false
		}
	}
	return true
}

// Mounted route family (handler/handler.go). A cookie Path is sent per
// RFC 6265 path-match only to request paths it covers, so a narrow Path
// silently drops the cookie on the mounted family. "/auth" is the sole
// mount root, so "/auth" alone covers every cookie-bearing route;
// "GET /health" sets no cookie and is excluded.
var mountedPathPrefixes = []string{"/auth"}

// EffectiveSessionCookiePath returns the path writers must emit for the
// session cookie: the configured path when it is valid and covers every
// mounted route, otherwise "/" (the DefaultConfig value).
func EffectiveSessionCookiePath(c *Config) string {
	if c == nil {
		return "/"
	}
	return effectiveCookiePath(c.Session.CookiePath)
}

// EffectiveStateCookiePath is EffectiveSessionCookiePath for the OAuth
// state cookie.
func EffectiveStateCookiePath(c *Config) string {
	if c == nil {
		return "/"
	}
	return effectiveCookiePath(c.OAuth.StateCookiePath)
}

func effectiveCookiePath(path string) string {
	if !isCookiePath(path) || !cookiePathCoversMounts(path) {
		return "/"
	}
	return path
}

func cookiePathCoversMounts(path string) bool {
	for _, prefix := range mountedPathPrefixes {
		if !cookiePathMatches(path, prefix) {
			return false
		}
	}
	return true
}

func cookiePathMatches(path, requestPath string) bool {
	if path == requestPath {
		return true
	}
	if !strings.HasPrefix(requestPath, path) {
		return false
	}
	if strings.HasSuffix(path, "/") {
		return true
	}
	return len(requestPath) > len(path) &&
		requestPath[len(path)] == '/'
}

func isCookieDomain(s string) bool {
	if s == "" {
		return true
	}
	// Reject schemes, ports, paths, and control characters per RFC 6265 §4.1.1.
	if strings.ContainsAny(s, ":/\\ \t\r\n;?#@") {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 32 || b >= 127 {
			return false
		}
	}
	return true
}

var (
	dsnParamRegex        = regexp.MustCompile(`(?i)\b(host|dbname)\b\s*=\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\S+)`)
	graphVersionRegex    = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	urlSchemePrefixRegex = regexp.MustCompile(`^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//`)
	dsnSecretRegex       = regexp.MustCompile(`(?i)\b(password|pass|token|secret|api_key|apikey|sslpassword)\b(\s*=\s*)(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\S+)`)
	userinfoRegex        = regexp.MustCompile(`://([^:]+):([^@]+)@`)
	mysqlUserinfoRegex   = regexp.MustCompile(`(^|[^\w/])([a-zA-Z0-9_\-\.]+):(.+)@((?:[a-zA-Z0-9_-]+)\([^\)]+\)|[a-zA-Z0-9_\-\.]*\/|$)`)
	tenantGUIDRegex      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tenantDomainRegex    = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)
)

// isMicrosoftTenantRef reports whether tenant is a GUID or domain name.
// Callers must lowercase tenant first; named authorities are handled separately.
func isMicrosoftTenantRef(tenant string) bool {
	return tenantGUIDRegex.MatchString(tenant) || tenantDomainRegex.MatchString(tenant)
}

// normalizeMicrosoftTenant lowercases and trims tenant, then rejects anything
// that is not a named authority, GUID, or domain. Empty is returned unchanged so
// a typed-empty section can inherit the map tenant; the enabled-provider tenant
// requirement is enforced separately, after the merge.
func normalizeMicrosoftTenant(tenant string) (string, error) {
	tenant = strings.ToLower(strings.TrimSpace(tenant))
	switch tenant {
	case "", "common", "organizations", "consumers":
		return tenant, nil
	}
	if !isMicrosoftTenantRef(tenant) {
		return "", autherr.WrapOverride(autherr.ErrOAuthTenantInvalid, autherr.CodeInvalidConfig, "oauth microsoft tenant is invalid: "+tenant)
	}
	return tenant, nil
}

func isSecretParam(k string) bool {
	switch strings.ToLower(k) {
	case "password", "pass", "token", "secret", "api_key", "apikey", "sslpassword", "access_token", "client_secret", "auth_token":
		return true
	default:
		return false
	}
}

// RedactURL masks sensitive credentials in a database or connection URL.
func RedactURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	if u, err := url.Parse(rawURL); err == nil && u.Scheme != "" && strings.Contains(rawURL, "://") {
		var redacted bool
		if u.User != nil {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
			redacted = true
		}
		if u.RawQuery != "" {
			q := u.Query()
			var queryRedacted bool
			for k := range q {
				if isSecretParam(k) {
					q.Set(k, "REDACTED")
					queryRedacted = true
				}
			}
			if queryRedacted {
				u.RawQuery = q.Encode()
				redacted = true
			}
		}
		if redacted {
			return u.String()
		}
		return rawURL
	}

	// Check MySQL DSN format (handles passwords containing '@')
	if redacted, ok := RedactMySQLDSN(rawURL); ok {
		return redacted
	}

	// Fallback for non-standard connection strings or DSNs containing passwords/secrets
	cleaned := dsnSecretRegex.ReplaceAllString(rawURL, "${1}${2}REDACTED")
	cleaned = userinfoRegex.ReplaceAllString(cleaned, "://${1}:REDACTED@")
	cleaned = mysqlUserinfoRegex.ReplaceAllString(cleaned, "${1}${2}:REDACTED@${4}")
	return cleaned
}

// LogValue implements slog.LogValuer to ensure DatabaseURL and sensitive secrets are masked.
func (c Config) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("database_url", RedactURL(c.DatabaseURL)),
		slog.String("base_url", c.BaseURL),
		slog.String("migrations_path", c.MigrationsPath),
		slog.Int("max_open_conns", c.MaxOpenConns),
		slog.Int("max_idle_conns", c.MaxIdleConns),
		slog.Duration("conn_max_lifetime", c.ConnMaxLifetime),
		slog.Duration("conn_max_idle_time", c.ConnMaxIdleTime),
		slog.String("session_cookie_name", c.Session.CookieName),
		slog.String("session_cookie_domain", c.Session.CookieDomain),
		slog.String("session_cookie_path", c.Session.CookiePath),
		slog.Bool("session_cookie_secure", !c.Session.DisableSessionCookieSecure),
		slog.Int("session_cookie_samesite", int(c.Session.CookieSameSite)),
		slog.Duration("session_idle_timeout", c.Session.IdleTimeout),
		slog.Duration("session_absolute_max_age", c.Session.AbsoluteMaxAge),
		slog.String("csrf_cookie_name", c.CSRF.CookieName),
		slog.String("csrf_header_name", c.CSRF.HeaderName),
		slog.Any("webauthn", c.WebAuthn.LogValue()),
		slog.Any("magic_link", c.MagicLink.LogValue()),
	}
	if len(c.OAuth.Providers) > 0 {
		oauthAttrs := make([]slog.Attr, 0, len(c.OAuth.Providers))
		for name, provider := range c.OAuth.Providers {
			oauthAttrs = append(oauthAttrs, slog.Any(name, provider.LogValue()))
		}
		attrs = append(attrs, slog.Attr{
			Key:   "oauth",
			Value: slog.GroupValue(oauthAttrs...),
		})
	}
	return slog.GroupValue(attrs...)
}

// String implements fmt.Stringer to ensure DatabaseURL and sensitive secrets are masked when formatted.
func (c Config) String() string {
	return fmt.Sprintf("Config{DatabaseURL: %s, BaseURL: %s, MigrationsPath: %s, MaxOpenConns: %d, MaxIdleConns: %d}",
		RedactURL(c.DatabaseURL), c.BaseURL, c.MigrationsPath, c.MaxOpenConns, c.MaxIdleConns)
}

// GoString implements fmt.GoStringer so %#v masks DatabaseURL and every nested
// secret-bearing section.
func (c Config) GoString() string { return "config." + c.String() }
