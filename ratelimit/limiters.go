package ratelimit

// RateLimiters carries the rate limiters used by the root Auth facade and the
// handler package. Each field is an independent limiter for one endpoint tier.
//
// A nil field means the library default limiter at the root layer and an
// unthrottled endpoint at the standalone handler layer. Each field needs its
// own limiter instance: assigning one instance to two fields merges the two
// buckets into one quota, so sharing is a caller decision that couples the
// endpoints. Caller-supplied limiters are caller-owned: Auth.Close does not
// close them and does not stop their cleanup goroutines.
type RateLimiters struct {
	Login             RateLimiter
	LoginIP           RateLimiter
	Signup            RateLimiter
	SignupIP          RateLimiter
	Reset             RateLimiter
	ResetIP           RateLimiter
	Resend            RateLimiter
	ResendIP          RateLimiter
	Profile           RateLimiter
	ProfileIP         RateLimiter
	Delete            RateLimiter
	DeleteIP          RateLimiter
	Session           RateLimiter
	SessionIP         RateLimiter
	Logout            RateLimiter
	LogoutIP          RateLimiter
	OAuthIP           RateLimiter
	TOTP              RateLimiter
	MagicLink         RateLimiter
	MagicLinkIP       RateLimiter
	PasskeyRegister   RateLimiter
	PasskeyRegisterIP RateLimiter
	Audit             RateLimiter
	AuditIP           RateLimiter
}
