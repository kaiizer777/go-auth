// Package handler provides pure HTTP routing, handlers, and middleware for
// authentication, session management, OAuth callbacks, and TOTP two-factor
// flows. It does not construct services, rate limiters, or background
// goroutines; GET /health is always mounted (returning unavailable when
// Pinger is nil), optional feature routes mount when their dependencies are
// provided (except OAuth routes also mount with an OAuthRegistry alone to
// surface wiring errors), and nil limiters leave endpoints unthrottled.
package handler
