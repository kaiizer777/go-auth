// Package handler provides pure HTTP routing, handlers, and middleware for
// authentication, session management, OAuth callbacks, and TOTP two-factor
// flows. It does not construct services, rate limiters, or background
// goroutines; nil optional services leave routes unmounted and nil limiters
// leave endpoints unthrottled.
package handler
