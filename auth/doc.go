// Package auth implements core user authentication workflows including signup,
// login, logout, email verification, and password reset.
//
// Signup is not a recovery path. Registering an address that already exists,
// whether verified or unverified, is a silent no-op: it returns the same generic
// response as a new registration, and it never writes a password, bumps the
// credential version, purges OAuth links, deletes verification tokens or
// sessions, or re-sends verification mail. The original creator's credentials
// stay authoritative. Email verification and password reset are the only
// unauthenticated paths that prove the address locally, from the mailbox; a
// provider-attested identity can still take over an unclaimed placeholder (see
// package oauth). No users predate this contract, so there is no recovery
// experience to preserve, and refusing every unauthenticated write to an
// existing account keeps the smallest attack surface.
package auth
