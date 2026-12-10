// Package totp implements RFC 6238 TOTP two-factor authentication.
//
// Secrets are sealed through the shared crypto envelope and bound by additional
// data to the owning user id and the `encrypted_secret` field, so an envelope
// only opens for the user and column it was written for. An envelope also names
// the kid that sealed it, and opens only while that key is in the ring.
//
// Blobs that are not envelopes never open, for any owner or field, even when
// they were sealed under a key that is still in the ring.
//
// Rollout order matters. Rewrap only once every instance runs a binary that can
// read envelopes: a rewrapped row is unreadable to an older binary, so rolling
// back after a partial sweep locks out the users it already migrated.
package totp
