// Package oauth implements the OAuth 2.0 / OpenID Connect login flow for the
// built-in providers (google, github, apple, microsoft, facebook, discord, x)
// and custom Provider implementations: authorization URL construction with PKCE
// (RFC 7636 S256 only), a signed single-use state cookie, code exchange,
// profile normalization, and account linking.
//
// State contract: a 32-byte CSPRNG token is signed with HMAC-SHA256 together
// with the PKCE verifier, provider slug, redirect target, and expiry.
// Validation enforces expiry, then provider binding, then single use, and
// clears the cookie before recording consumption, so a replayed callback never
// leaves a live cookie behind.
//
// Linking policy: a provider identity with a verified email links to an existing
// verified local account, creates a verified passwordless user when no local
// account exists, or fails with a conflict if it matches an unverified local
// account (pre-hijack defense) unless the local account is an unclaimed
// unverified placeholder for the same address, which is taken over cleanly.
// An unverified provider email never merges into
// or resolves an account by email; when a provider permits unverified links
// (such as Facebook without assert_email_verified), it creates an unverified
// link (oauth_accounts.verified = false) scoped to that account alone. An
// already-linked identity resolves its owner without an email, because
// providers such as Apple only return one on first consent.
//
// Link trust: every oauth_accounts row records whether the provider attested the
// address it carries. An unverified link may sign in the account it was created
// on, and only while that account still holds no proven credential; a password
// signup neither proves nor spends it, so the link survives. Once the owner
// proves the mailbox with an email verification or a password reset the link is
// deleted and refuses. Unverified links never merge, recover, or resolve an
// account by email, and ?link=true cannot persist an unattested address.
//
// Facebook attestation: Graph returns a primary address when the email
// permission is granted but documents no proof of ownership, so the adapter
// reports it EmailVerified=false unless the operator sets assert_email_verified,
// which states the app-review guarantee and unlocks the merge. The default is
// fail-closed: a non-empty Graph email never implies verification.
//
// Provider compatibility: Provider is unchanged and AuthCodeURLProvider is still
// optional. An OIDCProvider that does not implement it now receives the login
// nonce as a "nonce" query parameter on the URL returned by AuthURL, because the
// callback verifies the ID-token nonce for every OIDC provider. Adapters either
// tolerate the extra parameter (the OAuth 2.0 authorize endpoint ignores unknown
// parameters) or implement AuthCodeURL to control where the nonce is placed.
//
// The consumed-state record is process-local. A multi-replica deployment needs
// sticky routing per in-flight login or an external store; otherwise two
// replicas each accept the same state token once.
package oauth
