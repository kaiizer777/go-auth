# Security defaults

Three settings choose the restrictive path in `config.DefaultConfig()`. Two of
them can be relaxed to a weaker but still valid mode; each relaxed value logs a
warning at validation (`Validate` and `ValidateForExternalStore`). The third is
validated instead: an enabled Microsoft provider must name its tenant. This page
records what the shipped default protects and exactly what an opt-out gives up.

## Email verification

`RequireEmailVerification` defaults to `true`. While it is true, password login
for an unverified address fails with the same generic `401
INVALID_CREDENTIALS` (`autherr.ErrInvalidCredentials`) as a wrong password or
an unknown account, so no caller can distinguish a correct-but-unverified
password from a wrong one. The field gates password login only; OAuth never
consults it. Merging a provider identity into an existing local account, or
explicitly linking one to a signed-in user, requires provider attestation of the
address. Plain registration is not gated that way: an unverified provider
address may create an account, and the user and link rows carry the provider's
verified flag as-is. An already-linked identity signs in without a fresh email
check, except that a link stored unverified with an address is invalidated once
the address is proved locally through verification or password reset, or claimed
by a verified provider identity.

Setting it to `false` is the supported opt-out. The value is honored as given:
validation never rejects it and never converts it back to `true`. Because `false`
is also the zero value, a warning is logged on every validated config that has it
off, naming that password login is permitted before the address is verified.
That warning is the only marker: a `config.Config{...}` literal that omits the
field is indistinguishable from an explicit `false`, so build from
`DefaultConfig()` (or set the field yourself) when the gate should stay on.

The default does not make unverified accounts safe on its own. It decides only
whether a correct password can mint a session before verification. It does not
stop an unverified account from being taken over through signup against its
address; that write path is closed separately (signup is a no-op for an address
that already has an account, so local recovery goes through email verification or
password reset). Keep both behaviours in mind: turning the gate off re-opens
unverified password login, but it is not the only limit on account takeover.

## Microsoft Entra ID tenant

An enabled Microsoft provider must name its tenant. An empty effective tenant
fails validation with `autherr.ErrOAuthTenantRequired` (`CodeInvalidConfig`);
`common` is no longer assumed. The error is reported after credential and state
secret validation, so a provider that is also missing its client ID, secret,
redirect URL, or the OAuth state secret reports that problem first.

Accepted tenant values, case-insensitively and with surrounding whitespace
trimmed:

- `common` — any work, school, or personal Microsoft account whose issuer matches
  that tenant.
- `organizations` — work and school accounts only.
- `consumers` — personal accounts only.
- a tenant GUID or a tenant domain (for example `contoso.onmicrosoft.com`) — pins
  exactly one tenant.

The tenant can be set on the typed `OAuth.Microsoft` section or on
`OAuth.Providers["microsoft"]`. A typed section with an empty tenant inherits a
tenant supplied by the map entry, and a non-empty typed tenant wins over the map.
A provider disabled on either surface needs no tenant.

`TrustedTenants` is separate from the tenant authority, and an empty allowlist
means no allowlist: every tenant the authority admits stays trusted. Naming
`common` or `organizations` with an empty `TrustedTenants` therefore trusts every
tenant that authority admits, which for `common` includes all personal and
work/school tenants. Populate `TrustedTenants` to restrict admission. The
allowlist only decides tenant admission; it is never email attestation. Whether a
provider's email counts as verified is a separate signal (`xms_edov` / `nOauth`).

Constructing `oauth.NewMicrosoftProvider` directly bypasses this check and still
defaults an empty tenant to `common`. Configuration that goes through
`Config.Validate` is the supported surface.

## Session cookies

`SessionCookieSecure` defaults to `true`. With it true, the session cookie, the
CSRF double-submit cookie, and the OAuth state cookie are issued with the
`Secure` attribute, so browsers send them only over TLS.

Setting it to `false` drops `Secure` from the session cookie (issue, rotation,
and logout), the CSRF cookie (issue, rotation, and clearing), and the OAuth
state cookie that carries the state token, OIDC nonce, and PKCE verifier on
GET-redirect flows. The exception is a state cookie that resolves to
`SameSite=None` — always the case for Apple's `form_post`, and for every
provider when `OAuth.StateCookieSameSite` is `None` — because `None` forces
`Secure` back on regardless of this setting. Browsers then send the rest over
plain HTTP, and anyone observing the network path can read and replay the
session cookie, reconstruct the CSRF pair, and read the state cookie's signed
payload. HSTS does not help: it is only emitted over TLS and cannot protect a
request that is already cleartext. Keep the value `false` only for plain-HTTP
development on localhost. Validation still accepts it and logs a warning.

`SessionCookieSameSite=None` still requires `SessionCookieSecure=true`; the
combination is a hard validation error (`autherr.ErrSessionSameSiteNoneInsecure`)
and cannot be relaxed through this setting. The session cookie is always
`HttpOnly`; the CSRF cookie is readable by JavaScript by design, because the
double-submit scheme needs the page to echo it.

## Operator checklist

- Build configuration from `config.DefaultConfig()`.
- Keep `RequireEmailVerification` true, and deliver the verification link to
  users; password login stays blocked until the address is verified. Activation
  and password reset both complete their exchange in JavaScript
  (`docs/email-links.md`), and the library ships no server-rendered fallback. If
  you serve clients without JavaScript, the only remedy for both flows is your
  own POST UI for `POST /auth/verify` and `POST /auth/password/reset`;
  `RequireEmailVerification=false` removes only the activation requirement and
  leaves password reset without a completion path.
- Set a Microsoft tenant explicitly: a GUID or domain for single-tenant apps, or
  `common` / `organizations` together with a populated `TrustedTenants`.
- Keep `SessionCookieSecure` true everywhere except plain-HTTP localhost.
- Read the startup warnings: each one names a weakened default that is still in
  effect.
