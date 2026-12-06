`DefaultConfig()` now requires email verification for password login: an account
must verify its address before a correct password can create a session. The
previous behaviour is preserved by setting `RequireEmailVerification` to `false`;
that value is honored, and validation logs a warning because the zero value also
means `false`.

Activation and password reset links complete their exchange in JavaScript: the
token is read from the URL fragment by a same-origin script, and there is no
server-rendered fallback. Consumers serving clients without JavaScript must build
their own POST UI for `POST /auth/verify` and `POST /auth/password/reset`, or
keep `RequireEmailVerification` false, because such clients can neither activate
an account nor reset its password.

Microsoft OAuth must now name a tenant. An enabled Microsoft provider with an
empty tenant fails validation instead of silently defaulting to `common`; set
`common`, `organizations`, `consumers`, a tenant GUID, or a tenant domain to keep
the provider. Note that naming `common` or `organizations` with an empty
`TrustedTenants` trusts every tenant that authority admits, including personal
accounts for `common`.

`SessionCookieSecure=false` remains supported for plain-HTTP local development.
It removes `Secure` from the session cookie (issue, rotation, logout), the CSRF
cookie (issue, rotation, clearing), and the OAuth state cookie on GET-redirect
flows; a state cookie that resolves to `SameSite=None` (Apple `form_post`) keeps
`Secure`. That is unsafe anywhere except localhost.
