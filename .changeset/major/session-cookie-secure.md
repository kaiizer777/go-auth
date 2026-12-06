`SessionCookieSecure=false` remains supported for plain-HTTP local development.
It removes `Secure` from the session cookie (issue, rotation, logout), the CSRF
cookie (issue, rotation, clearing), and the OAuth state cookie on GET-redirect
flows; a state cookie that resolves to `SameSite=None` (Apple `form_post`) keeps
`Secure`. That is unsafe anywhere except localhost.
