# Email verification and password reset links

## Link contract

`email.BuildVerificationURL(baseURL, token)` and `email.BuildResetURL(baseURL, token)`
emit the token in the URL fragment:

```
{baseURL}/auth/verify/email#token={token}
{baseURL}/auth/password/reset#token={token}
```

The exported signatures are unchanged; only the emitted format changed. The token
is query-escaped inside the fragment, and there is never a token in the path or
query string.

Fragments are not part of the HTTP request line, so the token does not reach the
server, access logs, proxy/CDN logs, or `Referer`. A mail client requests only
the path.

## Mounted routes

When the handler is constructed with an auth service, it mounts:

| Method | Path | Response |
| --- | --- | --- |
| `GET` | `/auth/verify/email` | static verification shell (HTML) |
| `GET` | `/auth/password/reset` | static reset shell (HTML) with a new-password form |
| `GET` | `/auth/email-link.js` | same-origin exchange script |

There are no `/api/auth/...` aliases for these routes, and no new POST routes.
The shells are identical for every token value, contain no token, and return
`Cache-Control: no-store`; the script asset is also `no-store` because its body
depends on the configured CSRF header name. `HEAD` is served by the same `GET`
patterns.

## Exchange flow

1. The page reads `#token=...` with `URLSearchParams` and immediately replaces
   the history entry with the pathname alone via `history.replaceState`, dropping
   both the fragment and any query string.
2. On a user gesture (button click for verification, form submit for reset), the
   script fetches `GET /auth/csrf` for a CSRF cookie/token pair.
3. It posts JSON to the existing `POST /auth/verify` or
   `POST /auth/password/reset`, with the configured CSRF header
   (default `X-CSRF-Token`). The reset POST carries `new_password` in the body;
   a password is never placed in the URL.
4. Only generic success or failure text is rendered. Response bodies (including
   `EMAIL_CLAIMED`) are not displayed, and the token is never echoed.

The GET leg has no side effects: it does not validate, consume, or log the
token, and nothing is submitted automatically. Link scanners and prefetchers
therefore cannot burn a single-use token. Token validation, expiry, single-use
consumption, and session invalidation stay in the existing service; the reset
POST keeps its existing rate limiting.

## Residual exposure

| Channel | Status | Mitigation |
| --- | --- | --- |
| Browser history | Until the script replaces the fragment | `history.replaceState` scrubs to the pathname before the exchange request; token TTL is 15–60 minutes (default 30) |
| Email message / mailbox provider | Present | Out of the library's control; short TTL and single use limit replay |
| Consumer-injected same-origin script | Until the fragment is replaced | Default CSP `default-src 'self'` blocks third-party scripts; any same-origin script the consumer injects runs with page privileges |
| Access logs, proxy/CDN logs, `Referer` | Eliminated | Fragments are client-only; `Referrer-Policy` remains `strict-origin-when-cross-origin` |

The shells are also covered by `X-Frame-Options: DENY` and the baseline
`Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`. The pages
use no inline script or style; the only script is the same-origin asset.

## Requirements and compatibility

- JavaScript is required. Without it, the shells render but cannot complete the
  exchange; there is no server-rendered fallback because that would put the
  token back in the request line.
- Legacy `?token=` links are not read. Links already in flight when this change
  deploys fail with the generic expired-link message and expire within the
  token TTL; no transitional fallback is kept.
- `POST /auth/verify`, `POST /auth/password/reset`,
  `POST /auth/password/reset-request`, and their `/api/auth/...` aliases keep
  their paths, request bodies, status codes, and response bodies.
- The exchange script honours a renamed `CSRFHeaderName`; the CSRF cookie name
  is handled by the browser.
