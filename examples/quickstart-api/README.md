# Quickstart API

A minimal single-file API using go-auth (`main.go`): Postgres, cookie
sessions, CSRF protection, and one protected route. Everything is wired
explicitly in that one file — read it top to bottom to see the setup.

## Run

```bash
cp .env.example .env
docker compose up --build
```

The API listens on `http://localhost:8080`. Check it is up:

```bash
curl http://localhost:8080/health
# {"status":"ok"}
```

Without Docker: run Postgres yourself, set `DATABASE_URL` to a
`localhost` URL in `.env` (host `localhost`, not `db`), then load
`.env` into your shell before running — `go run .` reads only the
process environment, not the file, so editing `.env` alone leaves
`DATABASE_URL` empty and startup fails. Sourcing loads every key
(`SESSION_COOKIE_SECURE`, `REQUIRE_EMAIL_VERIFICATION`, …), not just
`DATABASE_URL`:

```bash
cp .env.example .env   # then edit DATABASE_URL: @db:5432 -> @localhost:5432
set -a; . ./.env; set +a
go run .
```

## Try it with curl

State-changing requests need the double-submit CSRF flow: fetch
`GET /auth/csrf` first (it sets the `csrf_token` cookie and returns the
token in JSON), then send that token as the `X-CSRF-Token` header with
the same cookie jar. Use one jar (`-c`/`-b`) for the whole session.

```bash
BASE=http://localhost:8080
JAR=cookies.txt
rm -f "$JAR"

# 1. Fetch a CSRF token (sets the csrf_token cookie in the jar)
curl -s -c "$JAR" -b "$JAR" "$BASE/auth/csrf"
# {"csrf_token":"<64 hex chars>"}
CSRF=$(curl -s -c "$JAR" -b "$JAR" "$BASE/auth/csrf" | sed -E 's/.*"csrf_token":"([^"]+)".*/\1/')

# 2. Register
curl -s -c "$JAR" -b "$JAR" -X POST "$BASE/auth/signup" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
# {"message":"if this email is new, a verification link has been sent"}

# 3. Log in (sets the sid session cookie; response carries a NEW csrf_token)
curl -s -c "$JAR" -b "$JAR" -X POST "$BASE/auth/login" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
# {"message":"Login successful","user_id":"...","csrf_token":"<rotated>"}
CSRF=$(curl -s -c "$JAR" -b "$JAR" "$BASE/auth/csrf" | sed -E 's/.*"csrf_token":"([^"]+)".*/\1/')

# 4. Call the example's protected route
curl -s -b "$JAR" "$BASE/protected"
# {"message":"you are authenticated","user_id":"..."}

# 5. Rotate the session (there is no /refresh endpoint; rotation is it)
curl -s -c "$JAR" -b "$JAR" -X POST "$BASE/auth/session/rotate" \
  -H "X-CSRF-Token: $CSRF"
# {"message":"Session rotated successfully"}
CSRF=$(curl -s -c "$JAR" -b "$JAR" "$BASE/auth/csrf" | sed -E 's/.*"csrf_token":"([^"]+)".*/\1/')

# 6. Log out
curl -s -c "$JAR" -b "$JAR" -X POST "$BASE/auth/logout" \
  -H "X-CSRF-Token: $CSRF"
# {"message":"Logged out successfully"}
```

All routes also exist under `/api/auth/...` (e.g. `POST /api/auth/login`).

## Email verification

`REQUIRE_EMAIL_VERIFICATION=false` in `.env.example`, so step 3 works
immediately. Set it to `true` and login is blocked (same generic
invalid-credentials error as a wrong password) until the address is
verified. The example's dev email hooks log the token and a ready-made
link to the API stdout (`docker compose logs -f api`); verify with:

```bash
CSRF=$(curl -s -c "$JAR" -b "$JAR" "$BASE/auth/csrf" | sed -E 's/.*"csrf_token":"([^"]+)".*/\1/')
curl -s -c "$JAR" -b "$JAR" -X POST "$BASE/auth/verify" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" -d '{"token":"<token from the log>"}'
```

then log in again. In production, replace the logging hooks in
`main.go` with a real mailer.

## Gotchas

- **CSRF first, always.** Every POST needs a `GET /auth/csrf` fetch, the
  `csrf_token` cookie, and the matching `X-CSRF-Token` header. Login
  rotates the CSRF token — refetch (or read `csrf_token` from the login
  response) before the next POST.
- **Secure cookies over HTTP.** With the secure default
  (`SESSION_COOKIE_SECURE=true`), browsers and curl will not send the
  `sid`/`csrf_token` cookies back over plain `http://localhost`, and
  every request looks unauthenticated. Local dev sets it to `false`;
  production must serve HTTPS and keep it `true`.
- **Middleware order on your own routes:** CORS outside (so preflight
  `OPTIONS` short-circuits before auth), then CSRF, then RequireAuth
  inside — `handler.CORS(cfg)(app.CSRF(app.RequireAuth(handler)))`.
  `app.Handler`'s CORS covers only the library's `/auth/*` routes, not
  routes you add. Safe methods (GET) pass CSRF but still need a valid
  session inside RequireAuth.
- **Do not re-wrap `app.Handler`.** It already has CSRF, rate limiting,
  CORS, and security headers wired for `/auth/*` routes. Apply middleware
  only to routes you add yourself.
- **No refresh-token endpoint.** Sessions rotate via
  `POST /auth/session/rotate` (new `sid` cookie, old session revoked).
