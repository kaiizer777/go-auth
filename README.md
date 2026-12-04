<div align="center">

# 🔐 GO-Auth

**Batteries-Included, Type-Safe, Zero-Spaghetti Auth For Full-Stack GO Apps.**

<p>
  <a href="https://pkg.go.dev/github.com/kaiizer777/go-auth">
    <img src="https://img.shields.io/badge/go-reference-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go Reference" />
  </a>
  <a href="https://github.com/kaiizer777/go-auth/blob/main/go.mod">
    <img src="https://img.shields.io/github/go-mod/go-version/kaiizer777/go-auth?style=flat-square&color=00ADD8" alt="Go Version" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="License: MIT" />
  </a>
</p>

<sub>
  <a href="https://pkg.go.dev/github.com/kaiizer777/go-auth"><strong>Docs</strong></a> •
  <a href="CHANGELOG.md">Changelog</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SECURITY.md">Security</a>
</sub>

</div>

<br />

## ⚡ Why `GO-Auth`?

| Feature | What you get |
| :--- | :--- |
| **OAuth 2.0 Providers** | **Google**, **GitHub**, **Apple**, **Microsoft**, **Discord**, **Facebook**, **X**, plus custom `oauth.Provider` |
| **Zero Root Bloat** | `goauth.go` is purely a clean facade (`NewWithStore`, `Config`) — zero circular imports. |
| **Plug & Play** | Swap DBs (`Postgres`, `MySQL`, `MongoDB`, or custom `db.Store`), rate limiters, or email dispatchers freely. |
| **Security-First** | Encrypted OAuth tokens, sealed TOTP 2FA secrets, CSRF middleware & transactional email claims. |
| **Framework-Agnostic** | Clean `handler/` adapters that drop straight into standard `net/http` or your router. |

> [!NOTE]
> Go <1.26 automatically switches the toolchain to `go1.26.11` on the first build.

> 🚀 **Road to `v1.0.0` :** Core auth, OAuth, and 2FA flows are tested and ready to build with. We're in the final polish stretch before locking public Go interfaces for `v1.0.0`.

## 🚀 Install

```bash
go get github.com/kaiizer777/go-auth@v0.3.0
go get github.com/kaiizer777/go-auth/db/gorm@v0.3.0
```

## Quickstart (`goauth.NewWithStore` + `gormstore`)

```go
package main

import (
	"log"
	"net/http"

	goauth "github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/config"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
)

func main() {
	cfg := config.DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.DatabaseType = config.DatabaseTypePostgres
	cfg.DatabaseURL = "postgres://user:pass@localhost:5432/app?sslmode=disable"
	cfg.SessionCookieDomain = "example.com"

	if err := cfg.Validate(); err != nil {
		log.Fatal(err)
	}

	gormDB, err := gormstore.Connect(cfg)
	if err != nil {
		log.Fatal(err)
	}
	store, err := gormstore.New(gormDB)
	if err != nil {
		log.Fatal(err)
	}

	auth, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	log.Fatal(http.ListenAndServe(":8080", auth.Handler))
}
```

## Custom `db.Store`

Implement `db.Store` and pass it directly to `goauth.NewWithStore`:

```go
var customStore db.Store // your implementation of db.Store

auth, err := goauth.NewWithStore(customStore, cfg)
if err != nil {
	log.Fatal(err)
}
defer auth.Close()
```

## Custom `oauth.Provider`

Implement `oauth.Provider` and register it with `goauth.WithOAuthProvider`:

```go
type customProvider struct{}

func (p *customProvider) ID() string { return "custom" }
func (p *customProvider) AuthURL(state, codeChallenge string) string {
	return "https://idp.example.com/authorize?state=" + state + "&code_challenge=" + codeChallenge
}
func (p *customProvider) ExchangeCode(ctx context.Context, code, codeVerifier string) (*oauth.OAuthToken, error) {
	return &oauth.OAuthToken{AccessToken: "access-token"}, nil
}
func (p *customProvider) FetchUserInfo(ctx context.Context, tokens *oauth.OAuthToken) (*oauth.OAuthUser, error) {
	return &oauth.OAuthUser{ProviderUserID: "sub-123", Email: "user@example.com", EmailVerified: true}, nil
}

// Placeholder values only — replace with cryptographically random secrets in production.
cfg.OAuth.StateSecret = "replace-with-32-byte-oauth-state-secret!"
cfg.OAuth.TokenKEK = "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32-byte base64 key
auth, err := goauth.NewWithStore(store, cfg, goauth.WithOAuthProvider(&customProvider{}))
```

## Error Handling (`errors.Is` / `errors.As`)

```go
if errors.Is(err, autherr.ErrInvalidCredentials) {
	// handle invalid login credentials
}

var appErr *autherr.Error
if errors.As(err, &appErr) {
	log.Printf("auth error code=%s status=%d", appErr.Code(), appErr.HTTPStatus())
}
```
