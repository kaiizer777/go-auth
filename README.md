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
  <a href="openapi.yaml">OpenAPI</a> •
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
go get github.com/kaiizer777/go-auth@v0.5.0
go get github.com/kaiizer777/go-auth/db/gorm@v0.5.0
```

## 📖 Documentation

- [Configuration & Lifecycle Hooks Reference](docs/configuration.md)
- [OpenAPI Specification](openapi.yaml)
