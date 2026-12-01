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
  <a href="#"><strong>Docs</strong></a> •
  <a href="CHANGELOG.md">Changelog</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SECURITY.md">Security</a>
</sub>

</div>

<br />

> [!TIP]
> **Core codebase is complete.** The dedicated docs webapp with guides & live examples is currently in progress.

## ⚡ Why `GO-Auth`?

| Feature | What you get |
| :--- | :--- |
| ** OAuth 2.0 Providers** |**Google**, **GitHub**, **Apple**, Microsoft, Discord, Facebook, and X |
| **Zero Root Bloat** | `goauth.go` is purely a clean facade (`New`, `Config`) — zero circular imports. |
| **Plug & Play** | Swap DBs (`Postgres`, `MySQL`, `MongoDB`), rate limiters, or email providers freely. |
| **Security-First** | Encrypted OAuth tokens, sealed TOTP 2FA secrets, CSRF middleware & transactional email claims. |
| **Framework-Agnostic** | Clean `handler/` adapters that drop straight into standard `net/http` or your router. |

## 🚀 Install

```bash
go get github.com/kaiizer777/go-auth@v0.1.0
```

> [!NOTE]
> Go <1.26 automatically switches the toolchain to `go1.26.11` on the first build.
