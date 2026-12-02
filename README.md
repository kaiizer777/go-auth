# **Go-Auth** — A composable, modular authentication library for Go.

[![Go Reference](https://pkg.go.dev/badge/github.com/kaiizer777/go-auth.svg)](https://pkg.go.dev/github.com/kaiizer777/go-auth)
[![Go Report Card](https://goreportcard.com/badge/github.com/kaiizer777/go-auth)](https://goreportcard.com/report/github.com/kaiizer777/go-auth)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> [!WARNING]
> **Status: Early development —**
> APIs and interfaces are undergoing initial design and scaffolding.

---

## Project Structure

`go-auth` strictly enforces separation between the public API facade and internal subsystem logic.

```
go-auth/
├── goauth.go                         # Root facade (NewWithStore, Config entrypoint only)
├── auth/                             # Core authentication service
├── session/                          # Session lifecycle & cookie handling
├── crypto/                           # Hashing, token generation & constant-time crypto
├── db/                               # Backend-agnostic Store interfaces & domain models
│   ├── gorm/                         # SQL submodule (Postgres, MySQL, SQLite via GORM)
│   └── mongo/                        # MongoDB submodule
├── oauth/                            # OAuth2 & OIDC core logic
│   └── providers/                    # Individual OAuth provider implementations
├── totp/                             # RFC 6238 TOTP two-factor authentication
├── ratelimit/                        # Rate limiting interfaces & implementations
├── handler/                          # HTTP handlers & middleware
├── tests/                            # Cross-backend matrix, integration, security & e2e submodule
└── docs/                             # Project documentation
```

### Why this layout?
1. **Zero Logic in Root**: The project root only contains `goauth.go`, serving as the clean public entry point. This eliminates package circular dependencies and prevents the root package from becoming an unmaintainable catch-all.
2. **Modular Subpackages**: Callers can import specific subsystems or plug custom implementations (e.g. custom database adapters or rate limiters) adhering to cleanly separated interfaces.

---

## Installation

Install the core library and only the database adapter submodule you need:

```bash
go get github.com/kaiizer777/go-auth

# SQL adapter (PostgreSQL, MySQL, SQLite via GORM)
go get github.com/kaiizer777/go-auth/db/gorm

# MongoDB adapter
go get github.com/kaiizer777/go-auth/db/mongo
```

Wire the store into `goauth.NewWithStore`:

```go
database, err := gormstore.Connect(cfg) // from github.com/kaiizer777/go-auth/db/gorm
if err != nil {
    return err
}
app, err := goauth.NewWithStore(gormstore.New(database), cfg)
```

---

## Contributing

Please review [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, code style, and architectural boundaries.
All contributors are expected to uphold the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## License

This project is licensed under the [MIT License](LICENSE).
