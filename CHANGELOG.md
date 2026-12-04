# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.3.0] - 2026-12-05

### Added

#### Core authentication

- Password signup and sign-in with configurable policy, email verification, and
  password reset flows.
- Pluggable `db.Store` abstraction so the library works against any persistence
  layer.

#### OAuth 2.0 providers

- Authorization code flow for Google, GitHub, Microsoft, X, and Facebook, with
  tenant-scoped identity keys and provider-driven email verification.

#### Two-factor authentication

- TOTP enrollment, confirmation, verification, backup codes, and disable flows,
  with encrypted secret storage.

#### Middleware

- Session management, CSRF protection, and per-route rate limiting, each exposed
  as standalone middleware and wired into the high-level facade.

#### Database adapters

- `db/gorm` and `db/mongo` submodules providing ready-made `db.Store`
  implementations and their own schema/migration tooling.
