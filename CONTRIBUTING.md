# Contributing to go-auth

Thank you for contributing to `go-auth`!

## Architectural Rules (Strict)

> [!IMPORTANT]
> **No implementation logic in root.** Root contains only the public facade (`goauth.go`). All logic lives in subpackages. PRs that add non-facade `.go` files to root will be asked to relocate them.

- Package root is strictly reserved for the public facade and high-level configuration.
- Domain logic, cryptographic helpers, session handling, database adapters, and plugin modules must reside in their respective subpackages.

## Development Workflow

1. **Multi-Module Workspace Setup**:
   - The repository contains four Go modules: `.`, `db/gorm`, `db/mongo`, and `tests`.
   - For local multi-module editing across submodules, copy `go.work.example` to `go.work` (gitignored):
     ```bash
     cp go.work.example go.work
     ```
   - CI always runs with `GOWORK=off` to verify each module's `go.mod` / `go.sum` in isolation.

2. **Branching**:
   - Create a feature or fix branch from `main` (e.g. `feat/my-feature` or `fix/issue-description`).
   - Do not commit directly to `main`.

3. **Code Quality & Formatting**:
   - All Go code must be formatted using `gofmt`:
     ```bash
     gofmt -s -w .
     ```
   - Lint checks must pass cleanly with `golangci-lint` in each module (`.`, `db/gorm`, `db/mongo`, `tests`):
     ```bash
     GOWORK=off golangci-lint run
     (cd db/gorm && GOWORK=off golangci-lint run)
     (cd db/mongo && GOWORK=off golangci-lint run)
     (cd tests && GOWORK=off golangci-lint run)
     ```
   - Ensure all modules build and pass tests in isolation (`GOWORK=off`):
     ```bash
     GOWORK=off go test -race ./...
     (cd db/gorm && GOWORK=off go test -race ./...)
     (cd db/mongo && GOWORK=off go test -race ./...)
     (cd tests && GOWORK=off go test -race ./...)
     ```
   - Cross-backend integration and E2E suites live in `tests/` under build tags:
     ```bash
     (cd tests && GOWORK=off TEST_DATABASE_URL=... go test -race -tags=integration ./integration/...)
     (cd tests && GOWORK=off DATABASE_URL=... go test -race -tags=e2e ./e2e/...)
     ```
   - The live MongoDB tests are compiled only under the `mongodb` build tag in `db/mongo` and
     need a running server:
     ```bash
     # POSIX shells
     (cd db/mongo && GOWORK=off TEST_MONGO_URI=mongodb://localhost:27017 go test -tags=mongodb ./...)

     # PowerShell (Windows)
     Push-Location db/mongo; $env:GOWORK="off"; $env:TEST_MONGO_URI="mongodb://localhost:27017"; go test -tags=mongodb ./...; Pop-Location
     ```
     That build fails when `TEST_MONGO_URI` is unset instead of skipping. CI runs
     it against a `mongo:7` service.

4. **Multi-Module Release Tags**:
   - Root module releases use `vX.Y.Z`.
   - Adapter submodules use prefixed tags: `db/gorm/vX.Y.Z` and `db/mongo/vX.Y.Z`.
   - Release sequence: after tagging the root `vX.Y.Z`, bump the committed root require in `db/gorm/go.mod` and `db/mongo/go.mod` to `vX.Y.Z` (keep the local `replace` for development), then verify the published adapters before tagging them:
     ```bash
     go run ./scripts/verify-published-adapters vX.Y.Z
     ```
   - The verifier copies each adapter outside the repository, drops only the root `replace` in the copy, asserts the committed require exactly equals `vX.Y.Z`, and only then builds with `GOWORK=off -mod=mod` against the tagged root. It never rewrites the require in the copy, so a mismatch fails before any build.
   - This replace-free build is a release-time step only, never a PR check. Only after it passes, tag the adapters.

5. **Changesets & Release Notes**:
   - Every user-visible change ships with a short entry in `.changeset/`, in the bucket matching its impact:
     - `.changeset/major/` — breaking changes
     - `.changeset/minor/` — new features
     - `.changeset/patch/` — fixes
   - Drop one Markdown file per change, named after the branch or issue (e.g. `.changeset/minor/oauth-pkce.md`). One or two sentences on what changed for users, not how it was implemented:
     ```markdown
     Add PKCE support to the OAuth 2.0 authorization code flow.
     ```
   - Do not edit `CHANGELOG.md` by hand for unreleased work. At release time the entries are compiled into a dated section and deleted:
     ```bash
     go run scripts/release.go v0.4.0
     ```

6. **Submitting a Pull Request**:
   - Write clear, concise commit messages.
   - Open a PR against `main` explaining the changes and linking relevant issues.
   - Include a `.changeset/` entry for every user-visible change.
   - PRs must adhere to the architectural rule mentioned above.

## Code of Conduct

All contributors and participants are expected to adhere to our [Code of Conduct](CODE_OF_CONDUCT.md).

