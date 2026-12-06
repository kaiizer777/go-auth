# Changesets

Every user-visible change ships with a short Markdown summary in this directory.
Pick the bucket that matches the change:

- `major/` — breaking changes (`### Breaking Changes`)
- `minor/` — new features (`### Added`)
- `patch/` — fixes (`### Fixed`)

Drop one `.md` file per change before a release. Keep it to a sentence or two
describing what changed for users, not how it was implemented.

Every change gets its own file. A PR that introduces `n` user-visible changes
must include `n` changeset files; never combine several changes into one entry.

At release time the entries are compiled into a dated section of `CHANGELOG.md`
and the processed files are deleted:

```bash
go run scripts/release.go v0.4.0
```

Do not edit `CHANGELOG.md` by hand for unreleased work.
