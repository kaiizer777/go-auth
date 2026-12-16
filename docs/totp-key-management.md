# TOTP secret key management

New TOTP secrets are stored as keyring envelopes:
`{"v":1,"alg":"A256GCM","kid":"…","n":"…","ct":"…"}` sealed with AES-256-GCM
under the active key, bound by additional data to the owning user id and the
fixed field label `encrypted_secret`. An envelope sealed for one user cannot be
opened for another, only the ring entry named by its kid opens it, and an
envelope written for a different domain (an OAuth token, say) never authenticates
here. Non-envelope blobs never open; see "Stored format" below.

## Configuration

Both fields live under `TOTP`, and either one wires two-factor authentication up.
A surface that is configured but unusable never becomes a silent 2FA-less login;
where it surfaces depends on how the service is built (see below).

| Field | Meaning |
|---|---|
| `EncryptionKey` | 64 hex characters (32 bytes). The legacy single key. |
| `Keyring` | `kid:base64key[,kid:base64key…]`, the same grammar as `OAuth.TokenKEK`. The first entry encrypts, every entry decrypts. |

They combine into a single ring at construction: the configured keyring first,
then the hex key under the fixed kid `legacy`. That entry is decryption-only when
a `Keyring` precedes it; with no `Keyring`, it is the ring head and encrypts as
well. Consequences:

- `EncryptionKey` only — the hex key is the ring head, so it encrypts new rows
  and reads every envelope that key sealed.
- `Keyring` + `EncryptionKey` — new writes use the ring head, the old key still
  opens every envelope sealed under `legacy`. This is the rotation path.
- `Keyring` only - the ring head encrypts. A non-envelope row never opens,
  regardless of which keys are in the ring; the sweep below aborts loudly on a
  row it cannot open instead of leaving it behind.

`legacy` is a reserved kid. A `Keyring` that already defines it, combined with a
non-empty `EncryptionKey`, composes a duplicate entry: `Config.Validate` rejects
it with `ErrTOTPKeyringInvalid`, while a service built straight from that
`TOTPConfig` cannot initialize its crypto (see below). Give the pre-existing key
a different kid and list it in `Keyring` instead. A `Keyring` that defines
`legacy` with no `EncryptionKey` set composes no duplicate and is accepted.

An unusable key surface fails fast at construction on both paths:

- Through `Config.Validate` (or `Config.ValidateForExternalStore`, called by
  `goauth.NewWithStore` before the TOTP service is constructed) — an unusable composed
  ring (one that does not parse, or that collides with the reserved `legacy` kid)
  returns `ErrTOTPKeyringInvalid` (or `ErrTOTPEncryptionKeyInvalid` for an
  invalid hex key) before any service exists.
- `totp.NewServiceWithStore` — called directly with a `db.Store`, `config.TOTPConfig`,
  and Argon2 `crypto.HashParams` — validates `store`, the crypto configuration, and the
  backup-code hash parameters synchronously and returns `(Service, error)`. A `nil`
  store returns `CodeDatabaseError`, and an empty or unusable `TOTPConfig` key
  surface or invalid Argon2 hash parameters returns a `CodeInvalidConfig` error
  wrapping the underlying error rather than constructing a degraded service.

## Stored format

The only stored format is the envelope above. A blob is accepted only when it
parses as an envelope, names a kid present in the ring, fits the size caps, and
authenticates under the additional data for its owner and field. Anything else
fails closed:

- A blob that is not a well-formed envelope is refused with an authentication
  failure for every owner and field, even when it was sealed with a key that is
  still in the ring outside the envelope. There is no fallback read path and no
  migration path for such rows: they cannot verify a code, confirm an
  enrolment, or be rewrapped, so affected users must re-enrol.
- An envelope over the 4096-byte cap, and any blob larger than that cap, is
  refused as oversized before authentication.
- An envelope naming a kid that is not in the ring is refused as an unknown key
  id. Removing a key therefore locks out the envelopes sealed under it;
  restoring the key makes them readable again.

## Rewrapping (key rotation)

`totp.RewrapSecrets(ctx, store, cfg, logger)` rewrites every row that is not
sealed under the active key and returns how many rows it changed. It is an
explicit call — there is no startup hook and no config flag.

- **Order matters.** Run it only once every instance of the fleet runs a binary
  that can read envelopes. A rewrapped row is unreadable to an older binary, so
  rolling back after a partial sweep locks out the users it already migrated.
  Deploy the whole fleet first, then rewrap.
- Resumable and idempotent: every row is opened, a readable row already on the
  active kid is skipped without a write, each row commits on its own, and a
  re-run re-opens and skips migrated rows. There is no checkpoint table; the
  data is the progress. Opening before skipping is what keeps a corrupt blob
  that merely claims the active kid from being counted as migrated.
- Per-row compare-and-swap: the ciphertext and the `secret_kid` hint are written
  by one conditional statement — `UPDATE … WHERE id = ? AND encrypted_secret = ?`
  on the SQL stores, a single filtered update on MongoDB. A concurrent enrolment
  that replaces the row makes the swap miss, and the sweep skips that row rather
  than overwriting a newer secret.
- A row no ring key can open, including a non-envelope row, aborts the run. That
  row is a future lockout, so it surfaces immediately, together with the number
  of rows already rewritten and the failing owner. Rows the run already
  migrated stay migrated and readable.

Both enabled and pending enrolments are swept: a pending row is a future login
path.

## Schema

Migration `000013` adds `totp_secrets.secret_kid VARCHAR(32) NOT NULL DEFAULT ''`
in both dialects. The column is a non-authoritative hint, never a format tag and
never consulted on the read path: `''` means unknown, which covers every row
written before the column existed and every row an enrolment writes. The sweep
writes the kid it sealed under in the same statement as the ciphertext, and it
decides whether a row still needs rewriting from the kid inside the envelope, not
from this column. It is deliberately not part of `db.TOTPSecret`, so a
down-migrated database (column dropped) keeps serving every read and write; only
the sweep selects the column and fails loudly without it. `000013` contains no
key material, no ciphertext and no data `UPDATE`.
