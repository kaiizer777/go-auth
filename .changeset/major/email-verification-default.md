`DefaultConfig()` now requires email verification for password login: an account
must verify its address before a correct password can create a session. The
previous behaviour is preserved by setting `RequireEmailVerification` to `false`;
that value is honored, and validation logs a warning because the zero value also
means `false`.
