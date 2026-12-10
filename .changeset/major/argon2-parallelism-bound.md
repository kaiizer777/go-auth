Argon2id parallelism is now capped at 16 in config validation, matching the limit hashing enforces, so larger values are rejected at startup instead of failing on the first password hash.
