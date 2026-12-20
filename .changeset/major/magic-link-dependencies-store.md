`magiclink.Dependencies` no longer has a separate token-store field; magic-link tokens are derived solely from `Store` and its transaction handle, so split-store setups are no longer supported.
