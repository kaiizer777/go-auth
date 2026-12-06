Bound at-capacity key eviction in `Limiter.Allow` to O(1) probes with zero heap allocations, failing closed for new keys when no expired slot is available.
