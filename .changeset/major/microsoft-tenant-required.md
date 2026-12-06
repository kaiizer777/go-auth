Microsoft OAuth must now name a tenant. An enabled Microsoft provider with an
empty tenant fails validation instead of silently defaulting to `common`; set
`common`, `organizations`, `consumers`, a tenant GUID, or a tenant domain to keep
the provider. Note that naming `common` or `organizations` with an empty
`TrustedTenants` trusts every tenant that authority admits, including personal
accounts for `common`.
