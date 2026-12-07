---
"go-auth": patch
---

Equalize `RequestPasswordReset` unknown-email branch transaction work (row lock, token delete, token generation, and index lookup) with the known-email branch to reduce account-enumeration timing differences.
