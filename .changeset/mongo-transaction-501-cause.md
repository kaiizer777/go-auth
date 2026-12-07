---
"go-auth": patch
---

Move MongoDB driver error details in `MongoStore.Transaction` 501 `CodeTransactionUnsupported` responses from `Error.message` to `Error.cause`.
