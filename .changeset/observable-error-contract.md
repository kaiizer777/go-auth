---
"go-auth": major
---

Preserve `appErr.code` on 500 responses in `autherr.WriteJSON` while masking `message` to `"internal server error"`, and emit constant HTTP status text for non-500 responses.
