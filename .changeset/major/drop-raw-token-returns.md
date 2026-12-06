---
"go-auth": major
---

Remove raw verification and password reset token return values from `auth.Service.Signup` and `auth.Service.RequestPasswordReset`; tokens are delivered exclusively through the configured email dispatcher.
