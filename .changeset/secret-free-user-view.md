---
"go-auth": minor
---

Replace `*db.User` with `*db.UserView` on `auth.Service` (`Signup`, `Login`, `VerifyEmail`, `ResetPassword`) and `totp.Service` (`ConsumeChallengeToken`) so `PasswordHash` is never exposed on service return surfaces.
