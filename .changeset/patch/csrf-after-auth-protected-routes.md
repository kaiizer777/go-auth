Protected routes now authenticate before CSRF validation, so unauthenticated requests return the authentication failure instead of a CSRF error.
