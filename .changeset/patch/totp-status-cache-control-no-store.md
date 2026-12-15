TOTP status responses now carry `Cache-Control: no-store`, including unauthenticated, nil-service, and service-error responses, so second-factor state is never stored by shared caches.
