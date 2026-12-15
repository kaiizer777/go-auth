Profile handler responses now carry `Cache-Control: no-store`, including unauthenticated, validation, service-error, and rate-limit responses, so profile data is never stored by shared caches.
