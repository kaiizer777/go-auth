The quickstart API server now sets `WriteTimeout` (90s) and `IdleTimeout` (120s) alongside its existing read deadlines, bounding response writes and idle keep-alive connections.
