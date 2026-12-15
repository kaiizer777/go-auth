The default handler chain now recovers panics from handlers and returns the generic internal-error response instead of dropping the connection (#202).
