### Fixed
OAuth state replay protection no longer evicts consumed tokens under flood: once the consumed-state map is full of unexpired entries, new logins are rejected until entries expire instead of silently re-admitting a consumed token.
