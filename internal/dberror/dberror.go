// Package dberror provides shared driver-error classification helpers.
package dberror

import (
	"errors"
	"strings"
)

// sqlStateError is implemented by pgx's PgError; it lets the root module
// read a structured SQLSTATE without importing a driver.
type sqlStateError interface {
	SQLState() string
}

// HasSQLState reports whether err carries a structured SQLSTATE equal to code.
func HasSQLState(err error, code string) bool {
	if err == nil {
		return false
	}
	var se sqlStateError
	return errors.As(err, &se) && se.SQLState() == code
}

// HasAnchoredDriverCode reports whether msg (lowercased) contains needle
// beginning a token (start-of-string or a non-word preceding byte) and
// immediately followed by a driver-code delimiter or end-of-string.
// A dot (as in an embedded "1062.user@example.com" value) is not a delimiter.
func HasAnchoredDriverCode(msg, needle string) bool {
	for i := strings.Index(msg, needle); i >= 0; {
		hasLeftBoundary := i == 0
		if !hasLeftBoundary {
			c := msg[i-1]
			hasLeftBoundary = (c < 'a' || c > 'z') &&
				(c < 'A' || c > 'Z') &&
				(c < '0' || c > '9') &&
				c != '_'
		}
		if hasLeftBoundary {
			rest := msg[i+len(needle):]
			if rest == "" {
				return true
			}
			switch rest[0] {
			case ' ', '(', ')', ':', ',':
				return true
			}
		}
		next := strings.Index(msg[i+1:], needle)
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}
