package dberror

import (
	"errors"
	"fmt"
	"testing"
)

type fakeSQLStateError struct {
	code string
	msg  string
}

func (e fakeSQLStateError) Error() string    { return e.msg }
func (e fakeSQLStateError) SQLState() string { return e.code }

func TestHasAnchoredDriverCode(t *testing.T) {
	tests := []struct {
		name   string
		msg    string
		needle string
		want   bool
	}{
		{name: "empty msg", msg: "", needle: "e11000", want: false},
		{name: "needle absent", msg: "connection reset by peer", needle: "e11000", want: false},
		{name: "needle at end of string", msg: "error 1062", needle: "error 1062", want: true},
		{name: "needle at start colon", msg: "e11000: conflict", needle: "e11000", want: true},
		{name: "space delimiter", msg: "error 1062 (23000): conflict", needle: "error 1062", want: true},
		{name: "open paren delimiter", msg: "conflict (sqlstate 23505(x))", needle: "sqlstate 23505", want: true},
		{name: "close paren delimiter", msg: "conflict (sqlstate 23505)", needle: "sqlstate 23505", want: true},
		{name: "comma delimiter", msg: "wrapped: e11000, conflict", needle: "e11000", want: true},
		{name: "letter prefix rejects", msg: "session xe11000: expired", needle: "e11000", want: false},
		{name: "digit prefix rejects", msg: "session 9e11000: expired", needle: "e11000", want: false},
		{name: "underscore prefix rejects", msg: "session _e11000: expired", needle: "e11000", want: false},
		{name: "embedded then genuine accepts", msg: "archive11000: first failure; genuine e11000: conflict", needle: "e11000", want: true},
		{name: "dot not delimiter", msg: "validation failed for 'e11000.user@example.com'", needle: "e11000", want: false},
		{name: "letter after needle rejects", msg: "error 1062x: unrelated", needle: "error 1062", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := HasAnchoredDriverCode(tt.msg, tt.needle); got != tt.want {
				t.Errorf("HasAnchoredDriverCode(%q, %q) = %v; want %v", tt.msg, tt.needle, got, tt.want)
			}
		})
	}
}

func TestHasSQLState(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code string
		want bool
	}{
		{name: "nil error", err: nil, code: "23505", want: false},
		{name: "structured match", err: fakeSQLStateError{code: "23505", msg: "driver reported conflict"}, code: "23505", want: true},
		{name: "wrapped structured match", err: fmt.Errorf("record: %w", fakeSQLStateError{code: "23505", msg: "driver reported conflict"}), code: "23505", want: true},
		{name: "wrong code", err: fakeSQLStateError{code: "23503", msg: "driver reported conflict"}, code: "23505", want: false},
		{name: "plain error", err: errors.New("driver reported conflict"), code: "23505", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := HasSQLState(tt.err, tt.code); got != tt.want {
				t.Errorf("HasSQLState(%v, %q) = %v; want %v", tt.err, tt.code, got, tt.want)
			}
		})
	}
}
