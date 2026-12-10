package totp

import (
	"errors"
	"fmt"
	"testing"

	"github.com/kaiizer777/go-auth/autherr"
)

type fakeSQLStateError struct {
	code string
	msg  string
}

func (e fakeSQLStateError) Error() string    { return e.msg }
func (e fakeSQLStateError) SQLState() string { return e.code }

func TestIsTOTPReplayError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil error", err: nil, want: false},
		{name: "replayed sentinel", err: autherr.ErrTOTPCodeReplayed, want: true},
		{
			name: "wrapped replayed sentinel",
			err:  fmt.Errorf("record used code: %w", autherr.ErrTOTPCodeReplayed),
			want: true,
		},
		{name: "duplicate key sentinel", err: autherr.ErrDuplicateKey, want: true},
		{
			name: "wrapped duplicate key sentinel",
			err:  fmt.Errorf("record used code: %w", autherr.ErrDuplicateKey),
			want: true,
		},
		{
			name: "structured 23505",
			err:  fakeSQLStateError{code: "23505", msg: "driver reported conflict"},
			want: true,
		},
		{
			name: "wrapped structured 23505",
			err:  fmt.Errorf("record used code: %w", fakeSQLStateError{code: "23505", msg: "driver reported conflict"}),
			want: true,
		},
		{
			name: "mysql duplicate entry",
			err:  errors.New("Error 1062: Duplicate entry 'x' for key 'uq_totp_used_codes_user_code'"),
			want: true,
		},
		{
			name: "anchored mysql 1062 without phrase",
			err:  errors.New("Error 1062 (23000): conflict reported by driver"),
			want: true,
		},
		{
			name: "postgres duplicate key",
			err:  errors.New("ERROR: duplicate key value violates unique constraint (SQLSTATE 23505)"),
			want: true,
		},
		{
			name: "anchored postgres 23505 without phrase",
			err:  errors.New("ERROR: conflict (SQLSTATE 23505)"),
			want: true,
		},
		{
			name: "mongo e11000 duplicate key",
			err:  errors.New("E11000 duplicate key error collection: testdb.totp_used_codes index: uq_totp_used_codes_user_code dup key"),
			want: true,
		},
		{
			name: "anchored mongo e11000 without phrase",
			err:  errors.New("E11000: conflict"),
			want: true,
		},
		{
			name: "separator anchored mongo e11000 without phrase",
			err:  errors.New("wrapped: E11000: conflict"),
			want: true,
		},
		{
			name: "embedded then anchored e11000",
			err:  errors.New("archive11000: first failure; genuine E11000: conflict"),
			want: true,
		},
		{
			name: "sqlite unique constraint",
			err:  errors.New("UNIQUE constraint failed: totp_used_codes.user_id"),
			want: true,
		},
		{
			name: "embedded 1062 value",
			err:  errors.New("validation failed for '1062.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "embedded 11000 value",
			err:  errors.New("validation failed for '11000.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "embedded 23505 value",
			err:  errors.New("validation failed for '23505.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "embedded 23505 and already exists",
			err:  errors.New("cache entry '23505.user@example.com already exists'"),
			want: false,
		},
		{
			name: "embedded e11000 value",
			err:  errors.New("validation failed for 'e11000.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "embedded e11000 archive identifier",
			err:  errors.New("write failed: archive11000: unrelated failure"),
			want: false,
		},
		{
			name: "embedded e11000 x identifier",
			err:  errors.New("session xe11000: expired"),
			want: false,
		},
		{
			name: "embedded e11000 digit identifier",
			err:  errors.New("session 9e11000: expired"),
			want: false,
		},
		{
			name: "embedded e11000 underscore identifier",
			err:  errors.New("session _e11000: expired"),
			want: false,
		},
		{
			name: "embedded error 1062 x identifier",
			err:  errors.New("xerror 1062: unrelated failure"),
			want: false,
		},
		{
			name: "embedded sqlstate 23505 x identifier",
			err:  errors.New("xsqlstate 23505: unrelated failure"),
			want: false,
		},
		{
			name: "standalone 11000 duration",
			err:  errors.New("timeout after 11000 ms connecting to db"),
			want: false,
		},
		{
			name: "structured 23503",
			err:  fakeSQLStateError{code: "23503", msg: "driver reported conflict"},
			want: false,
		},
		{name: "connection reset", err: errors.New("connection reset by peer"), want: false},
		{name: "deadline exceeded", err: errors.New("database context deadline exceeded"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := isTOTPReplayError(tt.err); got != tt.want {
				t.Errorf("isTOTPReplayError() = %v; want %v", got, tt.want)
			}
		})
	}
}
