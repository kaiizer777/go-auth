package oauth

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

func TestIsUniqueViolation_MySQL(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "ErrDuplicateKey domain error",
			err:  autherr.ErrDuplicateKey,
			want: true,
		},
		{
			name: "ErrOAuthAccountAlreadyLinked domain error",
			err:  autherr.ErrOAuthAccountAlreadyLinked,
			want: true,
		},
		{
			name: "raw error containing 1062",
			err:  errors.New("Error 1062: Duplicate entry 'a' for key 'PRIMARY'"),
			want: true,
		},
		{
			name: "raw error containing duplicate entry",
			err:  errors.New("duplicate entry detected in unique constraint"),
			want: true,
		},
		{
			name: "postgres 23505",
			err:  errors.New("ERROR: duplicate key value violates unique constraint (SQLSTATE 23505)"),
			want: true,
		},
		{
			name: "sqlite unique constraint failed",
			err:  errors.New("UNIQUE constraint failed: oauth_accounts.provider_id"),
			want: true,
		},
		{
			name: "unrelated error",
			err:  errors.New("connection reset by peer"),
			want: false,
		},
		{
			name: "value embeds 1062 in non-unique error",
			err:  errors.New("validation failed for '1062.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "value embeds 23505 in non-unique error",
			err:  errors.New("validation failed for '23505.user@example.com': invalid email"),
			want: false,
		},
		{
			name: "value embeds 23505 and already exists in non-unique error",
			err:  errors.New("cache entry '23505.user@example.com already exists'"),
			want: false,
		},
		{
			name: "foreign key detail embeds 23505 value",
			err:  errors.New("ERROR: insert or update violates foreign key constraint (SQLSTATE 23503) DETAIL: Key (email)=(23505.user@example.com) already exists."),
			want: false,
		},
		{
			name: "anchored mysql 1062 without duplicate phrase",
			err:  errors.New("Error 1062 (23000): conflict reported by driver"),
			want: true,
		},
		{
			name: "anchored pg 23505 without duplicate phrase",
			err:  errors.New("ERROR: conflict (SQLSTATE 23505)"),
			want: true,
		},
		{
			name: "structured pg 23505",
			err:  fakeSQLStateError{code: "23505", msg: "driver reported conflict"},
			want: true,
		},
		{
			name: "wrapped structured pg 23505",
			err:  fmt.Errorf("create user: %w", fakeSQLStateError{code: "23505", msg: "driver reported conflict"}),
			want: true,
		},
		{
			name: "structured pg 23503",
			err:  fakeSQLStateError{code: "23503", msg: "driver reported conflict"},
			want: false,
		},
		{
			name: "wrapped duplicate sentinel",
			err:  fmt.Errorf("create user: %w", autherr.ErrDuplicateKey),
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isUniqueViolation(tt.err)
			if got != tt.want {
				t.Errorf("isUniqueViolation() = %v; want %v", got, tt.want)
			}
		})
	}
}
