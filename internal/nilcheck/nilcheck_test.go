package nilcheck

import "testing"

func TestIsNil(t *testing.T) {
	t.Parallel()

	var nilPtr *int
	var nilSlice []int
	var nilMap map[string]int
	var nilFunc func()
	var nilChan chan int
	var nilIface any
	nonNilInt := 1
	nonNilSlice := []int{}
	nonNilMap := map[string]int{}
	nonNilChan := make(chan int)
	nonNilFunc := func() {}
	type sample struct{ x int }
	var wrappedNilIface any = nilPtr

	tests := []struct {
		name string
		val  any
		want bool
	}{
		{name: "untyped nil", val: nil, want: true},
		{name: "nil interface var", val: nilIface, want: true},
		{name: "typed nil pointer", val: nilPtr, want: true},
		{name: "wrapped typed nil pointer", val: wrappedNilIface, want: true},
		{name: "typed nil slice", val: nilSlice, want: true},
		{name: "typed nil map", val: nilMap, want: true},
		{name: "typed nil func", val: nilFunc, want: true},
		{name: "typed nil chan", val: nilChan, want: true},
		{name: "non-nil pointer", val: &nonNilInt, want: false},
		{name: "empty non-nil slice", val: nonNilSlice, want: false},
		{name: "empty non-nil map", val: nonNilMap, want: false},
		{name: "non-nil func", val: nonNilFunc, want: false},
		{name: "non-nil chan", val: nonNilChan, want: false},
		{name: "zero int value", val: 0, want: false},
		{name: "empty string value", val: "", want: false},
		{name: "false bool value", val: false, want: false},
		{name: "zero struct value", val: sample{}, want: false},
		{name: "zero array value", val: [2]int{}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsNil(tt.val); got != tt.want {
				t.Fatalf("IsNil(%T) = %v, want %v", tt.val, got, tt.want)
			}
		})
	}
}
