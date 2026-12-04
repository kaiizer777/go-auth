// Package nilcheck provides reflection-backed nil detection for interface values.
package nilcheck

import "reflect"

// IsNil reports whether v is nil or holds a nil chan, func, interface, map, pointer, or slice.
func IsNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}
