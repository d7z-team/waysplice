// Package sets compares unordered configuration values.
package sets

import (
	"maps"
	"slices"
)

// Equal compares the members of two lists, ignoring order and repetition.
func Equal[T comparable](a, b []T) bool {
	if slices.Equal(a, b) {
		return true
	}
	members := func(values []T) map[T]struct{} {
		set := make(map[T]struct{}, len(values))
		for _, v := range values {
			set[v] = struct{}{}
		}
		return set
	}
	return maps.Equal(members(a), members(b))
}
