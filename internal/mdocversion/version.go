// Package mdocversion checks compatible versions of ISO mdoc structures.
package mdocversion

import "strings"

// Supported reports whether v is major version 1 with a numeric minor version.
func Supported(v string) bool {
	minor, ok := strings.CutPrefix(v, "1.")
	if !ok || minor == "" || (len(minor) > 1 && minor[0] == '0') {
		return false
	}
	for _, digit := range minor {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}
