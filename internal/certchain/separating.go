package certchain

import (
	"crypto/x509"
	"reflect"
)

// LeafPolicy is a leaf certificate policy: the chain-verified leaf and
// its verified paths (leaf first), as the library's LeafPolicy fields
// take them.
type LeafPolicy = func(leaf *x509.Certificate, chains [][]*x509.Certificate) error

// The defining packages register exported policies at init, before any
// construction checks. Custom functions require a caller declaration.
var knownRolePolicies = map[uintptr]bool{}

func RegisterNonSeparating(policy LeafPolicy) {
	knownRolePolicies[reflect.ValueOf(policy).Pointer()] = false
}

func RegisterSeparating(policy LeafPolicy) {
	knownRolePolicies[reflect.ValueOf(policy).Pointer()] = true
}

// SeparatesRoles reports whether a built-in or explicitly declared custom
// policy distinguishes a role under a shared anchor.
func SeparatesRoles(policy LeafPolicy, declared bool) bool {
	if policy == nil {
		return false
	}
	if separates, known := knownRolePolicies[reflect.ValueOf(policy).Pointer()]; known {
		return separates
	}
	return declared
}
