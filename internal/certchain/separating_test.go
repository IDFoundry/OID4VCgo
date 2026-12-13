package certchain

import (
	"crypto/x509"
	"testing"
)

func acceptEveryLeafForTest(*x509.Certificate, [][]*x509.Certificate) error { return nil }

func init() { RegisterNonSeparating(acceptEveryLeafForTest) }

// A known opt-out has no separating role even when declared. A custom
// callback counts only after the caller explicitly declares its role.
func TestSeparatesRoles(t *testing.T) {
	custom := func(leaf *x509.Certificate, _ [][]*x509.Certificate) error {
		return CheckSigningLeaf("the certificate", leaf)
	}
	for _, tc := range []struct {
		name           string
		policy         LeafPolicy
		declared, want bool
	}{
		{"nil", nil, true, false},
		{"registered", acceptEveryLeafForTest, true, false},
		{"custom undeclared", custom, false, false},
		{"custom declared", custom, true, true},
	} {
		if got := SeparatesRoles(tc.policy, tc.declared); got != tc.want {
			t.Errorf("%s: SeparatesRoles = %t, want %t", tc.name, got, tc.want)
		}
	}
}
