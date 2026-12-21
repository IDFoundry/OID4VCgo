package oid4vci_test

import (
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// An AgeLimit is unset (its zero value, and MaxAge(0)), a bound, or
// AnyAge: the accessors tell them apart, String names each for a
// message, and limits built the same way are equal.
func TestAgeLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		limit    oid4vci.AgeLimit
		duration time.Duration
		any      bool
		zero     bool
		str      string
	}{
		"zero value": {oid4vci.AgeLimit{}, 0, false, true, "unset"},
		"MaxAge(0)":  {oid4vci.MaxAge(0), 0, false, true, "unset"},
		"MaxAge":     {oid4vci.MaxAge(24 * time.Hour), 24 * time.Hour, false, false, "24h0m0s"},
		"negative":   {oid4vci.MaxAge(-time.Second), -time.Second, false, false, "-1s"},
		"AnyAge":     {oid4vci.AnyAge(), 0, true, false, "any"},
	} {
		l := tc.limit
		if l.Duration() != tc.duration || l.IsAny() != tc.any || l.IsZero() != tc.zero || l.String() != tc.str {
			t.Errorf("%s: Duration %s, IsAny %t, IsZero %t, String %q; want %s, %t, %t, %q",
				name, l.Duration(), l.IsAny(), l.IsZero(), l.String(), tc.duration, tc.any, tc.zero, tc.str)
		}
	}
	bounded, anyAge := oid4vci.MaxAge(time.Hour), oid4vci.AnyAge()
	if oid4vci.MaxAge(0) != (oid4vci.AgeLimit{}) || bounded != oid4vci.MaxAge(time.Hour) ||
		anyAge != oid4vci.AnyAge() || anyAge == bounded || anyAge == (oid4vci.AgeLimit{}) || bounded == (oid4vci.AgeLimit{}) {
		t.Error("limits built the same way must be equal, and only those")
	}
}
