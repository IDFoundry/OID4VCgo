// Package clocks reads oid4vci.Clock values that may be nil, and
// builds the fixed ones a check reads once per operation.
package clocks

import (
	"reflect"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// Now is clock's reading, or the system clock's for a nil clock.
func Now(clock oid4vci.Clock) time.Time {
	if clock == nil {
		return time.Now()
	}
	return clock.Now()
}

// Fixed is a Clock that always reads at: an operation reads its clock
// once and checks everything at that instant.
func Fixed(at time.Time) oid4vci.Clock {
	return oid4vci.ClockFunc(func() time.Time { return at })
}

// Func adapts f to a Clock, nil for a nil f, so that an adapter passing
// an optional function on never produces a typed nil Clock, which
// would panic when read.
func Func(f func() time.Time) oid4vci.Clock {
	if f == nil {
		return nil
	}
	return oid4vci.ClockFunc(f)
}

// IsNil reports whether clock is nil, or holds a nil function or
// pointer implementation, which reading would panic on.
func IsNil(clock oid4vci.Clock) bool {
	if clock == nil {
		return true
	}
	v := reflect.ValueOf(clock)
	return (v.Kind() == reflect.Func || v.Kind() == reflect.Pointer) && v.IsNil()
}
