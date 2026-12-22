// Package assurancecheck contains production checks shared across protocol roles.
package assurancecheck

import (
	"errors"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
)

// Clock returns one reading for an operation; a nil clock is the
// system's. In production, compare a supplied clock to the host unless
// the deployment explicitly manages a corrected time source. The
// tolerance is independent of token clock skew.
func Clock(clock oid4vci.Clock, production, allowOffset bool) (time.Time, error) {
	if clock == nil {
		return time.Now(), nil
	}
	now := clocks.Now(clock)
	if production {
		offset := time.Since(now)
		if now.IsZero() || (!allowOffset && (offset > time.Minute || offset < -time.Minute)) {
			return time.Time{}, errors.New("production clock must report the current time within one minute of the host, or use an explicitly configured corrected clock")
		}
	}
	return now, nil
}
