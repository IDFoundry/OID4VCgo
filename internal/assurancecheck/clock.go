// Package assurancecheck contains production checks shared across protocol roles.
package assurancecheck

import (
	"errors"
	"time"
)

// Clock returns one reading for an operation. In production, compare a
// supplied clock to the host unless the deployment explicitly manages a
// corrected time source. The tolerance is independent of token clock skew.
func Clock(read func() time.Time, production, allowOffset bool) (time.Time, error) {
	if read == nil {
		return time.Now(), nil
	}
	now := read()
	if production {
		offset := time.Since(now)
		if now.IsZero() || (!allowOffset && (offset > time.Minute || offset < -time.Minute)) {
			return time.Time{}, errors.New("production clock must report the current time within one minute of the host, or use an explicitly configured corrected clock")
		}
	}
	return now, nil
}
