package wallet

import (
	"math"
	"testing"
	"time"
)

func TestPreAuthorizedTokenLifetime(t *testing.T) {
	for _, c := range []struct {
		wire     string
		lifetime time.Duration
		invalid  bool
	}{
		{`{}`, 0, false},
		{`{"expires_in":0}`, 0, false},
		{`{"expires_in":1}`, time.Second, false},
		{`{"expires_in":-1}`, 0, true},
		{`{"expires_in":9223372036854775807}`, time.Duration(math.MaxInt64/int64(time.Second)) * time.Second, false},
	} {
		got, err := decodeTokenResponse([]byte(c.wire))
		if (err != nil) != c.invalid || got.ExpiresIn != c.lifetime || got.HasExpiresIn != (c.lifetime > 0) {
			t.Errorf("%s: duration %v, present %t, error %v", c.wire, got.ExpiresIn, got.HasExpiresIn, err)
		}
	}
}
