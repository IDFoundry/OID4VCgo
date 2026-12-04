package hkdf

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// Key derives length bytes of output keying material from ikm/salt/info
// in one call: Expand(Extract(salt, ikm), info, length).
func Key(salt, ikm, info []byte, length int) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("hkdf: length must be positive, got %d", length)
	}
	return hkdf.Key(sha256.New, ikm, salt, string(info), length)
}
