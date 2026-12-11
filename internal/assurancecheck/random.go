package assurancecheck

import (
	"crypto/rand"
	"io"
)

// Random uses the system cryptographic random source when the caller omits one.
func Random(r io.Reader) io.Reader {
	if r == nil {
		return rand.Reader
	}
	return r
}
