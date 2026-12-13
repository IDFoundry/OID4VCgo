package issuer

import (
	"encoding/base64"
	"io"
)

// randomID generates an opaque value for a stateful c_nonce, a pre-authorized
// offer code or a credential identifier minted during token exchange.
func randomID(random io.Reader, n int) (string, error) {
	raw := make([]byte, n)
	if _, err := io.ReadFull(random, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
