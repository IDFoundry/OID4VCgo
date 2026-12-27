package issuer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// preAuthorizedCodeKey computes the lookup key of a development Issuer
// configured without offer storage keys. With them, offerCodeKeys does.
func preAuthorizedCodeKey(owner, code string) string {
	h := sha256.New()
	for _, part := range []string{owner, code} {
		// Length-prefixed, so no two pairs hash alike.
		_, _ = fmt.Fprintf(h, "%d:%s", len(part), part) // a hash.Hash never fails to write
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// txCodeHash computes the Transaction Code verifier of a development
// Issuer configured without offer storage keys. With them, offerCodeKeys
// keys it with one instead.
func txCodeHash(code, txCode string) string {
	if txCode == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(code))
	mac.Write([]byte(txCode)) // a hash.Hash never fails to write
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
