package issuer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// preAuthorizedCodeKey computes the legacy v0.93.0 lookup key. It also serves
// development issuers configured without offer storage keys.
func preAuthorizedCodeKey(owner, code string) string {
	h := sha256.New()
	for _, part := range []string{owner, code} {
		// Length-prefixed, so no two pairs hash alike.
		_, _ = fmt.Fprintf(h, "%d:%s", len(part), part) // a hash.Hash never fails to write
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// txCodeHash computes the v0.93.0 Transaction Code verifier for legacy rows.
// The protected format uses a shared server secret in offerCodeKeys.
func txCodeHash(code, txCode string) string {
	if txCode == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(code))
	mac.Write([]byte(txCode)) // a hash.Hash never fails to write
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
