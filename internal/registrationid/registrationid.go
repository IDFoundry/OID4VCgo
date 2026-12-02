// Package registrationid derives the identifiers shared by the Wallet
// Provider's instance stores. The key belongs to one store or tenant.
package registrationid

import (
	"crypto/hmac"
	"crypto/sha256"
)

// Digests returns an independent identifier for each credential used at
// registration. The two namespaces cannot collide for identical input.
func Digests(secret []byte, thumbprint, credentialID string) [][sha256.Size]byte {
	digest := func(kind, value string) [sha256.Size]byte {
		h := hmac.New(sha256.New, secret)
		h.Write([]byte(kind))
		h.Write([]byte{0})
		h.Write([]byte(value))
		return [sha256.Size]byte(h.Sum(nil))
	}
	out := [][sha256.Size]byte{digest("registration key", thumbprint)}
	if credentialID != "" {
		out = append(out, digest("evidence credential", credentialID))
	}
	return out
}
