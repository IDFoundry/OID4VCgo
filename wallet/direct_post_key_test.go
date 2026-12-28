package wallet_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// TestBuildDirectPostResponse_RefusesAKeyNotOnP256: a response is
// encrypted with ECDH-ES to a P-256 key only (HAIP 1.0 §5), so a
// Verifier's key on another curve gets an error, never a response.
func TestBuildDirectPostResponse_RefusesAKeyNotOnP256(t *testing.T) {
	for name, curve := range map[string]ecdh.Curve{"P-384": ecdh.P384(), "P-521": ecdh.P521(), "X25519": ecdh.X25519()} {
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
			VPToken: map[string][]string{"q": {"presentation"}}, EncryptionKey: key.PublicKey(), EncryptionEnc: "A128GCM",
		}); err == nil {
			t.Errorf("%s: built a response: %q", name, got)
		}
		if got, err := wallet.BuildDirectPostErrorResponse(wallet.BuildDirectPostErrorResponseParams{
			Error: "access_denied", EncryptionKey: key.PublicKey(), EncryptionEnc: "A128GCM",
		}); err == nil {
			t.Errorf("%s: built an error response: %q", name, got)
		}
	}
}
