package certchain_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/idfoundry/oid4vcgo/internal/certchain"
)

func TestDerivedIdentifiersForP256(t *testing.T) {
	curve := elliptic.P256()
	der, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy})
	if err != nil {
		t.Fatal(err)
	}
	ids := certchain.DerivedKeyIdentifiers(&x509.Certificate{RawSubjectPublicKeyInfo: der})
	if len(ids) != 2 || hex.EncodeToString(ids[0]) != "b467a3999eb5efa671de0032f08a9c9e5efda0e1" ||
		hex.EncodeToString(ids[1]) != "698bea63dc44a344663ff1429aea10842df27b6b" {
		t.Fatalf("unexpected RFC 5280 and RFC 7093 identifiers: %x", ids)
	}
}
