package certchain_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/certchain"
)

func TestDerivedIdentifiersForP256(t *testing.T) {
	// The P-256 base point, as an uncompressed point.
	params := elliptic.P256().Params()
	point := append([]byte{4}, params.Gx.FillBytes(make([]byte, 32))...)
	point = append(point, params.Gy.FillBytes(make([]byte, 32))...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	ids := certchain.DerivedKeyIdentifiers(&x509.Certificate{RawSubjectPublicKeyInfo: der})
	if len(ids) != 2 || hex.EncodeToString(ids[0]) != "b467a3999eb5efa671de0032f08a9c9e5efda0e1" ||
		hex.EncodeToString(ids[1]) != "698bea63dc44a344663ff1429aea10842df27b6b" {
		t.Fatalf("unexpected RFC 5280 and RFC 7093 identifiers: %x", ids)
	}
}
