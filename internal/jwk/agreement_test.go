package jwk

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

// A key agreement key on P-256, P-384 or P-521 is the JWK of the
// signing key type's same point, with the same RFC 7638 thumbprint, and
// parses back to that point.
func TestMarshalAgreementKeys(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		agreement, err := key.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		want, err := Marshal(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Marshal(agreement)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want || got.Crv != name || got.D != "" {
			t.Errorf("%s: an agreement key marshals as %+v, its signing form as %+v", name, got, want)
		}
		a, errA := Thumbprint(agreement)
		b, errB := Thumbprint(&key.PublicKey)
		if errA != nil || errB != nil || string(a) != string(b) {
			t.Errorf("%s: thumbprints %x (%v) and %x (%v) differ", name, a, errA, b, errB)
		}
		back, err := got.PublicKey()
		if err != nil || !key.PublicKey.Equal(back) {
			t.Errorf("%s: the JWK parses back as %v, %v", name, back, err)
		}
	}
}

// Only the EC curves have a JWK here: X25519 has none, and a nil key
// is refused, not dereferenced.
func TestMarshalRefusesOtherAgreementKeys(t *testing.T) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Marshal(x.PublicKey()); err == nil {
		t.Errorf("an X25519 key marshalled as %+v", got)
	}
	if got, err := Marshal((*ecdh.PublicKey)(nil)); err == nil {
		t.Errorf("a nil key marshalled as %+v", got)
	}
	if _, err := Thumbprint(x.PublicKey()); err == nil {
		t.Error("an X25519 key has a thumbprint")
	}
}
