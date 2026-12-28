package oid4vci_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"reflect"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// TestNewEncryptionJWK_AgreementKey: a recipient key held as a key
// agreement key is the encryption JWK of the same point held as an
// *ecdsa.PublicKey.
func TestNewEncryptionJWK_AgreementKey(t *testing.T) {
	signingForm, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agreement, err := signingForm.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := oid4vci.NewEncryptionJWK(&signingForm.PublicKey, "req-1", oid4vci.ECDHES)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oid4vci.NewEncryptionJWK(agreement, "req-1", oid4vci.ECDHES)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || got.Kty != "EC" || got.Crv != "P-256" || got.Use != "enc" || got.Alg != oid4vci.ECDHES || got.Kid != "req-1" {
		t.Errorf("an agreement key's JWK is %+v, its signing form's %+v", got, want)
	}
}

// TestNewEncryptionJWK_RefusesOtherAgreementKeys: only a P-256 key is
// an ECDH-ES recipient here.
func TestNewEncryptionJWK_RefusesOtherAgreementKeys(t *testing.T) {
	keys := map[string]*ecdh.PublicKey{"no": nil}
	for name, curve := range map[string]ecdh.Curve{"a P-384": ecdh.P384(), "a P-521": ecdh.P521(), "an X25519": ecdh.X25519()} {
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = key.PublicKey()
	}
	for name, key := range keys {
		if got, err := oid4vci.NewEncryptionJWK(key, "req-1", oid4vci.ECDHES); err == nil {
			t.Errorf("%s key: built %+v", name, got)
		}
	}
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := oid4vci.NewEncryptionJWK(p256.PublicKey(), "", oid4vci.ECDHES); err == nil {
		t.Errorf("no kid: built %+v", got)
	}
	if got, err := oid4vci.NewEncryptionJWK(p256.PublicKey(), "req-1", "ECDH-ES+A256KW"); err == nil {
		t.Errorf("another alg: built %+v", got)
	}
}
