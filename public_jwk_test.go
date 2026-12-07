package oid4vci_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
)

func TestPublicJWKHelpers(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := oid4vci.NewEncryptionJWK(&priv.PublicKey, "recipient", oid4vci.ECDHES)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Kid != "recipient" || entry.Alg != oid4vci.ECDHES || entry.Use != "enc" {
		t.Fatal("incorrect recipient metadata")
	}
	wire, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oid4vci.ParsePublicJWK(wire)
	if err != nil || !priv.PublicKey.Equal(got) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := oid4vci.NewEncryptionJWK(&priv.PublicKey, "", oid4vci.ECDHES); err == nil {
		t.Error("accepted an empty kid")
	}
	for _, member := range []string{`"d":"private"`, `"d":null`, `"D":""`, `"d":"","d":""`} {
		input := string(wire[:len(wire)-1]) + "," + member + "}"
		if _, err := oid4vci.ParsePublicJWK([]byte(input)); err == nil {
			t.Errorf("accepted private or ambiguous member %s", member)
		}
	}
	for _, c := range []struct {
		name string
		key  any
		alg  oid4vci.JWEAlg
	}{
		{"typed nil", (*ecdsa.PublicKey)(nil), oid4vci.ECDHES},
		{"incomplete point", &ecdsa.PublicKey{Curve: elliptic.P256()}, oid4vci.ECDHES},
		{"signing key", ed25519.PublicKey{}, oid4vci.ECDHES},
		{"algorithm", &priv.PublicKey, "other"},
	} {
		if _, err := oid4vci.NewEncryptionJWK(c.key, "recipient", c.alg); err == nil {
			t.Errorf("accepted %s", c.name)
		}
	}
}
