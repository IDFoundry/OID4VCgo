package appattest

import "testing"

func TestPublishedExtensionOID(t *testing.T) {
	if !NonceExtensionOID.Equal(nonceExtensionOID) || &NonceExtensionOID[0] == &nonceExtensionOID[0] {
		t.Fatal("published OID must independently identify the verified extension")
	}
}
