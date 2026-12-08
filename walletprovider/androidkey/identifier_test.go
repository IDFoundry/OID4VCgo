package androidkey

import "testing"

func TestPublishedExtensionOID(t *testing.T) {
	if !ExtensionOID.Equal(keyDescriptionOID) || &ExtensionOID[0] == &keyDescriptionOID[0] {
		t.Fatal("published OID must independently identify the verified extension")
	}
}
