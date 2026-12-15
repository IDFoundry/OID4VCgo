package wallet

import (
	"crypto/x509"
	"os"
	"testing"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

// The expected identifier is OpenSSL's SHA-256 of the fixed DER
// certificate, encoded as unpadded base64url (OpenID4VP section 5.9.3).
func TestCertificateClientIDKnownAnswer(t *testing.T) {
	der, err := os.ReadFile("testdata/client-id.der")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	const want = "x509_hash:z9pXDTjVys9Y48vUzfsyC4v3ZsAvL8pSQwCMd9JmVdY"
	if got := x509HashClientID(cert); got != want {
		t.Errorf("wallet client ID = %q, want %q", got, want)
	}
	if got := verifier.ClientIDForCertificate(cert); got != want {
		t.Errorf("verifier client ID = %q, want %q", got, want)
	}
}
