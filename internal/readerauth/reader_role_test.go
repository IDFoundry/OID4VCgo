package readerauth

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestReaderCertificatePurposes(t *testing.T) {
	ca, key := testcert.CA(t, "reader CA")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, tc := range []struct {
		name  string
		cert  x509.Certificate
		valid bool
	}{
		{"unspecified", x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, true},
		{"reader", x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{certchain.ReaderAuthenticationEKU()}}, true},
		{"generic document signer", x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{certchain.GenericDocumentSignerEKU()}}, false},
		{"document signer", x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{certchain.MDLDocumentSignerEKU()}}, false},
		{"TLS only", x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, _ := testcert.Issue(t, &tc.cert, ca, key)
			_, err := VerifyTrust(t.Context(), [][]byte{leaf.Raw}, Trust{Roots: roots})
			if (err == nil) != tc.valid {
				t.Fatalf("VerifyTrust: %v", err)
			}
		})
	}
}
