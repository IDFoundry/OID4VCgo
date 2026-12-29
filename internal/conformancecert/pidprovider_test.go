package conformancecert_test

import (
	"crypto/x509"
	"encoding/hex"
	"slices"
	"testing"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/conformancecert"
)

// TestGeneratePIDProviderCertificates checks the certificates against
// ETSI TS 119 412-6 V1.2.1 clause 4, and that OID4VCgo's own default
// Document Signer policy accepts them.
func TestGeneratePIDProviderCertificates(t *testing.T) {
	const crl, caIssuers = "http://example.com/iaca.crl", "http://example.com/iaca.cer"
	iacaPEM, _, dsPEM, err := conformancecert.GeneratePIDProviderCertificates(conformancecert.PIDProvider{
		Country: "FR", Organization: "Test PID Provider", OrganizationID: "NTRFR-123456789",
		ContactURI: "https://example.com/contact", CRLURI: crl, CAIssuersURI: caIssuers,
	})
	if err != nil {
		t.Fatal(err)
	}
	iaca, err := conformancecert.ParseCertificatePEM(iacaPEM)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := conformancecert.ParseCertificatePEM(dsPEM)
	if err != nil {
		t.Fatal(err)
	}

	checkIACABasicFields(t, iaca)
	checkIACAExtensions(t, iaca)
	checkLegalPerson(t, iaca)
	checkLegalPerson(t, ds)
	if ds.Subject.String() == ds.Issuer.String() {
		t.Errorf("the document signer's subject is its issuer's: %s", ds.Subject)
	}
	if err := ds.CheckSignatureFrom(iaca); err != nil {
		t.Errorf("document signer under the IACA: %v", err)
	}
	if ds.KeyUsage != x509.KeyUsageDigitalSignature || len(ds.SubjectKeyId) == 0 || !slices.Equal(ds.AuthorityKeyId, iaca.SubjectKeyId) {
		t.Errorf("key usage %v, subject key id %x, authority key id %x", ds.KeyUsage, ds.SubjectKeyId, ds.AuthorityKeyId)
	}
	if !slices.Equal(ds.CRLDistributionPoints, []string{crl}) || !slices.Equal(ds.IssuingCertificateURL, []string{caIssuers}) {
		t.Errorf("CRL at %v, CA certificate at %v", ds.CRLDistributionPoints, ds.IssuingCertificateURL)
	}
	if len(ds.Policies) != 1 {
		t.Errorf("certificate policies %v, want one", ds.Policies)
	}
	// SEQUENCE OF { id-etsi-qcs-QcType, SEQUENCE OF { id-etsi-qct-pid } }
	const wantStatements = "3015" + "3013" + "0606" + "04008e460106" + "3009" + "0607" + "04008bec4e0101"
	if ext, ok := findExtension(ds, "1.3.6.1.5.5.7.1.3"); !ok || hex.EncodeToString(ext.Value) != wantStatements {
		t.Errorf("qcStatements %x (present %t), want %s", ext.Value, ok, wantStatements)
	}
	for _, ext := range ds.Extensions {
		if critical := ext.Id.String() == "2.5.29.15"; ext.Critical != critical {
			t.Errorf("extension %s: critical = %t, want %t", ext.Id, ext.Critical, critical)
		}
	}
	if err := mdoc.DefaultDocumentSignerPolicy(ds, [][]*x509.Certificate{{ds, iaca}}); err != nil {
		t.Errorf("DefaultDocumentSignerPolicy: %v", err)
	}
}

// checkLegalPerson checks cert's subject has one of each attribute ETSI
// EN 319 412-3 §4.2.1 requires of a legal person.
func checkLegalPerson(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	count := map[string]int{}
	for _, name := range cert.Subject.Names {
		count[name.Type.String()]++
	}
	for attribute, oid := range map[string]string{
		"countryName": "2.5.4.6", "organizationName": "2.5.4.10", "organizationIdentifier": "2.5.4.97", "commonName": "2.5.4.3",
	} {
		if count[oid] != 1 {
			t.Errorf("%s: %d %s attributes, want 1", cert.Subject, count[oid], attribute)
		}
	}
}
