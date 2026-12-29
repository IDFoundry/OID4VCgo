package conformancecert

import (
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// PIDProvider is the legal person GeneratePIDProviderCertificates
// issues certificates for, as the subject names it (ETSI EN 319 412-3
// §4.2.1).
type PIDProvider struct {
	// Country is the two-letter code of the country it's established in.
	Country string
	// Organization is its full registered name, and OrganizationID an
	// identifier other than that name, such as NTRFR-123456789.
	Organization   string
	OrganizationID string
	// ContactURI goes in both certificates' Issuer Alternative Name.
	ContactURI string
	// CRLURI and CAIssuersURI are where the CA's CRL and its
	// certificate are published. The CRL's must be http or ldap (ETSI
	// EN 319 412-2 §4.3.11), the certificate's http or https.
	CRLURI       string
	CAIssuersURI string
}

var (
	organizationIdentifierOID = asn1.ObjectIdentifier{2, 5, 4, 97}
	// qcStatementsOID is RFC 3739 §3.2.6's extension, qcTypeOID ETSI
	// EN 319 412-5 §4.2.3's id-etsi-qcs-QcType statement, and
	// qcTypePIDOID the id-etsi-qct-pid type ETSI TS 119 412-6 Annex A
	// defines for a PID Provider.
	qcStatementsOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	qcTypeOID       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
	qcTypePIDOID    = asn1.ObjectIdentifier{0, 4, 0, 194126, 1, 1}
)

// testCertificatePolicy is the certificate policy the certificates
// name, under the arc ITU-T X.660 reserves for examples: a CA names its
// own.
var testCertificatePolicy = []uint64{2, 999, 1}

// GeneratePIDProviderCertificates builds an IACA and a Document Signer
// for an EU PID Provider's mdocs, meeting ETSI TS 119 412-6 V1.2.1
// clause 4 on top of what GenerateMdocIACA and
// GenerateMdocDocumentSigner do: subjects naming a legal person, a
// certificate policy, the QcType statement for a PID Provider, where
// the CA's certificate is published, and a CRL distribution point over
// http.
//
// The Document Signer's extended key usage isn't critical, against
// ISO/IEC 18013-5 Annex B Table B.3. ETSI allows a critical one
// (PID-4.1-02, by RFC 5280 §4.2.1.12), but walt.id's Verifier2 refuses
// it.
func GeneratePIDProviderCertificates(p PIDProvider) (iacaPEM, dsKeyPEM, dsCertPEM string, err error) {
	name := func(commonName string) pkix.Name {
		return pkix.Name{
			Country: []string{p.Country}, Organization: []string{p.Organization}, CommonName: commonName,
			ExtraNames: []pkix.AttributeTypeAndValue{{Type: organizationIdentifierOID, Value: p.OrganizationID}},
		}
	}
	iacaCert, iacaKey, iacaPEM, _, err := generateMdocIACA(name(p.Organization+" IACA"), p.ContactURI)
	if err != nil {
		return "", "", "", fmt.Errorf("iaca: %w", err)
	}
	dsKeyPEM, dsCertPEM, err = pidProviderDocumentSigner(p, name(p.Organization+" PID signer"), iacaCert, iacaKey)
	if err != nil {
		return "", "", "", fmt.Errorf("document signer: %w", err)
	}
	return iacaPEM, dsKeyPEM, dsCertPEM, nil
}

func pidProviderDocumentSigner(p PIDProvider, subject pkix.Name, iacaCert *x509.Certificate, iacaKey *ecdsa.PrivateKey) (keyPEM, certPEM string, err error) {
	policy, err := x509.OIDFromInts(testCertificatePolicy)
	if err != nil {
		return "", "", err
	}
	qcStatements, err := qcTypeExtension(qcTypePIDOID)
	if err != nil {
		return "", "", err
	}
	_, keyPEM, certPEM, err = generateMdocDocumentSigner(&x509.Certificate{
		Subject:               subject,
		CRLDistributionPoints: []string{p.CRLURI},
		IssuingCertificateURL: []string{p.CAIssuersURI},
		Policies:              []x509.OID{policy},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{mdlDocumentSigningKeyPurpose},
		ExtraExtensions:       []pkix.Extension{qcStatements},
	}, p.ContactURI, iacaCert, iacaKey)
	return keyPEM, certPEM, err
}

// qcTypeExtension is a qcStatements extension with one statement,
// QcType, naming qcType.
func qcTypeExtension(qcType asn1.ObjectIdentifier) (pkix.Extension, error) {
	type qcStatement struct {
		ID   asn1.ObjectIdentifier
		Info []asn1.ObjectIdentifier
	}
	der, err := asn1.Marshal([]qcStatement{{ID: qcTypeOID, Info: []asn1.ObjectIdentifier{qcType}}})
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshal qcStatements: %w", err)
	}
	return pkix.Extension{Id: qcStatementsOID, Value: der}, nil
}
