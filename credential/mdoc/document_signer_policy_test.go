package mdoc_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/registration"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// An OCSP signer, a certificate whose key usage doesn't allow digital
// signatures, or one whose extended key usage leaves out the mDL
// document signer's (a reader authentication certificate's, say),
// doesn't sign mdocs. By default neither does one without an extended
// key usage (a revocation list signer's, say, which ISO/IEC 18013-5
// 2nd-ed CD Annex B.1.7 lets go without), which LenientDocumentSignerPolicy
// accepts.
func TestDefaultDocumentSignerPolicy(t *testing.T) {
	readerAuth := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 6}
	for name, tc := range map[string]struct {
		cert          *x509.Certificate
		ok, lenientOK bool
	}{
		"no extensions":           {&x509.Certificate{}, false, true},
		"digitalSignature":        {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, false, true},
		"OCSP signer":             {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, false, false},
		"OCSP signer, no KU":      {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, false, false},
		"KU without digitalSig":   {&x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment}, false, false},
		"CRL signer KU":           {&x509.Certificate{KeyUsage: x509.KeyUsageCRLSign}, false, false},
		"another EKU with digSig": {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, false, false},
		"reader authentication":   {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{readerAuth}}, false, false},
		"mDL document signer":     {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU}}, true, true},
		"mDL DS and another EKU": {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU}}, true, true},
		"mDL DS and OCSP signer": {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU}}, false, false},
	} {
		if err := mdoc.DefaultDocumentSignerPolicy(tc.cert, nil); tc.ok != (err == nil) {
			t.Errorf("%s: %v, want ok %v", name, err, tc.ok)
		}
		if err := mdoc.LenientDocumentSignerPolicy(tc.cert, nil); tc.lenientOK != (err == nil) {
			t.Errorf("%s, lenient: %v, want ok %v", name, err, tc.lenientOK)
		}
	}
}

// DefaultDocumentSignerPolicy refuses a document signer whose every
// path runs through an intermediate CA whose extended key usage leaves
// out the mDL document signer's.
func TestDefaultDocumentSignerPolicy_Intermediate(t *testing.T) {
	ds := &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU}}
	root := &x509.Certificate{IsCA: true}
	ekuExtension := func(oid asn1.ObjectIdentifier) []byte {
		der, err := asn1.Marshal([]asn1.ObjectIdentifier{oid})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	readerCA := &x509.Certificate{IsCA: true, Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: ekuExtension(asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 6})}}}
	if err := mdoc.DefaultDocumentSignerPolicy(ds, [][]*x509.Certificate{{ds, readerCA, root}}); err == nil {
		t.Error("a document signer under a reader-only CA was accepted")
	}
	if err := mdoc.DefaultDocumentSignerPolicy(ds, [][]*x509.Certificate{{ds, readerCA, root}, {ds, root}}); err != nil {
		t.Errorf("a document signer with a path directly under the root: %v", err)
	}
}

func TestGenericDocumentSignerAtResolver(t *testing.T) {
	ca, caKey := testcert.CA(t, "IACA")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	generic := asn1.ObjectIdentifier{1, 0, 23220, 4, 1, 2}
	mdl := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}
	reader := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 6}
	for _, tc := range []struct {
		name               string
		leaf, intermediate []asn1.ObjectIdentifier
		strict, generic    bool
	}{
		{"mDL", []asn1.ObjectIdentifier{mdl}, nil, true, true},
		{"generic", []asn1.ObjectIdentifier{generic}, []asn1.ObjectIdentifier{generic}, false, true},
		{"incompatible path", []asn1.ObjectIdentifier{generic}, []asn1.ObjectIdentifier{mdl}, false, false},
		{"two leaf purposes", []asn1.ObjectIdentifier{mdl, generic}, []asn1.ObjectIdentifier{generic}, false, true},
		{"reader", []asn1.ObjectIdentifier{reader}, nil, false, false},
		{"no purpose", nil, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intermediate, key := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "issuing CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, UnknownExtKeyUsage: tc.intermediate}, ca, caKey)
			leaf, _ := testcert.Issue(t, &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: tc.leaf}, intermediate, key)
			r := verifier.X5ChainIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}
			path := [][]byte{leaf.Raw, intermediate.Raw}
			_, err := r.ResolveMdocIssuerChains(t.Context(), path, "test")
			if (err == nil) != tc.strict {
				t.Errorf("default: %v", err)
			}
			r.LeafPolicy = mdoc.GenericDocumentSignerPolicy
			_, err = r.ResolveMdocIssuerChains(t.Context(), path, "test")
			if (err == nil) != tc.generic {
				t.Errorf("generic: %v", err)
			}
			if tc.name == "incompatible path" && (err == nil || !strings.Contains(err.Error(), "intermediate")) {
				t.Errorf("wrong refusal: %v", err)
			}
		})
	}
	leaf := &x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{generic}}
	for _, policy := range []func(*x509.Certificate, [][]*x509.Certificate) error{issuer.DefaultAttestationLeafPolicy, registration.DefaultRegistrarLeafPolicy} {
		if err := policy(leaf, nil); err == nil || !strings.Contains(err.Error(), "document signer") {
			t.Errorf("other role accepted document signer: %v", err)
		}
	}
}
