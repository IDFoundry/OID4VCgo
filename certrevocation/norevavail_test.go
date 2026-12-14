package certrevocation_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestNoRevAvail(t *testing.T) {
	p := newPKI(t)
	ext := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 56}, Value: asn1.NullBytes}
	leaf, _ := testcert.Issue(t, &x509.Certificate{ExtraExtensions: []pkix.Extension{ext}}, p.inter, p.interKey)
	check := certrevocation.Check{Chain: []*x509.Certificate{leaf, p.inter, p.root}}
	rootCRL := testcert.CRL(t, p.root, p.rootKey)
	var lists = []*x509.RevocationList{rootCRL}
	crls := certrevocation.CRLs{Lists: func(context.Context) ([]*x509.RevocationList, error) { return lists, nil }}
	if err := crls.CheckRevocation(t.Context(), check); !errors.Is(err, certrevocation.ErrNoCurrentCRL) {
		t.Fatalf("strict policy: %v", err)
	}
	crls.AllowNoRevAvail = true
	if err := crls.CheckRevocation(t.Context(), check); err != nil {
		t.Fatalf("leaf exception: %v", err)
	}
	lists = nil
	if err := crls.CheckRevocation(t.Context(), check); !errors.Is(err, certrevocation.ErrNoCurrentCRL) {
		t.Fatalf("missing intermediate CRL: %v", err)
	}
	lists = []*x509.RevocationList{testcert.CRL(t, p.root, p.rootKey, p.inter.SerialNumber)}
	if err := crls.CheckRevocation(t.Context(), check); !errors.Is(err, certrevocation.ErrRevoked) {
		t.Fatalf("revoked intermediate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.inter)
	for name, tmpl := range map[string]*x509.Certificate{
		"CA":                 {BasicConstraintsValid: true, IsCA: true, ExtraExtensions: []pkix.Extension{ext}},
		"distribution point": {CRLDistributionPoints: []string{"https://ca.example/list"}, ExtraExtensions: []pkix.Extension{ext}},
		"OCSP":               {OCSPServer: []string{"https://ca.example/status"}, ExtraExtensions: []pkix.Extension{ext}},
		"freshest CRL":       {ExtraExtensions: []pkix.Extension{ext, {Id: asn1.ObjectIdentifier{2, 5, 29, 46}, Value: []byte{0x30, 0}}}},
		"malformed":          {ExtraExtensions: []pkix.Extension{{Id: ext.Id, Value: []byte{1, 1, 0xff}}}},
	} {
		t.Run(name, func(t *testing.T) {
			cert, _ := testcert.Issue(t, tmpl, p.inter, p.interKey)
			if _, err := certchain.VerifyPresented([]*x509.Certificate{cert}, x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
				t.Fatal("path accepted conflicting noRevAvail declaration")
			}
		})
	}
}
