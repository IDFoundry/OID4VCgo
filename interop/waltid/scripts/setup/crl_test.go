package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/internal/conformancecert"
	"github.com/idfoundry/oid4vcgo/internal/conformancecrl"
)

func TestIssuer2DocumentSigner(t *testing.T) {
	ca, err := newCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	leaves, err := issuer2Files(func(string, string) {}, ca, ports{issuer2: 21411}, "https://localhost/crl")
	if err != nil {
		t.Fatal(err)
	}
	sd, err := conformancecert.ParseCertificatePEM(leaves[0])
	if err != nil {
		t.Fatal(err)
	}
	ds, err := conformancecert.ParseCertificatePEM(leaves[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sd.RawSubjectPublicKeyInfo, ds.RawSubjectPublicKeyInfo) {
		t.Error("both certificates must match Issuer2's single signing key")
	}
	if len(ds.SubjectKeyId) == 0 {
		t.Error("document signer is missing its subject key identifier")
	}
	critical := map[string]bool{}
	for _, ext := range ds.Extensions {
		critical[ext.Id.String()] = ext.Critical
	}
	if _, ok := critical["2.5.29.18"]; !ok {
		t.Error("document signer is missing its issuer alternative name")
	}
	if !critical["2.5.29.37"] || len(ds.UnknownExtKeyUsage) != 1 || !ds.UnknownExtKeyUsage[0].Equal(mdoc.MDLDocumentSignerEKU) {
		t.Error("document signer needs the critical mDL document signing extended key usage")
	}
}

// TestRunWritesCRLs checks setup names the CA's distribution point in
// Issuer2's and Verifier2's certificates and writes a publisher for
// each CRL set the wallet's -crl-set takes, and the trust checking
// against it.
func TestRunWritesCRLs(t *testing.T) {
	ca, err := newCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	put := func(name, content string) { files[name] = content }
	url := conformancecrl.URL("localhost:21441", "ca")
	issuers, err := issuer2Files(put, ca, ports{issuer2: 21411}, url)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := verifier2File(put, ca, ports{verifier2: 21412}, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := crlFiles(put, ca, url, 21441, issuers, verifier); err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{"current", "revoked-issuer", "revoked-verifier", "expired"} {
		var pub conformancecrl.Publisher
		if err := json.Unmarshal([]byte(files["crl-publisher-"+set+".json"]), &pub); err != nil {
			t.Fatalf("%s: %v", set, err)
		}
		if _, err := pub.Handler(); err != nil || len(pub.CRLs) != 1 {
			t.Errorf("%s: %v, %d CRLs", set, err, len(pub.CRLs))
		}
	}
	var trust conformancecrl.Trust
	if err := json.Unmarshal([]byte(files["crl-trust.json"]), &trust); err != nil || len(trust.DistributionPoints) != 1 || trust.DistributionPoints[0].URL != url {
		t.Errorf("crl-trust.json: %v, %+v", err, trust)
	}
	for _, p := range append(issuers, verifier) {
		cert, err := conformancecert.ParseCertificatePEM(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(cert.CRLDistributionPoints) != 1 || cert.CRLDistributionPoints[0] != url {
			t.Errorf("%s names %v, want [%s]", cert.Subject, cert.CRLDistributionPoints, url)
		}
	}
}
