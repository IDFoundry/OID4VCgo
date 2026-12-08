package oid4vci_test

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/proximity"
	"go.idfoundry.dev/oid4vcgo/proximity/nfcapdu"
)

func TestPublishedIdentifiersAreIndependent(t *testing.T) {
	// A consumer can retain or edit its published identifiers without
	// changing the other role's metadata or an already configured policy.
	documentOID, readerOID := slices.Clone(mdoc.MDLDocumentSignerEKU), slices.Clone(proximity.ReaderAuthenticationEKU)
	if &mdoc.MDLDocumentSignerEKU[0] == &proximity.MDLDocumentSignerEKU[0] ||
		&mdocdcapi.ReaderAuthenticationEKU[0] == &proximity.ReaderAuthenticationEKU[0] {
		t.Fatal("public roles share an OID slice")
	}
	published := []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU, proximity.ReaderAuthenticationEKU}
	for _, oid := range published {
		saved := slices.Clone(oid)
		t.Cleanup(func() { copy(oid, saved) })
		oid[len(oid)-1]++
	}
	if !proximity.MDLDocumentSignerEKU.Equal(documentOID) || !mdocdcapi.ReaderAuthenticationEKU.Equal(readerOID) {
		t.Fatal("published aliases changed together")
	}
	leaf := &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{documentOID}}
	if err := mdoc.DefaultDocumentSignerPolicy(leaf, nil); err != nil {
		t.Fatal(err)
	}

	selectData := nfcapdu.SelectDataApplication()
	savedAID := bytes.Clone(nfcapdu.DataApplication)
	t.Cleanup(func() { copy(nfcapdu.DataApplication, savedAID) })
	nfcapdu.DataApplication[0]++
	if !bytes.Equal(nfcapdu.SelectDataApplication(), selectData) {
		t.Fatal("data-selection APDU changed")
	}
	original := oid4vci.IssuerStateExtension
	t.Cleanup(func() { oid4vci.IssuerStateExtension = original })
	oid4vci.IssuerStateExtension.Name = "custom_state"
	def := oid4vci.IssuerStateParameter()
	if def.Name != original.Name || def.Sensitivity != original.Sensitivity {
		t.Fatal("issuer state definition changed")
	}
}
