package main

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/identifierlist"
	"github.com/idfoundry/oid4vcgo/internal/testmdoc"
	"github.com/idfoundry/oid4vcgo/internal/teststatuslist"
	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/wallet"
)

// Check the identifier against the signed list even when a Token Status List
// also reports the credential as valid.
func TestCheckMdocIdentifierStatus(t *testing.T) {
	signer := teststatuslist.NewSigner(t)
	statusURI, idsURI, client := signer.ServeLists(t, teststatuslist.WellFormed, []byte{7})
	fixture := testmdoc.Issue(t)
	for _, tc := range []struct {
		name      string
		id        byte
		withToken bool
		want      error
	}{
		{"identifier valid", 2, false, nil},
		{"identifier revoked", 7, false, identifierlist.ErrRevoked},
		{"both valid", 2, true, nil},
		{"identifier revoked alongside valid token", 7, true, identifierlist.ErrRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := mdoc.Status{IdentifierList: &mdoc.IdentifierListRef{ID: []byte{tc.id}, URI: idsURI, Certificate: signer.CA.Raw}}
			verified := wallet.VerifiedIssuedCredential{IdentifierList: status.IdentifierList}
			if tc.withToken {
				status.StatusList = &mdoc.StatusListRef{Idx: 3, URI: statusURI, Certificate: signer.CA.Raw}
				verified.StatusList = &statuslist.StatusListRef{Idx: 3, URI: statusURI}
				verified.StatusListCWT = true
			}
			signed := testmdoc.WithMSOStatus(t, fixture, status)
			raw, err := signed.IssuerSigned.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			err = checkStatus(t.Context(), issuerTrust{httpClient: client}, base64.RawURLEncoding.EncodeToString(raw), verified)
			if !errors.Is(err, tc.want) {
				t.Fatalf("checkStatus = %v, want %v", err, tc.want)
			}
		})
	}
}
