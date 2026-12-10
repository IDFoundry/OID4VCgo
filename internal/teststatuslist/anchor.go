package teststatuslist

import (
	"crypto/x509"
	"net/http"
	"testing"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

// NamedSignerCase is an MSO naming a list signer issued by CA and a
// set of CRLs to apply to that signer. Want is the expected CRL result.
type NamedSignerCase struct {
	Status mdoc.Status
	CA     *x509.Certificate
	HTTP   *http.Client
	CRLs   certrevocation.CRLs
	Want   error
}

// NamedSignerCases exercises both MSO list mechanisms with a non-self-signed
// trust point. Each consumer translates the CRL outcome through its public API.
func NamedSignerCases(t *testing.T, check func(*testing.T, NamedSignerCase)) {
	t.Helper()
	ca, key := testcert.CA(t, "List authority")
	leaf, signerKey := testcert.Leaf(t, "Named signer", ca, key)
	signer := Signer{CA: ca, Key: signerKey, Chain: []*x509.Certificate{leaf}}
	statusURI, idsURI, client := signer.ServeLists(t, WellFormed)
	current := testcert.CRLs(t, ca, key)
	revoked := testcert.CRLs(t, ca, key, leaf)
	withoutIssuer := current
	current.Issuers = []*x509.Certificate{ca}
	revoked.Issuers = []*x509.Certificate{ca}
	for name, ref := range map[string]mdoc.Status{
		"status":      {StatusList: &mdoc.StatusListRef{URI: statusURI, Certificate: leaf.Raw}},
		"identifiers": {IdentifierList: &mdoc.IdentifierListRef{URI: idsURI, ID: []byte{1}, Certificate: leaf.Raw}},
	} {
		for _, tc := range []struct {
			name string
			crls certrevocation.CRLs
			want error
		}{
			{"current", current, nil}, {"revoked", revoked, certrevocation.ErrRevoked},
			{"issuer unavailable", withoutIssuer, certrevocation.ErrNoCurrentCRL},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				check(t, NamedSignerCase{Status: ref, CA: ca, HTTP: client, CRLs: tc.crls, Want: tc.want})
			})
		}
	}
}
