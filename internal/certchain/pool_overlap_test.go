package certchain

import (
	"crypto/x509"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestNonEnumeratingTrustPool(t *testing.T) {
	a, b := x509.NewCertPool(), x509.NewCertPool()
	ca, _ := testcert.CA(t, "role A")
	cb, _ := testcert.CA(t, "role B")
	a.AddCert(ca)
	b.AddCert(cb)
	if PoolsMayShareAnchor(a, b) {
		t.Fatal("disjoint explicit roots overlap")
	}
	subjects := func(p *x509.CertPool) [][]byte {
		if p == a {
			return nil
		}
		return [][]byte{cb.RawSubject}
	}
	if !mayShareListed(a, b, subjects) || !mayShareListed(b, a, subjects) {
		t.Fatal("non-enumerated roots must be treated as possibly shared")
	}
}
