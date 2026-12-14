package issuer

import (
	"crypto/x509"
	"runtime"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestIssuerRoleSeparationSystemPool(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" && runtime.GOOS != "windows" {
		t.Skip("platform enumerates system roots")
	}
	system, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := testcert.CA(t, "other trust role")
	other := x509.NewCertPool()
	other.AddCert(ca)
	if !mayShareAnchor(system, other) || !mayShareAnchor(other, system) || mayShareAnchor(system, x509.NewCertPool()) {
		t.Fatal("issuer classified an opaque or empty trust pool incorrectly")
	}
}
