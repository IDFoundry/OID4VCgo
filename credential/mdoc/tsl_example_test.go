package mdoc

import (
	"crypto/x509"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
)

// The draft supplies the document signer's certificate. It provides no IACA
// trust anchor or disclosed data elements.
func TestTokenStatusListIssuerAuthExample(t *testing.T) {
	text, err := os.ReadFile("testdata/tsl14-issuerauth.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	p, u, _, err := cose.DecodeUnverified(raw)
	if err != nil {
		t.Fatal(err)
	}
	chain := cose.X5ChainOf(p, u)
	if len(chain) != 1 {
		t.Fatalf("got %d certificates", len(chain))
	}
	cert, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	out, err := Verify(IssuerSigned{IssuerAuth: raw}, "org.iso.18013.5.1.mDL", cert.PublicKey, cose.ES256, VerifyOptions{Clock: oid4vci.ClockFunc(func() time.Time { return time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC) })})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status == nil || out.Status.StatusList == nil || out.Status.StatusList.Idx != 412 || out.Status.StatusList.URI != "https://example.com/statuslists/1" {
		t.Fatalf("status = %+v", out.Status)
	}
}
