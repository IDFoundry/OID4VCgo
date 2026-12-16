// Package testverifier builds a ready-to-use *verifier.Verifier for
// tests (and fuzz targets, which build their own seed corpus outside
// any *testing.T-scoped test function) that need one — never for
// production use. A regular (not _test.go) package specifically so
// more than one package's own tests can share it — the same reason
// internal/testcert/internal/testmdoc exist.
package testverifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// ResponseURI is the redirect-flow endpoint configured on the test verifier.
const ResponseURI = "https://verifier.example.com/response"

// New builds a *verifier.Verifier backed by a fresh, throwaway P-256
// signer and self-signed certificate — enough to build and parse real
// signed Request Objects and direct_post.jwt responses. t is
// testing.TB, not *testing.T, so a FuzzXxx target's own *testing.F can
// call this too (both implement testing.TB).
func New(t testing.TB) *verifier.Verifier {
	t.Helper()
	return NewWithFormats(t, map[string]any{"dc+sd-jwt": map[string]any{}})
}

// NewWithFormats builds the same verifier as New and advertises the supplied
// presentation formats when constructing a request.
func NewWithFormats(t testing.TB, formats map[string]any) *verifier.Verifier {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("testverifier: generate key: %v", err)
	}
	cert := testcert.SelfSigned(t, "testverifier", &key.PublicKey, key)
	responseURI, err := fapi.ParseEndpointURL(ResponseURI)
	if err != nil {
		t.Fatalf("testverifier: ParseEndpointURL: %v", err)
	}
	v, err := verifier.New(verifier.Config{
		Assurance:          verifier.AssuranceDevelopment,
		ClientCertificate:  cert,
		ResponseURI:        responseURI,
		SigningAlg:         jose.ES256,
		EncValuesSupported: []jwe.Enc{jwe.A128GCM, jwe.A256GCM},
		VPFormatsSupported: formats,
	}, verifier.Dependencies{Signer: key, Random: rand.Reader})
	if err != nil {
		t.Fatalf("testverifier: verifier.New: %v", err)
	}
	return v
}
