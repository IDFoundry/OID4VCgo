package wallet_test

import (
	"net/http"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// nonNormalPaths are endpoint URLs whose request-target and normalized
// htu name different paths (RFC 3986 §6.2.2), which a front end routing
// by the raw path and a server comparing the normalized htu would read
// as different resources.
var nonNormalPaths = map[string]string{
	"encoded dot segment":     "https://issuer.example/tenant-a/%2e%2e/tenant-b/credential",
	"uppercase encoded dots":  "https://issuer.example/tenant-a/%2E%2E/tenant-b/credential",
	"half-encoded dot":        "https://issuer.example/tenant-a/.%2e/tenant-b/credential",
	"single encoded dot":      "https://issuer.example/a/%2e/credential",
	"encoded unreserved char": "https://issuer.example/cred%65ntial",
	"encoded tilde":           "https://issuer.example/%7Euser/credential",
	"dot-dot segment":         "https://issuer.example/tenant-a/../tenant-b/credential",
	"trailing dot segment":    "https://issuer.example/credential/.",
}

// GenerateDPoPProof, exported for a caller's own sender-constrained
// requests, refuses an htu whose path isn't in normal form, as
// fapigo/client refuses such an endpoint.
func TestGenerateDPoPProof_RefusesNonNormalPaths(t *testing.T) {
	deps := validDependencies()
	deps.HTTP = fakeHTTPClient{do: func(*http.Request) (*http.Response, error) {
		t.Fatal("GenerateDPoPProof sent a request")
		return nil, nil
	}}
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	key := testP256Key(t)
	for name, raw := range nonNormalPaths {
		if _, err := w.GenerateDPoPProof(key, http.MethodPost, raw, "", ""); err == nil || !strings.Contains(err.Error(), "dot segments") {
			t.Errorf("%s: %v, want it refused", name, err)
		}
	}
	if _, err := w.GenerateDPoPProof(key, http.MethodPost, "https://issuer.example/tenant%2fa/credential", "", ""); err != nil {
		t.Errorf("normal path: %v", err)
	}
}
