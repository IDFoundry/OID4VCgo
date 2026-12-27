package wallet_test

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestCanonicalTokenType(t *testing.T) {
	for in, want := range map[string]string{"DPoP": "DPoP", "dpop": "DPoP", "Bearer": "Bearer", "bearer": "Bearer", "N_A": "", "": ""} {
		got, err := wallet.CanonicalTokenType(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("CanonicalTokenType(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
