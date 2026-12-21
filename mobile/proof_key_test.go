package mobile

import "testing"

// proof_key_by_jwk reaches walletflow.Config.ProofKeyByJWK, and is off
// unless set.
func TestWalletflowConfig_ProofKey(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"development":true}`:                         false,
		`{"development":true,"proof_key_by_jwk":true}`: true,
	} {
		var cfg config
		if err := decodeConfig(raw, &cfg); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		wcfg, err := walletConfig(cfg)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if wcfg.ProofKeyByJWK != want {
			t.Errorf("%s: ProofKeyByJWK = %v, want %v", raw, wcfg.ProofKeyByJWK, want)
		}
	}
}
