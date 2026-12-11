package haip_test

import (
	"strings"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func TestProofTypeKeyAttestationLevels(t *testing.T) {
	high := &oid4vci.KeyAttestationRequirement{KeyStorage: []string{"high"}}
	mixed := &oid4vci.KeyAttestationRequirement{KeyStorage: []string{"high", "moderate"}}
	reordered := &oid4vci.KeyAttestationRequirement{KeyStorage: []string{"moderate", "high", "high"}}
	for _, tc := range []struct {
		name             string
		jwt, attestation *oid4vci.KeyAttestationRequirement
		valid            bool
	}{
		{"optional unconstrained", nil, &oid4vci.KeyAttestationRequirement{}, true},
		{"both implicit", nil, nil, true}, {"same", high, high, true}, {"same set", mixed, reordered, true},
		{"explicit and implicit", high, nil, false}, {"empty and high", nil, high, false},
		{"different storage", mixed, high, false},
		{"different authentication", high, &oid4vci.KeyAttestationRequirement{KeyStorage: []string{"high"}, UserAuthentication: []string{"high"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := issuer.Config{CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{"pid": {
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT:         {KeyAttestationsRequired: tc.jwt},
					oid4vci.ProofTypeAttestation: {KeyAttestationsRequired: tc.attestation},
				},
			}}}
			err := haip.CheckProofTypeKeyAttestations(cfg)
			if (err == nil) != tc.valid {
				t.Fatalf("configuration: %v", err)
			}
			if !tc.valid {
				if err := (haip.IssuerProfile{CheckProofTypeLevels: true}).CheckIssuer(cfg, issuer.Dependencies{}); err == nil || !strings.Contains(err.Error(), "different key attestation levels") {
					t.Errorf("profile: %v", err)
				}
			}
		})
	}
}
