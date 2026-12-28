package oid4vci_test

import (
	"context"
	"crypto"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// These implementations use only public packages, as an integrator's
// module outside this one must: if a resolver interface ever returns a
// type without a public name, this file stops compiling.

type sdjwtResolver struct{}

func (sdjwtResolver) ResolveIssuerKey(context.Context, map[string]any, map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	return nil, oid4vci.ES256, nil
}

type mdocResolver struct{}

func (mdocResolver) ResolveMdocIssuerKey(context.Context, [][]byte, string) (crypto.PublicKey, oid4vci.COSEAlg, error) {
	return nil, oid4vci.COSEES256, nil
}

type attestationResolver struct{}

func (attestationResolver) ResolveAttestationKey(context.Context, attestation.KeyAttestation) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	return nil, oid4vci.EdDSA, nil
}

type proofKeyResolver struct{}

func (proofKeyResolver) ResolveProofBindingKey(context.Context, map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	return nil, oid4vci.ES256, nil
}

func TestResolverInterfacesImplementableWithPublicTypes(t *testing.T) {
	var (
		_ verifier.SDJWTVCIssuerKeyResolver = sdjwtResolver{}
		_ verifier.MdocIssuerKeyResolver    = mdocResolver{}
		_ issuer.AttestationVerifier        = attestationResolver{}
		_ issuer.ProofBindingKeyResolver    = proofKeyResolver{}
	)
	if oid4vci.COSEES256 == oid4vci.COSEEdDSA {
		t.Error("COSE algorithm constants collide")
	}
}

// TestAlgorithmConstantsAreTheImplementations: the root package's
// constants spell their values out, so each must be the one the
// package that implements it uses.
func TestAlgorithmConstantsAreTheImplementations(t *testing.T) {
	for name, same := range map[string]bool{
		"ES256":       oid4vci.ES256 == jose.ES256,
		"ES384":       oid4vci.ES384 == jose.ES384,
		"ES512":       oid4vci.ES512 == jose.ES512,
		"EdDSA":       oid4vci.EdDSA == jose.EdDSA,
		"Ed25519":     oid4vci.Ed25519 == jose.Ed25519,
		"COSEES256":   oid4vci.COSEES256 == cose.ES256,
		"COSEES384":   oid4vci.COSEES384 == cose.ES384,
		"COSEES512":   oid4vci.COSEES512 == cose.ES512,
		"COSEEdDSA":   oid4vci.COSEEdDSA == cose.EdDSA,
		"COSEEd25519": oid4vci.COSEEd25519 == cose.Ed25519,
		"ECDHES":      oid4vci.ECDHES == jwe.ECDHES,
		"A128GCM":     oid4vci.A128GCM == jwe.A128GCM,
		"A256GCM":     oid4vci.A256GCM == jwe.A256GCM,
		"ZipDEF":      oid4vci.ZipDEF == jwe.DEF,
	} {
		if !same {
			t.Errorf("oid4vci.%s isn't the implementation's value", name)
		}
	}
}
