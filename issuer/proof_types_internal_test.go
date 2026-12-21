package issuer

import (
	"context"
	"errors"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
)

// TestResolveProofKeys_RefusesUnknownType: resolveProofKeys refuses a
// proof type other than jwt and attestation with invalid_proof. No
// configuration New accepts advertises one (validateBindingAndProofTypes),
// so this is the endpoint's own defence in depth behind that check.
func TestResolveProofKeys_RefusesUnknownType(t *testing.T) {
	_, err := (&Issuer{}).resolveProofKeys(context.Background(), AuthorizedRequest{}, "di_vp", []string{"whatever"}, oid4vci.ProofTypeConfiguration{}, nil)
	var ie *Error
	if !errors.As(err, &ie) || ie.Code() != ErrorInvalidProof {
		t.Fatalf("resolveProofKeys(di_vp) = %v, want invalid_proof", err)
	}
}
