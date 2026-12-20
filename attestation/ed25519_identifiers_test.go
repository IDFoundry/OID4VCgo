package attestation_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
)

// A Key Attestation signed by an Ed25519 key verifies under the
// algorithm its signer is trusted for whichever of Ed25519's two
// identifiers, EdDSA (RFC 8037) or Ed25519 (RFC 9864), its header
// spells: both name one algorithm. One trusted for another algorithm
// still refuses it.
func TestVerifyAcceptsEitherEd25519Identifier(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attested, err := attestation.AttestedKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, signed := range []oid4vci.JOSEAlg{oid4vci.EdDSA, oid4vci.Ed25519} {
		compact, err := attestation.Issue(key, signed, attestation.Header{}, attestation.Claims{
			IssuedAt: now.Unix(), AttestedKeys: []json.RawMessage{attested},
		})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := attestation.Parse(compact)
		if err != nil {
			t.Fatal(err)
		}
		for _, trusted := range []oid4vci.JOSEAlg{oid4vci.EdDSA, oid4vci.Ed25519} {
			if _, err := parsed.Verify(pub, trusted, attestation.VerifyOptions{Now: now}); err != nil {
				t.Errorf("signed %s, trusted for %s: %v", signed, trusted, err)
			}
		}
		if _, err := parsed.Verify(pub, oid4vci.ES256, attestation.VerifyOptions{Now: now}); err == nil {
			t.Errorf("signed %s, trusted for ES256: accepted", signed)
		}
	}
}
