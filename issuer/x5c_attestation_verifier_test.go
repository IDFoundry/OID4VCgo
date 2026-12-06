package issuer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func x5cKeyAttestation(t *testing.T, signer *ecdsa.PrivateKey, certs ...*x509.Certificate) attestation.KeyAttestation {
	t.Helper()
	x5c := make([]string, len(certs))
	for i, c := range certs {
		x5c[i] = base64.StdEncoding.EncodeToString(c.Raw)
	}
	// Signed directly, not by attestation.Issue, which refuses the bad
	// chains these tests need the verifier to refuse.
	header := map[string]any{"typ": attestation.TypHeader}
	if len(x5c) > 0 {
		header["x5c"] = x5c
	}
	compact, err := jose.Sign(jose.ES256, signer, header, []byte(`{"iat":1,"attested_keys":[{"kty":"EC"}]}`))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	parsed, err := attestation.Parse(compact)
	if err != nil {
		t.Fatalf("attestation.Parse: %v", err)
	}
	return parsed
}

func TestX5CAttestationVerifier_AcceptsCASignedLeaf(t *testing.T) {
	ca, caKey := testcert.CA(t, "test-ca")
	leaf, leafKey := testcert.Leaf(t, "test-leaf", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	verifier := issuer.X5CAttestationVerifier{Roots: roots}

	pub, alg, err := verifier.ResolveAttestationKey(context.Background(), x5cKeyAttestation(t, leafKey, leaf))
	if err != nil {
		t.Fatalf("ResolveAttestationKey: %v", err)
	}
	if alg != jose.ES256 {
		t.Errorf("alg = %q, want ES256", alg)
	}
	gotPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || !gotPub.Equal(&leafKey.PublicKey) {
		t.Errorf("resolved public key does not match the leaf's own key")
	}
}

func TestX5CAttestationVerifier_RejectsMissingX5C(t *testing.T) {
	verifier := issuer.X5CAttestationVerifier{Roots: x509.NewCertPool()}
	_, leafKey := testcert.SelfSignedLeaf(t, "irrelevant")
	if _, _, err := verifier.ResolveAttestationKey(context.Background(), x5cKeyAttestation(t, leafKey)); err == nil {
		t.Error("ResolveAttestationKey accepted a header with no x5c")
	}
}

func TestX5CAttestationVerifier_RejectsSelfSignedLeafEvenIfTrusted(t *testing.T) {
	leaf, leafKey := testcert.SelfSignedLeaf(t, "self-signed-leaf")
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	verifier := issuer.X5CAttestationVerifier{Roots: roots}

	if _, _, err := verifier.ResolveAttestationKey(context.Background(), x5cKeyAttestation(t, leafKey, leaf)); err == nil {
		t.Error("ResolveAttestationKey accepted a self-signed leaf")
	}
}

func TestX5CAttestationVerifier_RejectsUntrustedChain(t *testing.T) {
	ca, caKey := testcert.CA(t, "test-ca")
	leaf, leafKey := testcert.Leaf(t, "test-leaf", ca, caKey)
	verifier := issuer.X5CAttestationVerifier{Roots: x509.NewCertPool()}

	if _, _, err := verifier.ResolveAttestationKey(context.Background(), x5cKeyAttestation(t, leafKey, leaf)); err == nil {
		t.Error("ResolveAttestationKey accepted a chain that doesn't lead to a trusted root")
	}
}

// Dependencies.AttestationStatus sees the key that signed an x5c key
// attestation and its certificate chain, so it can bind the Status List
// Token's signer to the attestation's.
func TestX5CAttestationVerifier_StatusCheckerSeesSigner(t *testing.T) {
	ca, caKey := testcert.CA(t, "test-ca")
	leaf, leafKey := testcert.Leaf(t, "test-leaf", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var seen []issuer.VerifiedKeyAttestation
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, deps *issuer.Dependencies) {
		deps.AttestationVerifier = issuer.X5CAttestationVerifier{Roots: roots}
		deps.AttestationStatus = attestationStatusFunc(func(_ context.Context, a issuer.VerifiedKeyAttestation) error {
			seen = append(seen, a)
			return nil
		})
	})
	attested := testP256Key(t)
	att, err := attestation.Issue(leafKey, jose.ES256, attestation.Header{X5C: []string{base64.StdEncoding.EncodeToString(leaf.Raw)}}, attestation.Claims{
		IssuedAt: time.Now().Unix(), AttestedKeys: []json.RawMessage{jwkJSON(t, &attested.PublicKey)}, Nonce: f.issueNonce(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeAttestation: {att}},
		SDJWTClaims:               testSDJWTClaims(),
	}); err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if len(seen) != 1 || !leafKey.PublicKey.Equal(seen[0].SignerKey) || len(seen[0].SignerCertificates) != 1 || !seen[0].SignerCertificates[0].Equal(leaf) {
		t.Fatalf("status checker saw %+v, want the leaf's key and certificate", seen)
	}
}
